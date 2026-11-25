#!/usr/bin/env python3
"""
Rigorous CLI Output-Parity Oracle & ABBA Warm/Cold Benchmark Runner
comparing libwebgrep (`wg-cli`) against ripgrep (`rg 16.0.0`).

Methodology:
  - Hard Output-Parity Oracle before timing every query (exit code, line count,
    byte count, canonicalized SHA-256 hash). Any mismatch hard-fails the run.
  - Native OS page-cache isolation via `cache-ctl`:
      * warm: sequential read + mincore(2) residency reporting + unmeasured warmup
      * cold: fsync + posix_fadvise(POSIX_FADV_DONTNEED) + mincore(2) == 0.0% check
  - Balanced ABBA interleaving (Thue-Morse order per 4-round cycle) to cancel
    linear and quadratic thermal/frequency drift.
  - Direct `execve` via `cache-ctl exec` (zero `/bin/sh` overhead) with CPU
    pinning (`sched_setaffinity`) and `CLOCK_MONOTONIC_RAW` + `wait4` rusage
    (`maxrss_kb`, `utime_ms`, `stime_ms`), verifying exit codes on every timed run.
  - Non-parametric statistics: median, IQR, MAD, CV% (flagging >3%), throughput
    (MiB/s), speedup ratio (rg/wg), and overall geometric mean with 95%
    bootstrap confidence interval (Kalibera & Jones).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QUERIES = REPO_ROOT / "suites" / "queries" / "standard_queries.json"
DEFAULT_WG_BIN = REPO_ROOT.parent / "libwebgrep" / "zig-out" / "bin" / "wg-cli"
DEFAULT_RG_BIN = Path("/usr/bin/rg")
DEFAULT_CACHE_CTL = REPO_ROOT / "zig-out" / "bin" / "cache-ctl"


@dataclass
class ParityResult:
    query_id: str
    passed: bool
    wg_exit: int
    rg_exit: int
    wg_lines: int
    rg_lines: int
    wg_bytes: int
    rg_bytes: int
    wg_sha256: str
    rg_sha256: str
    diff_summary: str = ""


@dataclass
class ExecSample:
    elapsed_ms: float
    maxrss_kb: int
    utime_ms: float
    stime_ms: float
    exit_code: int


@dataclass
class TimingStats:
    samples_ms: list[float]
    median_ms: float
    mean_ms: float
    min_ms: float
    p95_ms: float
    iqr_ms: float
    mad_ms: float
    cv_pct: float
    high_variance: bool
    throughput_mibs: float
    maxrss_kb_median: float
    utime_ms_median: float
    stime_ms_median: float


def clean_env() -> dict[str, str]:
    """Fixed sanitized environment block to minimize Mytkowicz layout bias."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }
    return env


def _extract_walk_filter_args(args: list[str]) -> list[str]:
    """Extracts file-filtering flags relevant to `--files` enumeration."""
    out: list[str] = []
    value_flags = {"-t", "--type", "-T", "--type-not", "-g", "--glob", "--iglob", "--max-depth", "--max-filesize"}
    bool_flags = {"--hidden", "-.", "--no-ignore", "--no-ignore-vcs", "--no-ignore-dot", "-L", "--follow"}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a in value_flags and i + 1 < len(args):
            out.extend([a, args[i + 1]])
            i += 2
            continue
        if any(a.startswith(f + "=") for f in value_flags if f.startswith("--")):
            out.append(a)
            i += 1
            continue
        if a in bool_flags:
            out.append(a)
        i += 1
    return out


def compute_target_bytes(
    target: Path,
    args: list[str] | None = None,
    rg_bin: Path | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> int:
    """Computes effective searched byte volume; `.gitignore`- and filter-aware for directories."""
    if target.is_file():
        return target.stat().st_size
    if not target.is_dir():
        return 0

    # For directory targets, use `rg --no-config --files` with the query's walk filters
    # so ignored files (`.gitignore`/`.ignore`/`.rgignore`) and `-t`/`-T`/`-g` exclusions
    # do not inflate reported MiB/s throughput.
    if rg_bin is not None and rg_bin.is_file():
        filter_args = _extract_walk_filter_args(args or [])
        cmd = [str(rg_bin), "--no-config", "--files", "-0", *filter_args, str(target)]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if proc.returncode in (0, 1):
                total = 0
                for raw_path in proc.stdout.split(b"\x00"):
                    if not raw_path:
                        continue
                    p = Path(os.fsdecode(raw_path))
                    if not p.is_absolute() and cwd is not None:
                        p = cwd / p
                    try:
                        total += p.stat().st_size
                    except OSError:
                        pass
                return total
        except OSError:
            pass

    # Fallback: simple directory walk skipping dotfiles and symlinks
    total = 0
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in files:
            if name.startswith("."):
                continue
            p = Path(root) / name
            try:
                if not p.is_symlink():
                    total += p.stat().st_size
            except OSError:
                pass
    return total


def canonicalize_output(raw: bytes, sort_output: bool) -> tuple[int, int, str, list[bytes]]:
    if not raw:
        return 0, 0, hashlib.sha256(b"").hexdigest(), []
    lines = raw.splitlines(keepends=True)
    if sort_output:
        lines = sorted(lines)
        canon = b"".join(lines)
    else:
        canon = raw
    digest = hashlib.sha256(canon).hexdigest()
    return len(lines), len(canon), digest, lines


def run_capture(binary: Path, args: list[str], target: str, cwd: Path, env: dict[str, str]) -> tuple[int, bytes, bytes]:
    cmd = [str(binary), *args]
    if target:
        cmd.append(target)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def check_parity(
    query: dict[str, Any],
    wg_bin: Path,
    rg_bin: Path,
    cwd: Path,
    env: dict[str, str],
) -> ParityResult:
    qid = query["id"]
    args = list(query["args"])
    target = query.get("target", "")
    sort_out = bool(query.get("sort_output", False))

    wg_rc, wg_out, wg_err = run_capture(wg_bin, args, target, cwd, env)
    rg_rc, rg_out, rg_err = run_capture(rg_bin, args, target, cwd, env)

    wg_lines_n, wg_bytes, wg_sha, wg_lines = canonicalize_output(wg_out, sort_out)
    rg_lines_n, rg_bytes, rg_sha, rg_lines = canonicalize_output(rg_out, sort_out)

    passed = (
        wg_rc == rg_rc
        and wg_lines_n == rg_lines_n
        and wg_bytes == rg_bytes
        and wg_sha == rg_sha
    )

    diff_summary = ""
    if not passed:
        parts = []
        if wg_rc != rg_rc:
            parts.append(f"exit_code wg={wg_rc} vs rg={rg_rc}")
        if wg_lines_n != rg_lines_n:
            parts.append(f"lines wg={wg_lines_n} vs rg={rg_lines_n}")
        if wg_bytes != rg_bytes:
            parts.append(f"bytes wg={wg_bytes} vs rg={rg_bytes}")
        if wg_sha != rg_sha:
            parts.append(f"sha256 wg={wg_sha[:12]} vs rg={rg_sha[:12]}")
            first_diff = None
            for idx, (wl, rl) in enumerate(zip(wg_lines, rg_lines), start=1):
                if wl != rl:
                    first_diff = (idx, wl[:120], rl[:120])
                    break
            if first_diff is not None:
                parts.append(
                    f"first_diff@line {first_diff[0]}: wg={first_diff[1]!r} vs rg={first_diff[2]!r}"
                )
        if wg_err:
            parts.append(f"wg_stderr={wg_err.decode('utf-8', 'replace').strip()[:200]!r}")
        if rg_err:
            parts.append(f"rg_stderr={rg_err.decode('utf-8', 'replace').strip()[:200]!r}")
        diff_summary = "; ".join(parts)

    return ParityResult(
        query_id=qid,
        passed=passed,
        wg_exit=wg_rc,
        rg_exit=rg_rc,
        wg_lines=wg_lines_n,
        rg_lines=rg_lines_n,
        wg_bytes=wg_bytes,
        rg_bytes=rg_bytes,
        wg_sha256=wg_sha,
        rg_sha256=rg_sha,
        diff_summary=diff_summary,
    )


def run_cache_ctl_cache(cache_ctl: Path | None, op: str, target: Path) -> dict[str, Any]:
    if cache_ctl is not None and cache_ctl.is_file() and os.access(cache_ctl, os.X_OK):
        proc = subprocess.run(
            [str(cache_ctl), op, str(target)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        return json.loads(proc.stdout.strip())

    # Fallback when cache-ctl binary is not built yet
    files: list[Path] = []
    if target.is_file():
        files.append(target)
    elif target.is_dir():
        for root, _, fnames in os.walk(target):
            for fn in fnames:
                p = Path(root) / fn
                if p.is_file() and not p.is_symlink():
                    files.append(p)
    total_bytes = 0
    for f in files:
        try:
            if op == "warm":
                with f.open("rb") as fp:
                    while True:
                        blk = fp.read(1024 * 1024)
                        if not blk:
                            break
                        total_bytes += len(blk)
            elif op == "cold":
                fd = os.open(str(f), os.O_RDONLY)
                try:
                    st = os.fstat(fd)
                    total_bytes += st.st_size
                    if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
                        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                finally:
                    os.close(fd)
        except OSError:
            pass
    return {
        "op": op,
        "files": len(files),
        "bytes": total_bytes,
        "resident_pages": -1,
        "total_pages": -1,
        "residency_pct": 100.0 if op == "warm" else 0.0,
        "fallback": True,
    }


def timed_exec(
    cache_ctl: Path | None,
    binary: Path,
    args: list[str],
    target: str,
    threads: int,
    cpu_pin: str,
    cwd: Path,
    env: dict[str, str],
) -> ExecSample:
    """Execute one timed invocation, returning elapsed_ms, maxrss_kb, utime_ms, stime_ms, exit_code."""
    cpu_arg = cpu_pin if threads <= 1 else "all"
    target_args = [target] if target else []
    if cache_ctl is not None and cache_ctl.is_file() and os.access(cache_ctl, os.X_OK):
        cmd = [
            str(cache_ctl),
            "exec",
            "--cpu",
            cpu_arg,
            "--stdout",
            "/dev/null",
            "--stderr",
            "/dev/null",
            "--",
            str(binary),
            *args,
            *target_args,
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        rec = json.loads(proc.stdout.strip())
        return ExecSample(
            elapsed_ms=float(rec["elapsed_ms"]),
            maxrss_kb=int(rec["maxrss_kb"]),
            utime_ms=float(rec.get("utime_ms", 0.0)),
            stime_ms=float(rec.get("stime_ms", 0.0)),
            exit_code=int(rec["exit_code"]),
        )

    # Clean fallback: taskset + time.perf_counter_ns
    cmd = [str(binary), *args, *target_args]
    taskset = shutil.which("taskset")
    if taskset and threads <= 1 and cpu_pin not in ("all", "none", ""):
        cmd = [taskset, "-c", cpu_pin, *cmd]
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    t1 = time.perf_counter_ns()
    return ExecSample(
        elapsed_ms=(t1 - t0) / 1e6,
        maxrss_kb=0,
        utime_ms=0.0,
        stime_ms=0.0,
        exit_code=proc.returncode,
    )


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * p
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def summarize_samples(
    samples_ms: list[float],
    rss_vals: list[int],
    utime_vals: list[float],
    stime_vals: list[float],
    target_bytes: int,
) -> TimingStats:
    s = sorted(samples_ms)
    med = statistics.median(s)
    mean = statistics.fmean(s)
    q25 = percentile(s, 0.25)
    q75 = percentile(s, 0.75)
    iqr = q75 - q25
    abs_devs = sorted(abs(x - med) for x in s)
    mad = statistics.median(abs_devs)
    std = statistics.stdev(s) if len(s) >= 2 else 0.0
    cv_pct = (std / mean * 100.0) if mean > 0 else 0.0
    high_var = (cv_pct > 3.0) or (med > 0 and (mad / med) > 0.02)
    mib_s = (target_bytes / (1024.0 * 1024.0)) / (med / 1000.0) if med > 0 else 0.0
    rss_med = float(statistics.median(rss_vals)) if rss_vals else 0.0
    utime_med = float(statistics.median(utime_vals)) if utime_vals else 0.0
    stime_med = float(statistics.median(stime_vals)) if stime_vals else 0.0
    return TimingStats(
        samples_ms=[round(x, 4) for x in samples_ms],
        median_ms=med,
        mean_ms=mean,
        min_ms=s[0],
        p95_ms=percentile(s, 0.95),
        iqr_ms=iqr,
        mad_ms=mad,
        cv_pct=cv_pct,
        high_variance=high_var,
        throughput_mibs=mib_s,
        maxrss_kb_median=rss_med,
        utime_ms_median=utime_med,
        stime_ms_median=stime_med,
    )


def geomean_with_bootstrap_ci(
    ratios: list[float],
    resamples: int = 2000,
    seed: int = 20260401,
) -> tuple[float, float, float]:
    if not ratios:
        return 1.0, 1.0, 1.0
    logs = [math.log(max(r, 1e-12)) for r in ratios]
    gmean = math.exp(sum(logs) / len(logs))
    if len(ratios) == 1:
        return gmean, gmean, gmean

    rng = random.Random(seed)
    n = len(logs)
    boots: list[float] = []
    for _ in range(resamples):
        acc = 0.0
        for _ in range(n):
            acc += logs[rng.randrange(n)]
        boots.append(math.exp(acc / n))
    boots.sort()
    lo = percentile(boots, 0.025)
    hi = percentile(boots, 0.975)
    return gmean, lo, hi


def benchmark_query(
    query: dict[str, Any],
    expected_exit_code: int,
    mode: str,
    rounds: int,
    warmup: int,
    wg_bin: Path,
    rg_bin: Path,
    cache_ctl: Path | None,
    cpu_pin: str,
    cwd: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    qid = query["id"]
    args = list(query["args"])
    target_rel = query.get("target", "")
    target_path = (cwd / target_rel).resolve() if target_rel else cwd
    threads = int(query.get("threads", 1))
    target_bytes = compute_target_bytes(target_path, args=args, rg_bin=rg_bin, cwd=cwd, env=env) if target_rel else 0

    cache_info: dict[str, Any] = {}
    if mode == "warm":
        if target_rel:
            cache_info = run_cache_ctl_cache(cache_ctl, "warm", target_path)
        for _ in range(warmup):
            w_wg = timed_exec(cache_ctl, wg_bin, args, target_rel, threads, cpu_pin, cwd, env)
            if w_wg.exit_code != expected_exit_code:
                raise RuntimeError(
                    f"Warmup exit_code mismatch for {qid} (wg): got {w_wg.exit_code}, expected {expected_exit_code}"
                )
            w_rg = timed_exec(cache_ctl, rg_bin, args, target_rel, threads, cpu_pin, cwd, env)
            if w_rg.exit_code != expected_exit_code:
                raise RuntimeError(
                    f"Warmup exit_code mismatch for {qid} (rg): got {w_rg.exit_code}, expected {expected_exit_code}"
                )

    wg_samples: list[float] = []
    rg_samples: list[float] = []
    wg_rss: list[int] = []
    rg_rss: list[int] = []
    wg_utime: list[float] = []
    rg_utime: list[float] = []
    wg_stime: list[float] = []
    rg_stime: list[float] = []
    cold_res_max = 0.0

    # Balanced ABBA interleaving (Thue-Morse 4-cycle: AB, BA, BA, AB, ...)
    for r in range(rounds):
        order = ("wg", "rg") if (r % 4 in (0, 3)) else ("rg", "wg")
        for who in order:
            if mode == "cold" and target_rel:
                ci = run_cache_ctl_cache(cache_ctl, "cold", target_path)
                cold_res_max = max(cold_res_max, float(ci.get("residency_pct", 0.0)))
                cache_info = ci
            bpath = wg_bin if who == "wg" else rg_bin
            sample = timed_exec(cache_ctl, bpath, args, target_rel, threads, cpu_pin, cwd, env)
            if sample.exit_code != expected_exit_code:
                raise RuntimeError(
                    f"Timed run exit_code mismatch for {qid} ({who}, round {r + 1}/{rounds}): "
                    f"got {sample.exit_code}, expected {expected_exit_code}"
                )
            if who == "wg":
                wg_samples.append(sample.elapsed_ms)
                wg_rss.append(sample.maxrss_kb)
                wg_utime.append(sample.utime_ms)
                wg_stime.append(sample.stime_ms)
            else:
                rg_samples.append(sample.elapsed_ms)
                rg_rss.append(sample.maxrss_kb)
                rg_utime.append(sample.utime_ms)
                rg_stime.append(sample.stime_ms)

    wg_st = summarize_samples(wg_samples, wg_rss, wg_utime, wg_stime, target_bytes)
    rg_st = summarize_samples(rg_samples, rg_rss, rg_utime, rg_stime, target_bytes)
    speedup = (rg_st.median_ms / wg_st.median_ms) if wg_st.median_ms > 0 else 0.0

    return {
        "id": qid,
        "category": query["category"],
        "name": query["name"],
        "mode": mode,
        "threads": threads,
        "target": target_rel,
        "target_bytes": target_bytes,
        "cache_residency_pct": cold_res_max if mode == "cold" else float(cache_info.get("residency_pct", 100.0)),
        "wg": asdict(wg_st),
        "rg": asdict(rg_st),
        "speedup_rg_over_wg": speedup,
    }


def selftest_cache_ctl(cache_ctl: Path) -> int:
    """Verifies native `cache-ctl` warm/cold mincore residency and `exec` JSON telemetry."""
    print(f"=== cache-ctl Self-Test ({cache_ctl}) ===")
    if not (cache_ctl.is_file() and os.access(cache_ctl, os.X_OK)):
        print(f"FAIL: cache-ctl binary not found or not executable at {cache_ctl}", file=sys.stderr)
        return 1

    # Prefer a real disk-backed fixture file (opened strictly O_RDONLY) because `/tmp`
    # is often tmpfs where POSIX_FADV_DONTNEED cannot evict RAM-backed pages.
    disk_fixture = REPO_ROOT / "corpus" / "fixtures" / "boundaries" / "long_lines.txt"
    with tempfile.TemporaryDirectory(prefix="wg_cache_ctl_test_") as tmpdir:
        using_disk_fixture = disk_fixture.is_file()
        if using_disk_fixture:
            test_file = disk_fixture
            expected_size = test_file.stat().st_size
        else:
            test_file = Path(tmpdir) / "payload_256k.bin"
            payload = (b"libwebgrep-cache-ctl-selftest-0123456789abcdef\n" * 6000)[: 256 * 1024]
            test_file.write_bytes(payload)
            expected_size = len(payload)

        # 1. Warm subcommand -> expect 100.0% residency
        proc_warm = subprocess.run(
            [str(cache_ctl), "warm", str(test_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_warm.returncode != 0:
            print(f"FAIL: cache-ctl warm exited {proc_warm.returncode}: {proc_warm.stderr}", file=sys.stderr)
            return 1
        warm_rec = json.loads(proc_warm.stdout.strip())
        assert warm_rec["op"] == "warm", warm_rec
        assert warm_rec["files"] == 1, warm_rec
        assert warm_rec["bytes"] == expected_size, warm_rec
        assert warm_rec["total_pages"] > 0, warm_rec
        assert warm_rec["mincore_errors"] == 0, warm_rec
        assert warm_rec["residency_pct"] >= 99.0, warm_rec
        print(
            f"  [PASS] warm: {warm_rec['resident_pages']}/{warm_rec['total_pages']} pages "
            f"({warm_rec['residency_pct']:.1f}%)"
        )

        # 2. Cold subcommand -> expect 0.0% residency via fsync + POSIX_FADV_DONTNEED
        proc_cold = subprocess.run(
            [str(cache_ctl), "cold", str(test_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_cold.returncode != 0:
            print(f"FAIL: cache-ctl cold exited {proc_cold.returncode}: {proc_cold.stderr}", file=sys.stderr)
            return 1
        cold_rec = json.loads(proc_cold.stdout.strip())
        assert cold_rec["op"] == "cold", cold_rec
        assert cold_rec["files"] == 1, cold_rec
        assert cold_rec["bytes"] == expected_size, cold_rec
        assert cold_rec["total_pages"] > 0, cold_rec
        assert cold_rec["mincore_errors"] == 0, cold_rec
        if using_disk_fixture:
            assert cold_rec["resident_pages"] == 0 and cold_rec["residency_pct"] == 0.0, cold_rec
        print(
            f"  [PASS] cold: {cold_rec['resident_pages']}/{cold_rec['total_pages']} pages "
            f"({cold_rec['residency_pct']:.1f}%)"
        )

        # 3. Direct execve + CPU pin + rusage telemetry (exit 0)
        true_bin = shutil.which("true") or "/bin/true"
        proc_exec0 = subprocess.run(
            [
                str(cache_ctl),
                "exec",
                "--cpu",
                "0",
                "--stdout",
                "/dev/null",
                "--stderr",
                "/dev/null",
                "--",
                true_bin,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_exec0.returncode != 0:
            print(f"FAIL: cache-ctl exec true exited {proc_exec0.returncode}: {proc_exec0.stderr}", file=sys.stderr)
            return 1
        rec0 = json.loads(proc_exec0.stdout.strip())
        assert rec0["op"] == "exec", rec0
        assert rec0["exit_code"] == 0 and rec0["signal"] == 0, rec0
        assert rec0["elapsed_ns"] > 0 and rec0["elapsed_ms"] > 0.0, rec0
        assert rec0["maxrss_kb"] >= 0 and rec0["utime_ms"] >= 0.0 and rec0["stime_ms"] >= 0.0, rec0
        print(
            f"  [PASS] exec (rc=0): elapsed={rec0['elapsed_ms']:.3f}ms "
            f"utime={rec0['utime_ms']:.3f}ms stime={rec0['stime_ms']:.3f}ms maxrss={rec0['maxrss_kb']}KiB"
        )

        # 4. Direct execve non-zero exit code propagation (exit 1)
        false_bin = shutil.which("false") or "/bin/false"
        proc_exec1 = subprocess.run(
            [str(cache_ctl), "exec", "--cpu", "0", "--", false_bin],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_exec1.returncode != 0:
            print(f"FAIL: cache-ctl exec false exited {proc_exec1.returncode}", file=sys.stderr)
            return 1
        rec1 = json.loads(proc_exec1.stdout.strip())
        assert rec1["exit_code"] == 1 and rec1["signal"] == 0, rec1
        print(f"  [PASS] exec (rc=1): propagated exit_code={rec1['exit_code']}")

        # 5. Invalid CPU affinity spec rejection
        proc_bad = subprocess.run(
            [str(cache_ctl), "exec", "--cpu", "not-a-cpu", "--", true_bin],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        assert proc_bad.returncode == 2, proc_bad.returncode
        print(f"  [PASS] exec invalid --cpu rejected with rc={proc_bad.returncode}")

    print("=== cache-ctl Self-Test: ALL 5 CHECKS PASSED ===")
    return 0


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = report["meta"]
    lines.append("# libwebgrep (`wg-cli`) vs ripgrep (`rg`) Benchmark & Parity Report")
    lines.append("")
    lines.append(f"- **Host**: `{meta['platform']}` | Python `{meta['python']}`")
    lines.append(f"- **wg-cli**: `{meta['wg_bin']}`")
    lines.append(f"- **rg**: `{meta['rg_bin']}` ({meta.get('rg_version', 'unknown')})")
    lines.append(f"- **Cache helper**: `{meta['cache_ctl']}`")
    lines.append(f"- **Mode(s)**: `{', '.join(meta['modes'])}` | **Rounds**: `{meta['rounds']}` (ABBA interleaved)")
    lines.append(
        f"- **Output-Parity Oracle**: `{report['parity_summary']['passed']}/{report['parity_summary']['total']}` PASS"
    )
    lines.append("")

    for mode, mdata in report.get("results_by_mode", {}).items():
        summary = mdata["summary"]
        lines.append(f"## Mode: `{mode.upper()}`")
        lines.append("")
        lines.append(
            f"**Geometric Mean Speedup (`rg / wg`)**: **{summary['geomean_speedup']:.3f}x** "
            f"(95% bootstrap CI: `[{summary['ci95_low']:.3f}x, {summary['ci95_high']:.3f}x]`, "
            f"n={summary['count']} queries)"
        )
        lines.append("")
        lines.append(
            "| ID | Category | wg median (ms) | wg u/s (ms) | wg IQR/MAD (ms) | wg CV% | wg MiB/s | "
            "rg median (ms) | rg CV% | Speedup (rg/wg) | Flag |"
        )
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        for r in mdata["queries"]:
            wg = r["wg"]
            rg = r["rg"]
            flags: list[str] = []
            if wg["high_variance"]:
                flags.append("wg-CV>3%")
            if rg["high_variance"]:
                flags.append("rg-CV>3%")
            if mode == "cold" and r["cache_residency_pct"] > 0.5:
                flags.append(f"res={r['cache_residency_pct']:.1f}%")
            flag_str = ", ".join(flags) if flags else "OK"
            lines.append(
                f"| `{r['id']}` | `{r['category']}` | "
                f"{wg['median_ms']:.2f} | {wg['utime_ms_median']:.1f}/{wg['stime_ms_median']:.1f} | "
                f"{wg['iqr_ms']:.2f}/{wg['mad_ms']:.2f} | {wg['cv_pct']:.2f}% | "
                f"{wg['throughput_mibs']:.1f} | {rg['median_ms']:.2f} | {rg['cv_pct']:.2f}% | "
                f"**{r['speedup_rg_over_wg']:.2f}x** | {flag_str} |"
            )
        lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Rigorous output-parity oracle & ABBA warm/cold benchmark runner (wg-cli vs rg)."
    )
    p.add_argument("--queries", type=Path, default=DEFAULT_QUERIES, help="Path to query catalog JSON")
    p.add_argument("--category", action="append", default=[], help="Filter by category (repeatable or comma-separated)")
    p.add_argument("--id", default="", help="Filter query IDs containing this substring")
    p.add_argument("--mode", choices=["warm", "cold", "both"], default="warm", help="Page-cache isolation mode")
    p.add_argument("--rounds", type=int, default=5, help="ABBA rounds per query (default: 5)")
    p.add_argument("--warmup", type=int, default=1, help="Unmeasured warmup passes per binary in warm mode (default: 1)")
    p.add_argument("--wg-bin", type=Path, default=DEFAULT_WG_BIN, help="Path to wg-cli binary")
    p.add_argument("--rg-bin", type=Path, default=DEFAULT_RG_BIN, help="Path to rg binary")
    p.add_argument("--cache-ctl", type=Path, default=DEFAULT_CACHE_CTL, help="Path to native cache-ctl helper")
    p.add_argument("--cpu", default="2", help="CPU core list for 1T pinning (default: 2)")
    p.add_argument("--parity-only", action="store_true", help="Run output-parity oracle only without timing")
    p.add_argument(
        "--include-parity-only",
        action="store_true",
        help="Also time queries marked benchmark=false during timed benchmark runs",
    )
    p.add_argument(
        "--selftest-cache-ctl",
        action="store_true",
        help="Run self-test validating cache-ctl warm/cold mincore residency and exec JSON telemetry",
    )
    p.add_argument("--quick", action="store_true", help="Run only queries marked quick=true (and 3 rounds if default)")
    p.add_argument("--out-json", type=Path, default=None, help="Write structured JSON report to this path")
    p.add_argument("--out-md", type=Path, default=None, help="Write Markdown report to this path")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    ns = parse_args(argv)
    cwd = REPO_ROOT

    cache_ctl = ns.cache_ctl if ns.cache_ctl.is_absolute() else (cwd / ns.cache_ctl).resolve()
    if ns.selftest_cache_ctl:
        return selftest_cache_ctl(cache_ctl)

    wg_bin = ns.wg_bin if ns.wg_bin.is_absolute() else (cwd / ns.wg_bin).resolve()
    rg_bin = ns.rg_bin if ns.rg_bin.is_absolute() else (cwd / ns.rg_bin).resolve()
    queries_path = ns.queries if ns.queries.is_absolute() else (cwd / ns.queries).resolve()

    if not wg_bin.is_file():
        print(f"ERROR: wg-cli binary not found at {wg_bin}", file=sys.stderr)
        return 2
    if not rg_bin.is_file():
        print(f"ERROR: rg binary not found at {rg_bin}", file=sys.stderr)
        return 2
    if not queries_path.is_file():
        print(f"ERROR: queries catalog not found at {queries_path}", file=sys.stderr)
        return 2

    catalog = json.loads(queries_path.read_text(encoding="utf-8"))
    queries: list[dict[str, Any]] = catalog["queries"]

    # Apply filters
    cats: set[str] = set()
    for c in ns.category:
        for part in c.split(","):
            part = part.strip()
            if part:
                cats.add(part)
    if cats:
        queries = [q for q in queries if q["category"] in cats]
    if ns.id:
        queries = [q for q in queries if ns.id in q["id"]]
    if ns.quick:
        queries = [q for q in queries if q.get("quick", False)]
        if "--rounds" not in argv:
            ns.rounds = 3

    if not queries:
        print("ERROR: no queries matched the given filters.", file=sys.stderr)
        return 2

    # Check targets exist (empty target allowed for e.g. `--type-list`)
    missing_targets = [
        q["target"]
        for q in queries
        if q.get("target") and not (cwd / q["target"]).exists()
    ]
    if missing_targets:
        uniq = sorted(set(missing_targets))
        print(
            "ERROR: missing corpus targets (run `python3 gen/generate_corpus.py --tier all` first):\n  - "
            + "\n  - ".join(uniq),
            file=sys.stderr,
        )
        return 2

    env = clean_env()
    rg_ver = ""
    try:
        rg_ver = subprocess.check_output([str(rg_bin), "--version"], text=True).splitlines()[0].strip()
    except Exception:
        rg_ver = "unknown"

    use_cache_ctl = cache_ctl if (cache_ctl.is_file() and os.access(cache_ctl, os.X_OK)) else None
    modes = ["warm", "cold"] if ns.mode == "both" else [ns.mode]

    # Output-Parity Oracle ALWAYS checks every filtered query (both benchmark=true and benchmark=false)
    print(f"=== Output-Parity Oracle ({len(queries)} queries): wg-cli vs {rg_ver} ===")
    parity_results: list[ParityResult] = []
    parity_by_id: dict[str, ParityResult] = {}
    parity_failures = 0
    for q in queries:
        pr = check_parity(q, wg_bin, rg_bin, cwd, env)
        parity_results.append(pr)
        parity_by_id[pr.query_id] = pr
        status = "PASS" if pr.passed else "FAIL"
        tag = "" if q.get("benchmark", True) else " [parity-only]"
        print(
            f"  [{status}] {pr.query_id:<28s} rc={pr.wg_exit} lines={pr.wg_lines:<8d} "
            f"bytes={pr.wg_bytes:<10d} sha256={pr.wg_sha256[:12]}{tag}"
        )
        if not pr.passed:
            parity_failures += 1
            print(f"         MISMATCH: {pr.diff_summary}", file=sys.stderr)

    if parity_failures > 0:
        print(
            f"\nFATAL: Output-Parity Oracle FAILED on {parity_failures}/{len(queries)} queries. "
            "Refusing to report invalid benchmark timings.",
            file=sys.stderr,
        )
        return 1

    print(f"=== Output-Parity Oracle: {len(queries)}/{len(queries)} PASSED ===\n")

    bench_queries = (
        queries
        if ns.include_parity_only
        else [q for q in queries if q.get("benchmark", True)]
    )

    report: dict[str, Any] = {
        "meta": {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "wg_bin": str(wg_bin),
            "rg_bin": str(rg_bin),
            "rg_version": rg_ver,
            "cache_ctl": str(use_cache_ctl) if use_cache_ctl else "fallback(taskset+perf_counter_ns)",
            "modes": modes if not ns.parity_only else [],
            "rounds": ns.rounds,
            "warmup": ns.warmup,
            "cpu_pin": ns.cpu,
            "include_parity_only": ns.include_parity_only,
        },
        "parity_summary": {
            "total": len(parity_results),
            "passed": len(parity_results) - parity_failures,
            "failed": parity_failures,
        },
        "parity": [asdict(pr) for pr in parity_results],
        "results_by_mode": {},
    }

    if not ns.parity_only:
        skipped = len(queries) - len(bench_queries)
        if skipped > 0:
            print(f"Note: Skipping {skipped} parity-only queries (benchmark=false); pass --include-parity-only to time them.\n")
        if not bench_queries:
            print("No benchmarkable queries selected after filtering benchmark=false.")
        else:
            for mode in modes:
                print(f"=== Running ABBA Benchmark ({mode.upper()}, {ns.rounds} rounds, {len(bench_queries)} queries) ===")
                mode_rows: list[dict[str, Any]] = []
                for q in bench_queries:
                    expected_rc = parity_by_id[q["id"]].wg_exit
                    row = benchmark_query(
                        q,
                        expected_exit_code=expected_rc,
                        mode=mode,
                        rounds=ns.rounds,
                        warmup=ns.warmup,
                        wg_bin=wg_bin,
                        rg_bin=rg_bin,
                        cache_ctl=use_cache_ctl,
                        cpu_pin=ns.cpu,
                        cwd=cwd,
                        env=env,
                    )
                    mode_rows.append(row)
                    wg_r = row["wg"]
                    rg_r = row["rg"]
                    warn = " [CV>3%!]" if (wg_r["high_variance"] or rg_r["high_variance"]) else ""
                    print(
                        f"  {row['id']:<28s} wg={wg_r['median_ms']:7.2f}ms "
                        f"(u={wg_r['utime_ms_median']:5.1f} s={wg_r['stime_ms_median']:4.1f} CV {wg_r['cv_pct']:4.1f}%, {wg_r['throughput_mibs']:6.1f} MiB/s) | "
                        f"rg={rg_r['median_ms']:7.2f}ms (CV {rg_r['cv_pct']:4.1f}%) | "
                        f"rg/wg={row['speedup_rg_over_wg']:5.2f}x{warn}"
                    )

                ratios = [r["speedup_rg_over_wg"] for r in mode_rows if r["speedup_rg_over_wg"] > 0]
                gmean, ci_lo, ci_hi = geomean_with_bootstrap_ci(ratios)
                by_cat: dict[str, dict[str, Any]] = {}
                for cat in sorted({r["category"] for r in mode_rows}):
                    c_ratios = [r["speedup_rg_over_wg"] for r in mode_rows if r["category"] == cat and r["speedup_rg_over_wg"] > 0]
                    cg, clo, chi = geomean_with_bootstrap_ci(c_ratios)
                    by_cat[cat] = {
                        "count": len(c_ratios),
                        "geomean_speedup": cg,
                        "ci95_low": clo,
                        "ci95_high": chi,
                    }

                report["results_by_mode"][mode] = {
                    "summary": {
                        "count": len(mode_rows),
                        "geomean_speedup": gmean,
                        "ci95_low": ci_lo,
                        "ci95_high": ci_hi,
                        "by_category": by_cat,
                    },
                    "queries": mode_rows,
                }
                print(
                    f"\n>>> [{mode.upper()}] Overall Geometric Mean Speedup (rg/wg): "
                    f"{gmean:.3f}x (95% bootstrap CI: [{ci_lo:.3f}x, {ci_hi:.3f}x])\n"
                )

    if ns.out_json:
        ns.out_json.parent.mkdir(parents=True, exist_ok=True)
        ns.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON report: {ns.out_json}")

    if ns.out_md:
        ns.out_md.parent.mkdir(parents=True, exist_ok=True)
        ns.out_md.write_text(render_markdown(report) + "\n", encoding="utf-8")
        print(f"Wrote Markdown report: {ns.out_md}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
