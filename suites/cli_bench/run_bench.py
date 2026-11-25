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
    pinning (`sched_setaffinity`) and `CLOCK_MONOTONIC_RAW` + `wait4` rusage.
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


def compute_target_bytes(target: Path) -> int:
    if target.is_file():
        return target.stat().st_size
    total = 0
    if target.is_dir():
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
    cmd = [str(binary), *args, target]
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
    target = query["target"]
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
) -> tuple[float, int, int]:
    """Execute one timed invocation, returning (elapsed_ms, maxrss_kb, exit_code)."""
    cpu_arg = cpu_pin if threads <= 1 else "all"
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
            target,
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
        return float(rec["elapsed_ms"]), int(rec["maxrss_kb"]), int(rec["exit_code"])

    # Clean fallback: taskset + time.perf_counter_ns
    cmd = [str(binary), *args, target]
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
    return (t1 - t0) / 1e6, 0, proc.returncode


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


def summarize_samples(samples_ms: list[float], rss_vals: list[int], target_bytes: int) -> TimingStats:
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
    args = list(query["args"])
    target_rel = query["target"]
    target_path = (cwd / target_rel).resolve()
    threads = int(query.get("threads", 1))
    target_bytes = compute_target_bytes(target_path)

    cache_info: dict[str, Any] = {}
    if mode == "warm":
        cache_info = run_cache_ctl_cache(cache_ctl, "warm", target_path)
        for _ in range(warmup):
            timed_exec(cache_ctl, wg_bin, args, target_rel, threads, cpu_pin, cwd, env)
            timed_exec(cache_ctl, rg_bin, args, target_rel, threads, cpu_pin, cwd, env)

    wg_samples: list[float] = []
    rg_samples: list[float] = []
    wg_rss: list[int] = []
    rg_rss: list[int] = []
    cold_res_max = 0.0

    # Balanced ABBA interleaving (Thue-Morse 4-cycle: AB, BA, BA, AB, ...)
    for r in range(rounds):
        order = ("wg", "rg") if (r % 4 in (0, 3)) else ("rg", "wg")
        for who in order:
            if mode == "cold":
                ci = run_cache_ctl_cache(cache_ctl, "cold", target_path)
                cold_res_max = max(cold_res_max, float(ci.get("residency_pct", 0.0)))
                cache_info = ci
            bpath = wg_bin if who == "wg" else rg_bin
            ms, rss, _ = timed_exec(cache_ctl, bpath, args, target_rel, threads, cpu_pin, cwd, env)
            if who == "wg":
                wg_samples.append(ms)
                wg_rss.append(rss)
            else:
                rg_samples.append(ms)
                rg_rss.append(rss)

    wg_st = summarize_samples(wg_samples, wg_rss, target_bytes)
    rg_st = summarize_samples(rg_samples, rg_rss, target_bytes)
    speedup = (rg_st.median_ms / wg_st.median_ms) if wg_st.median_ms > 0 else 0.0

    return {
        "id": query["id"],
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
            "| ID | Category | wg median (ms) | wg IQR/MAD (ms) | wg CV% | wg MiB/s | "
            "rg median (ms) | rg CV% | Speedup (rg/wg) | Flag |"
        )
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---|")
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
                f"{wg['median_ms']:.2f} | {wg['iqr_ms']:.2f}/{wg['mad_ms']:.2f} | {wg['cv_pct']:.2f}% | "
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
    p.add_argument("--quick", action="store_true", help="Run only queries marked quick=true (and 3 rounds if default)")
    p.add_argument("--out-json", type=Path, default=None, help="Write structured JSON report to this path")
    p.add_argument("--out-md", type=Path, default=None, help="Write Markdown report to this path")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    ns = parse_args(argv)
    cwd = REPO_ROOT

    wg_bin = ns.wg_bin if ns.wg_bin.is_absolute() else (cwd / ns.wg_bin).resolve()
    rg_bin = ns.rg_bin if ns.rg_bin.is_absolute() else (cwd / ns.rg_bin).resolve()
    cache_ctl = ns.cache_ctl if ns.cache_ctl.is_absolute() else (cwd / ns.cache_ctl).resolve()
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

    # Check targets exist
    missing_targets = [q["target"] for q in queries if not (cwd / q["target"]).exists()]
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

    print(f"=== Output-Parity Oracle ({len(queries)} queries): wg-cli vs {rg_ver} ===")
    parity_results: list[ParityResult] = []
    parity_failures = 0
    for q in queries:
        pr = check_parity(q, wg_bin, rg_bin, cwd, env)
        parity_results.append(pr)
        status = "PASS" if pr.passed else "FAIL"
        print(
            f"  [{status}] {pr.query_id:<28s} rc={pr.wg_exit} lines={pr.wg_lines:<8d} "
            f"bytes={pr.wg_bytes:<10d} sha256={pr.wg_sha256[:12]}"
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
        for mode in modes:
            print(f"=== Running ABBA Benchmark ({mode.upper()}, {ns.rounds} rounds, {len(queries)} queries) ===")
            mode_rows: list[dict[str, Any]] = []
            for q in queries:
                row = benchmark_query(
                    q,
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
                    f"  {row['id']:<28s} wg={wg_r['median_ms']:7.2f}ms (CV {wg_r['cv_pct']:4.1f}%, {wg_r['throughput_mibs']:6.1f} MiB/s) | "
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
