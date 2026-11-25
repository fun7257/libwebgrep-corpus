#!/usr/bin/env python3
"""
Rigorous CLI Output-Parity Oracle & ABBA Warm/Cold Benchmark Runner
comparing libwebgrep (`wg-cli`) against ripgrep (`rg 16.0.0`).

Methodology:
  - Hard Output-Parity Oracle before timing every query (exit code, stderr
    presence parity, line count, byte count, trailing-delimiter invariant,
    canonicalized SHA-256 hash). Any mismatch hard-fails the run.
  - Strict delimiter-based canonicalizer (never `bytes.splitlines()`), with
    per-file block sorting for parallel multi-file walks that preserves exact
    intra-file line order and `--` context group separator placement.
  - Native OS page-cache isolation via `cache-ctl`:
      * warm: sequential read + mincore(2) residency reporting + unmeasured warmup
      * cold: preflight `fstatfs` tmpfs guard + `posix_fadvise(DONTNEED)` +
        `mincore(2)` verification (<=1.0%), followed by single-pass `--evict-only`
        eviction inside timed rounds so VFS slabs aren't re-warmed before `exec`.
  - Balanced 4-round Thue-Morse ABBA interleaving (`AB, BA, BA, AB`, enforcing
    `rounds % 4 == 0`) to cancel linear and quadratic thermal/frequency drift.
  - Direct `execve` via `cache-ctl exec` (zero `/bin/sh` overhead) with CPU
    pinning (`sched_setaffinity` applied before `fork()` + `t0`), physical-core
    multi-thread pinning (`--cpu-mt`), and `CLOCK_MONOTONIC_RAW` + `wait4`
    rusage (`maxrss_kb`, `utime_ms`, `stime_ms`).
  - Non-parametric statistics: median, IQR, MAD, CV% (flagging >3%), throughput
    (MiB/s), speedup ratio (rg/wg), overall + compressed/uncompressed +
    per-category geometric means with 95% bootstrap confidence intervals.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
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
DEFAULT_RG_BIN = Path("/usr/bin/rg") if Path("/usr/bin/rg").is_file() else Path(shutil.which("rg") or "/usr/bin/rg")
DEFAULT_CACHE_CTL = REPO_ROOT / "zig-out" / "bin" / "cache-ctl"

_RE_MATCH_LINE_NUM = re.compile(rb"^([^\n:]+):[0-9]+:")
_RE_COUNT_LINE = re.compile(rb"^([^\n:]+):[0-9]+\r?\n?$")
_RE_MATCH_COLON = re.compile(rb"^([^\n:]+):")
_RE_CTX_LINE_NUM = re.compile(rb"^([^\n]+?)-[0-9]+-")
_RE_CTX_HYPHEN = re.compile(rb"^([^\n-]+)-")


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
    wg_stderr_nonempty: bool = False
    rg_stderr_nonempty: bool = False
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
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_cpu_list_str(spec: str) -> list[int]:
    cpus: list[int] = []
    for part in spec.strip().split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            cpus.extend(range(int(lo_s), int(hi_s) + 1))
        else:
            cpus.append(int(part))
    return cpus


def detect_physical_cores() -> list[int]:
    """Auto-detect one logical CPU per physical core from Linux sysfs topology."""
    cpu_root = Path("/sys/devices/system/cpu")
    if not cpu_root.is_dir():
        return []

    allowed: set[int] | None = None
    if hasattr(os, "sched_getaffinity"):
        try:
            allowed = set(os.sched_getaffinity(0))
        except OSError:
            allowed = None

    seen_groups: set[tuple[int, ...]] = set()
    phys_cores: list[int] = []

    cpu_dirs: list[tuple[int, Path]] = []
    for entry in cpu_root.iterdir():
        name = entry.name
        if name.startswith("cpu") and name[3:].isdigit():
            cid = int(name[3:])
            if allowed is None or cid in allowed:
                cpu_dirs.append((cid, entry))

    for cid, cdir in sorted(cpu_dirs):
        sib_file = cdir / "topology" / "thread_siblings_list"
        if not sib_file.is_file():
            sib_file = cdir / "topology" / "core_cpus_list"
        if sib_file.is_file():
            try:
                sibs = tuple(sorted(_parse_cpu_list_str(sib_file.read_text(encoding="utf-8"))))
            except (OSError, ValueError):
                sibs = (cid,)
        else:
            sibs = (cid,)
        if sibs and sibs not in seen_groups:
            seen_groups.add(sibs)
            # Pick the lowest allowed sibling in this physical core
            pick = next((c for c in sibs if allowed is None or c in allowed), cid)
            phys_cores.append(pick)

    return sorted(phys_cores)


def resolve_mt_cpu_spec(cpu_mt_arg: str, threads: int, phys_cores: list[int]) -> str:
    """Resolve multi-threaded CPU affinity list (pinning to physical cores by default)."""
    if cpu_mt_arg not in ("", "auto"):
        return cpu_mt_arg
    if phys_cores:
        count = max(1, min(threads, len(phys_cores)))
        return ",".join(str(c) for c in phys_cores[:count])
    return "all"


def collect_host_provenance(cwd: Path, tier: str | None) -> dict[str, Any]:
    """Collect CPU model, governor, SMT status, physical topology, and manifest SHA-256."""
    cpu_model = platform.processor() or "unknown"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        try:
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    cpu_model = line.split(":", 1)[1].strip()
                    break
        except OSError:
            pass

    governor = "unknown"
    gov_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    if gov_path.is_file():
        try:
            governor = gov_path.read_text(encoding="utf-8").strip()
        except OSError:
            pass

    smt_status = "unknown"
    smt_path = Path("/sys/devices/system/cpu/smt/active")
    if smt_path.is_file():
        try:
            val = smt_path.read_text(encoding="utf-8").strip()
            smt_status = "on" if val == "1" else ("off" if val == "0" else val)
        except OSError:
            pass

    phys_cores = detect_physical_cores()

    manifests: dict[str, str] = {}
    manifest_dir = cwd / "corpus" / "manifests"
    candidates = ["fixtures.manifest.json"]
    if tier in ("smoke", "standard", "large"):
        candidates.append(f"{tier}.manifest.json")
    elif tier is None:
        candidates.append("standard.manifest.json")
    for name in candidates:
        mp = manifest_dir / name
        if mp.is_file():
            try:
                manifests[name] = _sha256_file(mp)
            except OSError:
                pass

    return {
        "cpu_model": cpu_model,
        "cpu_logical_count": os.cpu_count() or 0,
        "cpu_physical_cores": phys_cores,
        "scaling_governor": governor,
        "smt_status": smt_status,
        "manifest_sha256": manifests,
    }


def _extract_walk_filter_args(args: list[str]) -> list[str]:
    """Extracts file-filtering flags relevant to `--files` enumeration."""
    out: list[str] = []
    value_flags = {"-t", "--type", "-T", "--type-not", "-g", "--glob", "--iglob", "--max-depth", "--max-filesize"}
    bool_flags = {
        "--hidden",
        "-.",
        "--no-ignore",
        "--no-ignore-vcs",
        "--no-ignore-dot",
        "-L",
        "--follow",
        "-u",
        "-uu",
        "-uuu",
        "--unrestricted",
    }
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


def _has_explicit_sort_flag(args: list[str] | None) -> bool:
    if not args:
        return False
    for a in args:
        if a == "--":
            break
        if a in ("--sort", "--sortr") or a.startswith("--sort=") or a.startswith("--sortr="):
            return True
    return False


def _has_null_flag(args: list[str] | None) -> bool:
    if not args:
        return False
    for a in args:
        if a == "--":
            break
        if a in ("-0", "--null"):
            return True
    return False


def _is_path_list_mode(args: list[str] | None) -> bool:
    if not args:
        return False
    for a in args:
        if a == "--":
            break
        if a in ("-l", "--files-with-matches", "--files", "--files-without-match"):
            return True
    return False


def _split_strict(raw: bytes, delim: bytes) -> list[bytes]:
    """Split strictly on `delim` (never Python's `splitlines()`), preserving every byte."""
    if not raw:
        return []
    parts = raw.split(delim)
    records: list[bytes] = []
    last_idx = len(parts) - 1
    for idx, chunk in enumerate(parts):
        if idx < last_idx:
            records.append(chunk + delim)
        elif chunk:
            records.append(chunk)
    return records


def _extract_record_path_key(
    rec: bytes,
    current_path: bytes | None,
    null_flag: bool,
    path_list_mode: bool,
    delim: bytes,
) -> bytes:
    """Extract the file-path key from an output record without breaking intra-file continuity."""
    if path_list_mode:
        return rec[:-len(delim)] if rec.endswith(delim) else rec

    if null_flag and b"\x00" in rec:
        return rec.split(b"\x00", 1)[0]

    # Fast path: preserve continuity with the active file block (handles paths containing '-' cleanly).
    if current_path is not None:
        clen = len(current_path)
        if len(rec) > clen and rec.startswith(current_path) and rec[clen : clen + 1] in (b":", b"-", b"\x00"):
            return current_path

    # Match line with line number: `<path>:<digits>:...`
    m = _RE_MATCH_LINE_NUM.match(rec)
    if m:
        return m.group(1)

    # Multi-file count line: `<path>:<digits>\n`
    m = _RE_COUNT_LINE.match(rec)
    if m:
        return m.group(1)

    # Context line with line number: `<path>-<digits>-...`
    m = _RE_CTX_LINE_NUM.match(rec)
    if m:
        return m.group(1)

    # Generic colon-prefixed match line: `<path>:<text>`
    m = _RE_MATCH_COLON.match(rec)
    if m:
        return m.group(1)

    # Generic context line without line number: `<path>-<text>`
    m = _RE_CTX_HYPHEN.match(rec)
    if m:
        return m.group(1)

    return rec


def canonicalize_output(
    raw: bytes,
    sort_output: bool,
    args: list[str] | None = None,
) -> tuple[int, int, str, list[bytes]]:
    """Canonicalize raw CLI stdout bytes for deterministic parity comparison.

    - Strictly splits on `b"\\n"` (or `b"\\x00"` when `-0`/`--null` is passed on
      path-list queries), NEVER `bytes.splitlines()` (which corrupts bare `\\r`,
      `\\v`, `\\f`, `\\x1c-\\x1e`).
    - Raises `ValueError` if `sort_output=True` is combined with `--sort`/`--sortr`.
    - When `sort_output=True`, groups contiguous lines by file path and sorts
      WHOLE file blocks by path key, preserving:
        * exact intra-file line order,
        * exact intra-file `--\\n` context group separators,
        * uniform inter-file `--\\n` separators (while catching leading,
          trailing, missing, or misplaced `--\\n` separators),
        * non-contiguous / interleaved file blocks (never falsely merged), and
        * trailing-delimiter invariants.
    """
    if sort_output and _has_explicit_sort_flag(args):
        raise ValueError(
            "Invalid query configuration: sort_output=True cannot be combined with --sort or --sortr in args"
        )

    if not raw:
        return 0, 0, hashlib.sha256(b"").hexdigest(), []

    null_flag = _has_null_flag(args)
    path_list_mode = _is_path_list_mode(args)
    # For `-0` / `--null`: `--files` and `-l` terminate records with NUL;
    # line/count outputs use NUL after the path and LF at record end.
    delim = b"\x00" if (null_flag and path_list_mode) else b"\n"
    records = _split_strict(raw, delim)

    if not sort_output:
        digest = hashlib.sha256(raw).hexdigest()
        return len(records), len(raw), digest, records

    if path_list_mode:
        # Pure path list (-l / --files): sort records while preserving missing-delimiter distinctions.
        sorted_recs = sorted(records, key=lambda r: (r[:-len(delim)] if r.endswith(delim) else r, r.endswith(delim)))
        canon = b"".join(sorted_recs)
        h = hashlib.sha256()
        h.update(b"PATHLIST\x00")
        for r in sorted_recs:
            h.update(f"{len(r)}:".encode("ascii"))
            h.update(r)
        return len(sorted_recs), len(canon), h.hexdigest(), sorted_recs

    # Per-file block canonicalization preserving intra-file line order and `--\n` separators.
    blocks: list[tuple[bytes, list[bytes]]] = []
    leading_seps: list[bytes] = []
    pending_seps: list[bytes] = []
    inter_seps: list[list[bytes]] = []

    for rec in records:
        if rec == b"--\n" or rec == b"--":
            if not blocks:
                leading_seps.append(rec)
            else:
                pending_seps.append(rec)
            continue

        cur_path = blocks[-1][0] if blocks else None
        path_key = _extract_record_path_key(rec, cur_path, null_flag, path_list_mode=False, delim=delim)
        if blocks and blocks[-1][0] == path_key:
            # Same contiguous file block: any pending `--` is an INTRA-FILE separator!
            if pending_seps:
                blocks[-1][1].extend(pending_seps)
                pending_seps = []
            blocks[-1][1].append(rec)
        else:
            if blocks:
                inter_seps.append(pending_seps)
                pending_seps = []
            blocks.append((path_key, [rec]))

    trailing_seps = pending_seps

    # Detect non-contiguous (interleaved) output for the same file path: never silently merge!
    unique_paths = {p for p, _ in blocks}
    has_interleaved_blocks = len(unique_paths) != len(blocks)

    if has_interleaved_blocks:
        # Keep exact record order and salt digest so interleaved output cannot match contiguous output.
        canon = raw
        h = hashlib.sha256()
        h.update(b"INTERLEAVED\x00")
        for r in records:
            h.update(f"{len(r)}:".encode("ascii"))
            h.update(r)
        return len(records), len(canon), h.hexdigest(), records

    # Check if inter-file separators are uniform across every boundary between distinct file blocks.
    uniform_inter_sep: list[bytes] | None = None
    if not inter_seps:
        uniform_inter_sep = []
    else:
        first_sep = inter_seps[0]
        if all(s == first_sep for s in inter_seps):
            uniform_inter_sep = first_sep

    sorted_blocks = sorted(blocks, key=lambda b: b[0])

    flat: list[bytes] = []
    flat.extend(leading_seps)
    if uniform_inter_sep is not None:
        for idx, (_, blk_lines) in enumerate(sorted_blocks):
            if idx > 0 and uniform_inter_sep:
                flat.extend(uniform_inter_sep)
            flat.extend(blk_lines)
    else:
        # Non-uniform inter-file separators (e.g., missing/extra `--` between some files):
        # preserve anomaly explicitly so it can NEVER match a clean uniform output.
        for idx, (_, blk_lines) in enumerate(blocks):
            if idx > 0 and inter_seps[idx - 1]:
                flat.extend(inter_seps[idx - 1])
            flat.extend(blk_lines)
    flat.extend(trailing_seps)

    canon = b"".join(flat)
    h = hashlib.sha256()
    h.update(b"BLOCKS\x00" if uniform_inter_sep is not None else b"NONUNIFORM_SEP\x00")
    h.update(f"lead={len(leading_seps)};trail={len(trailing_seps)};".encode("ascii"))
    for r in flat:
        h.update(f"{len(r)}:".encode("ascii"))
        h.update(r)
    return len(flat), len(canon), h.hexdigest(), flat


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

    wg_lines_n, wg_bytes, wg_sha, wg_lines = canonicalize_output(wg_out, sort_out, args=args)
    rg_lines_n, rg_bytes, rg_sha, rg_lines = canonicalize_output(rg_out, sort_out, args=args)

    wg_has_err = len(wg_err.strip()) > 0
    rg_has_err = len(rg_err.strip()) > 0
    stderr_ok = wg_has_err == rg_has_err

    # On exit code 2 (fatal CLI / regex / IO error), enforce non-empty stderr AND empty stdout on both.
    rc2_ok = True
    if wg_rc == 2 or rg_rc == 2:
        rc2_ok = (
            wg_rc == 2
            and rg_rc == 2
            and wg_has_err
            and rg_has_err
            and wg_out == b""
            and rg_out == b""
        )

    # Trailing delimiter invariant on non-empty stdout
    delim = b"\x00" if (_has_null_flag(args) and _is_path_list_mode(args)) else b"\n"
    trailing_ok = (not wg_out and not rg_out) or (wg_out.endswith(delim) == rg_out.endswith(delim))

    passed = (
        wg_rc == rg_rc
        and wg_lines_n == rg_lines_n
        and wg_bytes == rg_bytes
        and wg_sha == rg_sha
        and stderr_ok
        and rc2_ok
        and trailing_ok
    )

    diff_summary = ""
    if not passed:
        parts = []
        if wg_rc != rg_rc:
            parts.append(f"exit_code wg={wg_rc} vs rg={rg_rc}")
        if not stderr_ok:
            parts.append(f"stderr_nonempty wg={wg_has_err} vs rg={rg_has_err}")
        if not rc2_ok:
            parts.append(
                f"rc2_contract(wg_rc={wg_rc},rg_rc={rg_rc},wg_err={wg_has_err},rg_err={rg_has_err},"
                f"wg_out_len={len(wg_out)},rg_out_len={len(rg_out)})"
            )
        if not trailing_ok:
            parts.append(
                f"trailing_delim wg={wg_out.endswith(delim)} vs rg={rg_out.endswith(delim)}"
            )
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
        wg_stderr_nonempty=wg_has_err,
        rg_stderr_nonempty=rg_has_err,
        diff_summary=diff_summary,
    )


def run_cache_ctl_cache(
    cache_ctl: Path | None,
    op: str,
    target: Path,
    evict_only: bool = False,
    allow_tmpfs: bool = False,
) -> dict[str, Any]:
    if cache_ctl is not None and cache_ctl.is_file() and os.access(cache_ctl, os.X_OK):
        cmd = [str(cache_ctl), op]
        if op == "cold":
            if evict_only:
                cmd.append("--evict-only")
            if allow_tmpfs:
                cmd.append("--allow-tmpfs")
        cmd.append(str(target))
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"cache-ctl {op} failed (rc={proc.returncode}) on {target}: {proc.stderr.strip()}"
            )
        return json.loads(proc.stdout.strip())

    # Portable fallback when native cache-ctl binary is unavailable (e.g., non-Linux host)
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
        "evict_only": evict_only,
        "files": len(files),
        "bytes": total_bytes,
        "resident_pages": None,
        "total_pages": None,
        "residency_pct": None,
        "fallback": True,
    }


def warm_binary_pages(cache_ctl: Path | None, wg_bin: Path, rg_bin: Path) -> None:
    """Pre-read wg-cli and rg executable bytes into page cache once before cold runs."""
    for bp in (wg_bin, rg_bin):
        real_bp = bp.resolve()
        if not real_bp.is_file():
            continue
        if cache_ctl is not None and cache_ctl.is_file() and os.access(cache_ctl, os.X_OK):
            try:
                run_cache_ctl_cache(cache_ctl, "warm", real_bp)
                continue
            except RuntimeError:
                pass
        try:
            with real_bp.open("rb") as fp:
                while fp.read(1024 * 1024):
                    pass
        except OSError:
            pass


def timed_exec(
    cache_ctl: Path | None,
    binary: Path,
    args: list[str],
    target: str,
    threads: int,
    cpu_pin: str,
    cpu_mt_spec: str,
    cwd: Path,
    env: dict[str, str],
) -> ExecSample:
    """Execute one timed invocation, returning elapsed_ms, maxrss_kb, utime_ms, stime_ms, exit_code."""
    cpu_arg = cpu_pin if threads <= 1 else cpu_mt_spec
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
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"cache-ctl exec failed (rc={proc.returncode}) for {binary}: {proc.stderr.strip()}"
            )
        rec = json.loads(proc.stdout.strip())
        return ExecSample(
            elapsed_ms=float(rec["elapsed_ms"]),
            maxrss_kb=int(rec["maxrss_kb"]),
            utime_ms=float(rec.get("utime_ms", 0.0)),
            stime_ms=float(rec.get("stime_ms", 0.0)),
            exit_code=int(rec["exit_code"]),
        )

    cmd = [str(binary), *args, *target_args]
    taskset = shutil.which("taskset")
    if taskset and cpu_arg not in ("all", "none", ""):
        cmd = [taskset, "-c", cpu_arg, *cmd]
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


def _summarize_ratio_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ratios = [r["speedup_rg_over_wg"] for r in rows if r["speedup_rg_over_wg"] > 0]
    gmean, ci_lo, ci_hi = geomean_with_bootstrap_ci(ratios)
    return {
        "count": len(ratios),
        "geomean_speedup": gmean,
        "ci95_low": ci_lo,
        "ci95_high": ci_hi,
    }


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
    cpu_mt_arg: str,
    phys_cores: list[int],
    allow_tmpfs: bool,
    cwd: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    qid = query["id"]
    args = list(query["args"])
    target_rel = query.get("target", "")
    target_path = (cwd / target_rel).resolve() if target_rel else cwd
    threads = int(query.get("threads", 1))
    cpu_mt_spec = resolve_mt_cpu_spec(cpu_mt_arg, threads, phys_cores)
    target_bytes = compute_target_bytes(target_path, args=args, rg_bin=rg_bin, cwd=cwd, env=env) if target_rel else 0

    cache_info: dict[str, Any] = {}
    preflight_residency_pct: float | None = None

    if mode == "warm":
        if target_rel:
            cache_info = run_cache_ctl_cache(cache_ctl, "warm", target_path)
            preflight_residency_pct = cache_info.get("residency_pct")
        for _ in range(warmup):
            w_wg = timed_exec(cache_ctl, wg_bin, args, target_rel, threads, cpu_pin, cpu_mt_spec, cwd, env)
            if w_wg.exit_code != expected_exit_code:
                raise RuntimeError(
                    f"Warmup exit_code mismatch for {qid} (wg): got {w_wg.exit_code}, expected {expected_exit_code}"
                )
            w_rg = timed_exec(cache_ctl, rg_bin, args, target_rel, threads, cpu_pin, cpu_mt_spec, cwd, env)
            if w_rg.exit_code != expected_exit_code:
                raise RuntimeError(
                    f"Warmup exit_code mismatch for {qid} (rg): got {w_rg.exit_code}, expected {expected_exit_code}"
                )
    elif mode == "cold" and target_rel:
        # Full 2-pass preflight verification ONCE per target (fstatfs tmpfs guard + mincore <= 1.0%).
        cache_info = run_cache_ctl_cache(
            cache_ctl, "cold", target_path, evict_only=False, allow_tmpfs=allow_tmpfs
        )
        preflight_residency_pct = cache_info.get("residency_pct")

    wg_samples: list[float] = []
    rg_samples: list[float] = []
    wg_rss: list[int] = []
    rg_rss: list[int] = []
    wg_utime: list[float] = []
    rg_utime: list[float] = []
    wg_stime: list[float] = []
    rg_stime: list[float] = []

    # Balanced 4-round Thue-Morse ABBA interleaving: AB, BA, BA, AB, ...
    for r in range(rounds):
        order = ("wg", "rg") if (r % 4 in (0, 3)) else ("rg", "wg")
        for who in order:
            if mode == "cold" and target_rel:
                # Single-pass eviction only inside the timed loop (no mmap+mincore VFS re-warming pass).
                run_cache_ctl_cache(
                    cache_ctl, "cold", target_path, evict_only=True, allow_tmpfs=allow_tmpfs
                )
            bpath = wg_bin if who == "wg" else rg_bin
            sample = timed_exec(cache_ctl, bpath, args, target_rel, threads, cpu_pin, cpu_mt_spec, cwd, env)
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
        "model": query.get("model", ""),
        "name": query["name"],
        "mode": mode,
        "threads": threads,
        "cpu_affinity": cpu_pin if threads <= 1 else cpu_mt_spec,
        "target": target_rel,
        "target_bytes": target_bytes,
        "cache_residency_pct": (
            float(preflight_residency_pct)
            if preflight_residency_pct is not None
            else (0.0 if mode == "cold" else 100.0)
        ),
        "cold_evict_only_loop": (mode == "cold"),
        "wg": asdict(wg_st),
        "rg": asdict(rg_st),
        "speedup_rg_over_wg": speedup,
    }


def selftest_oracle() -> int:
    """Built-in self-test proving canonicalize_output catches subtle framing & ordering bugs."""
    print("=== Output-Parity Oracle Self-Test ===")

    # 1. Bare \r MUST NOT split a line (unlike bytes.splitlines())
    cr_raw = b"1:CR_MARKER line 1\rCR_MARKER line 2\n"
    lf_raw = b"1:CR_MARKER line 1\nCR_MARKER line 2\n"
    n_cr, b_cr, sha_cr, lines_cr = canonicalize_output(cr_raw, sort_output=False)
    n_lf, b_lf, sha_lf, _ = canonicalize_output(lf_raw, sort_output=False)
    assert n_cr == 1 and b_cr == len(cr_raw) and lines_cr == [cr_raw], (n_cr, lines_cr)
    assert n_lf == 2 and b_lf == len(lf_raw) and sha_cr != sha_lf
    n_cr_s, _, sha_cr_s, lines_cr_s = canonicalize_output(b"a.txt:1:foo\rbar\n", sort_output=True)
    n_lf_s, _, sha_lf_s, _ = canonicalize_output(b"a.txt:1:foo\nbar\n", sort_output=True)
    assert n_cr_s == 1 and lines_cr_s == [b"a.txt:1:foo\rbar\n"]
    assert sha_cr_s != sha_lf_s
    print("  [PASS] bare \\r preserved (not split; differs from \\n)")

    # 2. Control chars \v, \f, \x1c-\x1e MUST NOT split a line
    ctrl_raw = b"a.txt:1:alpha\vbeta\fgamma\x1cdelta\x1eepsilon\n"
    n_ctrl, _, _, lines_ctrl = canonicalize_output(ctrl_raw, sort_output=True)
    assert n_ctrl == 1 and lines_ctrl == [ctrl_raw], (n_ctrl, lines_ctrl)
    print("  [PASS] \\v / \\f / \\x1c-\\x1e control chars not split")

    # 3. Misordered intra-file lines MUST be caught under sort_output=True
    good_intra = b"a.txt:1:first\na.txt:2:second\n"
    bad_intra = b"a.txt:2:second\na.txt:1:first\n"
    _, _, sha_good_intra, _ = canonicalize_output(good_intra, sort_output=True)
    _, _, sha_bad_intra, _ = canonicalize_output(bad_intra, sort_output=True)
    assert sha_good_intra != sha_bad_intra, "misordered intra-file lines were NOT caught!"
    print("  [PASS] misordered intra-file lines caught under sort_output=True")

    # 4. Whole file blocks reordered across parallel workers MUST match
    ab_blocks = b"a.txt:1:a1\na.txt:2:a2\nb.txt:1:b1\nb.txt:2:b2\n"
    ba_blocks = b"b.txt:1:b1\nb.txt:2:b2\na.txt:1:a1\na.txt:2:a2\n"
    _, _, sha_ab, _ = canonicalize_output(ab_blocks, sort_output=True)
    _, _, sha_ba, _ = canonicalize_output(ba_blocks, sort_output=True)
    assert sha_ab == sha_ba, "reordered whole file blocks failed to match"
    print("  [PASS] reordered contiguous file blocks canonicalized identically")

    # 5. Inter-file & intra-file `--\n` preserved across reordered files
    ctx_ab = b"a.txt:1:a1\na.txt-2-a2\n--\na.txt:10:a10\n--\nb.txt:1:b1\n"
    ctx_ba = b"b.txt:1:b1\n--\na.txt:1:a1\na.txt-2-a2\n--\na.txt:10:a10\n"
    _, _, sha_ctx_ab, _ = canonicalize_output(ctx_ab, sort_output=True)
    _, _, sha_ctx_ba, _ = canonicalize_output(ctx_ba, sort_output=True)
    assert sha_ctx_ab == sha_ctx_ba, "valid reordered context blocks failed to match"
    print("  [PASS] valid intra-file & inter-file `--` context blocks match")

    # 6. Misplaced intra-file `--\n` MUST be caught
    ctx_misplaced_intra = b"a.txt:1:a1\n--\na.txt-2-a2\na.txt:10:a10\n--\nb.txt:1:b1\n"
    _, _, sha_ctx_bad_intra, _ = canonicalize_output(ctx_misplaced_intra, sort_output=True)
    assert sha_ctx_bad_intra != sha_ctx_ab, "misplaced intra-file `--` was NOT caught!"
    print("  [PASS] misplaced intra-file `--` separator caught")

    # 7. Leading, trailing, or missing inter-file `--\n` MUST be caught
    ctx_lead = b"--\na.txt:1:a1\n"
    ctx_clean = b"a.txt:1:a1\n"
    ctx_trail = b"a.txt:1:a1\n--\n"
    ctx_missing_inter = b"b.txt:1:b1\na.txt:1:a1\na.txt-2-a2\n--\na.txt:10:a10\n"
    _, _, sha_lead, _ = canonicalize_output(ctx_lead, sort_output=True)
    _, _, sha_clean, _ = canonicalize_output(ctx_clean, sort_output=True)
    _, _, sha_trail, _ = canonicalize_output(ctx_trail, sort_output=True)
    _, _, sha_miss, _ = canonicalize_output(ctx_missing_inter, sort_output=True)
    assert sha_lead != sha_clean, "leading `--` was NOT caught!"
    assert sha_trail != sha_clean, "trailing `--` was NOT caught!"
    assert sha_miss != sha_ctx_ab, "missing inter-file `--` was NOT caught!"
    print("  [PASS] leading, trailing, and missing inter-file `--` separators caught")

    # 8. Interleaved file blocks MUST be caught (never merged silently)
    interleaved = b"a.txt:1:a1\nb.txt:1:b1\na.txt:2:a2\n"
    contiguous = b"a.txt:1:a1\na.txt:2:a2\nb.txt:1:b1\n"
    _, _, sha_inter, _ = canonicalize_output(interleaved, sort_output=True)
    _, _, sha_contig, _ = canonicalize_output(contiguous, sort_output=True)
    assert sha_inter != sha_contig, "interleaved file blocks were NOT caught!"
    print("  [PASS] interleaved multi-file output blocks caught")

    # 9. sort_output=True combined with --sort / --sortr MUST raise ValueError
    for bad_args in (["--sort", "path"], ["--sort=path"], ["--sortr", "path"], ["--sortr=path"]):
        raised = False
        try:
            canonicalize_output(b"a.txt\n", sort_output=True, args=bad_args)
        except ValueError:
            raised = True
        assert raised, f"sort_output=True + {bad_args} did not raise ValueError!"
    print("  [PASS] sort_output=True + --sort/--sortr raises ValueError")

    # 10. `-0` null-delimited splitting & missing trailing newline invariant
    null_ba = b"b.txt\x00a.txt\x00"
    null_ab = b"a.txt\x00b.txt\x00"
    n_n1, _, sha_n1, _ = canonicalize_output(null_ba, sort_output=True, args=["--files", "-0"])
    n_n2, _, sha_n2, _ = canonicalize_output(null_ab, sort_output=True, args=["--files", "-0"])
    assert n_n1 == 2 and n_n2 == 2 and sha_n1 == sha_n2
    _, _, sha_no_nl, _ = canonicalize_output(b"a.txt:1\nb.txt:2", sort_output=True)
    _, _, sha_with_nl, _ = canonicalize_output(b"a.txt:1\nb.txt:2\n", sort_output=True)
    assert sha_no_nl != sha_with_nl, "missing trailing newline was NOT caught!"
    print("  [PASS] -0 null-delimited records & trailing-newline invariant verified")

    print("=== Output-Parity Oracle Self-Test: ALL 10 CHECKS PASSED ===")
    return 0


def _path_is_ram_backed(path: Path) -> bool:
    """Return True on Linux when `path` resides on a tmpfs/ramfs mount (via /proc/mounts)."""
    proc_mounts = Path("/proc/mounts")
    if not proc_mounts.is_file():
        return False
    resolved = os.path.realpath(path)
    best_len = -1
    best_fstype = ""
    try:
        for line in proc_mounts.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mountpoint = (
                parts[1]
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\")
            )
            fstype = parts[2]
            if resolved == mountpoint or resolved.startswith(mountpoint.rstrip("/") + "/"):
                if len(mountpoint) > best_len:
                    best_len = len(mountpoint)
                    best_fstype = fstype
    except OSError:
        return False
    return best_fstype in ("tmpfs", "ramfs")


def selftest_cache_ctl(cache_ctl: Path) -> int:
    """Verifies native `cache-ctl` warm/cold/evict-only/tmpfs-guard/affinity/exec behavior."""
    print(f"=== cache-ctl Self-Test ({cache_ctl}) ===")
    if not (cache_ctl.is_file() and os.access(cache_ctl, os.X_OK)):
        print(f"FAIL: cache-ctl binary not found or not executable at {cache_ctl}", file=sys.stderr)
        return 1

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
        on_ram_fs = _path_is_ram_backed(test_file)

        # 1. Warm subcommand -> expect >=99% residency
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

        # 2. Cold subcommand -> strict 0.0% eviction on disk-backed FS; tmpfs guard + override on tmpfs/ramfs
        proc_cold = subprocess.run(
            [str(cache_ctl), "cold", str(test_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if on_ram_fs:
            if proc_cold.returncode != 3:
                print(
                    f"FAIL: cache-ctl cold on tmpfs/ramfs expected rc=3, got {proc_cold.returncode}: {proc_cold.stderr}",
                    file=sys.stderr,
                )
                return 1
            stderr_l = proc_cold.stderr.lower()
            assert "tmpfs" in stderr_l or "ramfs" in stderr_l, proc_cold.stderr
            proc_cold_override = subprocess.run(
                [str(cache_ctl), "cold", "--allow-tmpfs", str(test_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if proc_cold_override.returncode != 0:
                print(
                    f"FAIL: cache-ctl cold --allow-tmpfs exited {proc_cold_override.returncode}: {proc_cold_override.stderr}",
                    file=sys.stderr,
                )
                return 1
            cold_rec = json.loads(proc_cold_override.stdout.strip())
            assert cold_rec["op"] == "cold", cold_rec
            assert cold_rec["evict_only"] is False, cold_rec
            assert cold_rec["tmpfs"] is True, cold_rec
            assert cold_rec["files"] == 1, cold_rec
            assert cold_rec["bytes"] == expected_size, cold_rec
            assert cold_rec["total_pages"] > 0, cold_rec
            assert cold_rec["mincore_errors"] == 0, cold_rec
            assert cold_rec["fadvise_errors"] == 0, cold_rec
            print(
                f"  [PASS] cold (tmpfs/ramfs checkout): guarded rc=3 without --allow-tmpfs; "
                f"--allow-tmpfs ok ({cold_rec['resident_pages']}/{cold_rec['total_pages']} pages)"
            )
        else:
            if proc_cold.returncode != 0:
                print(f"FAIL: cache-ctl cold exited {proc_cold.returncode}: {proc_cold.stderr}", file=sys.stderr)
                return 1
            cold_rec = json.loads(proc_cold.stdout.strip())
            assert cold_rec["op"] == "cold", cold_rec
            assert cold_rec["evict_only"] is False, cold_rec
            assert cold_rec["tmpfs"] is False, cold_rec
            assert cold_rec["files"] == 1, cold_rec
            assert cold_rec["bytes"] == expected_size, cold_rec
            assert cold_rec["total_pages"] > 0, cold_rec
            assert cold_rec["mincore_errors"] == 0, cold_rec
            assert cold_rec["fadvise_errors"] == 0, cold_rec
            if using_disk_fixture:
                assert cold_rec["resident_pages"] == 0 and cold_rec["residency_pct"] == 0.0, cold_rec
            print(
                f"  [PASS] cold (verified): {cold_rec['resident_pages']}/{cold_rec['total_pages']} pages "
                f"({cold_rec['residency_pct']:.1f}%)"
            )

        # 3. Cold --evict-only -> single pass without mincore re-warm
        evict_cmd = [str(cache_ctl), "cold", "--evict-only"]
        if on_ram_fs:
            evict_cmd.append("--allow-tmpfs")
        evict_cmd.append(str(test_file))
        proc_evict = subprocess.run(
            evict_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_evict.returncode != 0:
            print(f"FAIL: cache-ctl cold --evict-only exited {proc_evict.returncode}: {proc_evict.stderr}", file=sys.stderr)
            return 1
        evict_rec = json.loads(proc_evict.stdout.strip())
        assert evict_rec["op"] == "cold" and evict_rec["evict_only"] is True, evict_rec
        assert evict_rec["tmpfs"] is on_ram_fs, evict_rec
        assert evict_rec["residency_pct"] is None and evict_rec["fadvise_errors"] == 0, evict_rec
        print(f"  [PASS] cold --evict-only: files={evict_rec['files']} bytes={evict_rec['bytes']}")

        # 4. tmpfs detection guard on /dev/shm (when mounted as tmpfs)
        shm = Path("/dev/shm")
        if shm.is_dir():
            with tempfile.NamedTemporaryFile(dir=str(shm), prefix="wg_tmpfs_test_", delete=True) as tf:
                tf.write(b"x" * 8192)
                tf.flush()
                proc_tmpfs_fail = subprocess.run(
                    [str(cache_ctl), "cold", tf.name],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                assert proc_tmpfs_fail.returncode != 0, "expected non-zero rc on tmpfs without --allow-tmpfs"
                assert "tmpfs" in proc_tmpfs_fail.stderr.lower(), proc_tmpfs_fail.stderr
                proc_tmpfs_ok = subprocess.run(
                    [str(cache_ctl), "cold", "--allow-tmpfs", tf.name],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                assert proc_tmpfs_ok.returncode == 0, proc_tmpfs_ok.stderr
                tmpfs_rec = json.loads(proc_tmpfs_ok.stdout.strip())
                assert tmpfs_rec["tmpfs"] is True, tmpfs_rec
            print("  [PASS] cold tmpfs guard rejected without --allow-tmpfs and passed with --allow-tmpfs")

        # 5. Direct execve + CPU pin + rusage telemetry (exit 0)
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

        # 6. Direct execve non-zero exit code propagation (exit 1)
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

        # 7. Invalid AND out-of-range CPU affinity spec rejection (must NOT fall back to CPU 0!)
        for bad_spec in ("not-a-cpu", "999", "0-999"):
            proc_bad = subprocess.run(
                [str(cache_ctl), "exec", "--cpu", bad_spec, "--", true_bin],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            assert proc_bad.returncode == 2, (bad_spec, proc_bad.returncode)
        print("  [PASS] exec invalid & out-of-range --cpu specs rejected loudly with rc=2")

    print("=== cache-ctl Self-Test: ALL 7 CHECKS PASSED ===")
    return 0


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = report["meta"]
    lines.append("# libwebgrep (`wg-cli`) vs ripgrep (`rg`) Benchmark & Parity Report")
    lines.append("")
    lines.append(f"- **Host**: `{meta['platform']}` | Python `{meta['python']}`")
    lines.append(
        f"- **CPU**: `{meta.get('cpu_model', 'unknown')}` "
        f"({len(meta.get('cpu_physical_cores', []))} physical / {meta.get('cpu_logical_count', 0)} logical cores, "
        f"governor=`{meta.get('scaling_governor', 'unknown')}`, SMT=`{meta.get('smt_status', 'unknown')}`)"
    )
    lines.append(
        f"- **wg-cli**: `{meta['wg_bin']}` ({meta.get('wg_version', 'unknown')}, "
        f"sha256=`{str(meta.get('wg_bin_sha256', ''))[:12]}`)"
    )
    lines.append(f"- **rg**: `{meta['rg_bin']}` ({meta.get('rg_version', 'unknown')})")
    lines.append(f"- **Cache helper**: `{meta['cache_ctl']}`")
    lines.append(
        f"- **Tier**: `{meta.get('tier') or 'default'}` | **Mode(s)**: `{', '.join(meta['modes'])}` | "
        f"**Rounds**: `{meta['rounds']}` (4-round Thue-Morse ABBA)"
    )
    lines.append(f"- **Pinning**: 1T=`{meta['cpu_pin']}`, MT=`{meta.get('cpu_mt', 'auto')}`")
    if meta.get("manifest_sha256"):
        m_str = ", ".join(f"{k}=`{v[:12]}`" for k, v in sorted(meta["manifest_sha256"].items()))
        lines.append(f"- **Corpus Manifests**: {m_str}")
    lines.append(
        f"- **Output-Parity Oracle**: `{report['parity_summary']['passed']}/{report['parity_summary']['total']}` PASS"
    )
    lines.append("")

    for mode, mdata in report.get("results_by_mode", {}).items():
        summary = mdata["summary"]
        lines.append(f"## Mode: `{mode.upper()}`")
        lines.append("")
        lines.append(
            f"- **Overall Geometric Mean Speedup (`rg / wg`)**: **{summary['geomean_speedup']:.3f}x** "
            f"(95% bootstrap CI: `[{summary['ci95_low']:.3f}x, {summary['ci95_high']:.3f}x]`, "
            f"n={summary['count']} queries)"
        )
        uncomp = summary.get("uncompressed", {})
        if uncomp.get("count", 0) > 0:
            lines.append(
                f"- **Uncompressed Categories Geomean**: **{uncomp['geomean_speedup']:.3f}x** "
                f"(95% CI: `[{uncomp['ci95_low']:.3f}x, {uncomp['ci95_high']:.3f}x]`, n={uncomp['count']})"
            )
        comp = summary.get("compressed", {})
        if comp.get("count", 0) > 0:
            lines.append(
                f"- **Compressed Category Geomean**: **{comp['geomean_speedup']:.3f}x** "
                f"(95% CI: `[{comp['ci95_low']:.3f}x, {comp['ci95_high']:.3f}x]`, n={comp['count']})"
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
            if mode == "cold" and r.get("model") == "files":
                flags.append("vfs-slab-only")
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


def apply_tier_mapping(queries: list[dict[str, Any]], tier: str | None) -> list[dict[str, Any]]:
    """Filter or remap query targets according to `--tier fixtures|smoke|standard|large`."""
    if tier is None:
        return queries

    if tier == "fixtures":
        return [
            q for q in queries
            if not q.get("target") or str(q["target"]).startswith("corpus/fixtures")
        ]

    # smoke | standard | large: remap corpus/generated/standard/... -> corpus/generated/<tier>/...
    remapped: list[dict[str, Any]] = []
    prefix_src = "corpus/generated/standard"
    prefix_dst = f"corpus/generated/{tier}"
    for q in queries:
        nq = dict(q)
        target = str(nq.get("target", ""))
        if target == prefix_src or target.startswith(prefix_src + "/"):
            nq["target"] = prefix_dst + target[len(prefix_src):]
        nq["args"] = [
            (prefix_dst + a[len(prefix_src):])
            if (a == prefix_src or a.startswith(prefix_src + "/"))
            else a
            for a in nq.get("args", [])
        ]
        remapped.append(nq)
    return remapped


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Rigorous output-parity oracle & ABBA warm/cold benchmark runner (wg-cli vs rg)."
    )
    p.add_argument("--queries", type=Path, default=DEFAULT_QUERIES, help="Path to query catalog JSON")
    p.add_argument(
        "--tier",
        choices=["fixtures", "smoke", "standard", "large"],
        default=None,
        help="Corpus tier selection: 'fixtures' runs Tier 0 only; 'smoke|standard|large' maps generated targets",
    )
    p.add_argument("--category", action="append", default=[], help="Filter by category (repeatable or comma-separated)")
    p.add_argument("--id", default="", help="Filter query IDs containing this substring")
    p.add_argument("--mode", choices=["warm", "cold", "both"], default="warm", help="Page-cache isolation mode")
    p.add_argument(
        "--rounds",
        type=int,
        default=8,
        help="ABBA rounds per query; must be a multiple of 4 for Thue-Morse drift balance (default: 8)",
    )
    p.add_argument("--warmup", type=int, default=1, help="Unmeasured warmup passes per binary in warm mode (default: 1)")
    p.add_argument("--wg-bin", type=Path, default=DEFAULT_WG_BIN, help="Path to wg-cli binary")
    p.add_argument("--rg-bin", type=Path, default=DEFAULT_RG_BIN, help="Path to rg binary")
    p.add_argument("--cache-ctl", type=Path, default=DEFAULT_CACHE_CTL, help="Path to native cache-ctl helper")
    p.add_argument("--cpu", default="2", help="CPU core list for 1T pinning (default: 2)")
    p.add_argument(
        "--cpu-mt",
        default="auto",
        help="CPU core list for multi-threaded queries ('auto' pins to detected physical cores; default: auto)",
    )
    p.add_argument(
        "--allow-tmpfs",
        action="store_true",
        help="Allow cold-mode runs on tmpfs/ramfs (overrides cache-ctl cold safety check)",
    )
    p.add_argument("--parity-only", action="store_true", help="Run output-parity oracle only without timing")
    p.add_argument(
        "--include-parity-only",
        action="store_true",
        help="Also time queries marked benchmark=false during timed benchmark runs",
    )
    p.add_argument(
        "--selftest-cache-ctl",
        action="store_true",
        help="Run self-test validating cache-ctl warm/cold/evict-only/tmpfs-guard and exec telemetry",
    )
    p.add_argument(
        "--selftest-oracle",
        action="store_true",
        help="Run self-test validating canonicalize_output catches bare \\r, intra-file disorder, and bad `--`",
    )
    p.add_argument(
        "--quick",
        action="store_true",
        help="Run only queries marked quick=true (and 4 rounds if --rounds is not specified)",
    )
    p.add_argument("--out-json", type=Path, default=None, help="Write structured JSON report to this path")
    p.add_argument("--out-md", type=Path, default=None, help="Write Markdown report to this path")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    ns = parse_args(argv)
    cwd = REPO_ROOT

    if ns.selftest_oracle:
        return selftest_oracle()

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

    if ns.quick and "--rounds" not in argv:
        ns.rounds = 4

    if not ns.parity_only and (ns.rounds < 4 or ns.rounds % 4 != 0):
        print(
            f"ERROR: --rounds must be a positive multiple of 4 for exact Thue-Morse ABBA drift balance "
            f"(got {ns.rounds}; e.g. 4, 8, 12).",
            file=sys.stderr,
        )
        return 2

    catalog = json.loads(queries_path.read_text(encoding="utf-8"))
    queries: list[dict[str, Any]] = apply_tier_mapping(catalog["queries"], ns.tier)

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
        hint = (
            f"python3 gen/generate_corpus.py --tier {ns.tier}"
            if ns.tier in ("smoke", "standard", "large")
            else "python3 gen/generate_corpus.py --tier all"
        )
        print(
            f"ERROR: missing corpus targets (run `{hint}` first):\n  - "
            + "\n  - ".join(uniq),
            file=sys.stderr,
        )
        return 2

    env = clean_env()

    rg_ver = "unknown"
    try:
        rg_ver = subprocess.check_output([str(rg_bin), "--version"], text=True, stderr=subprocess.DEVNULL).splitlines()[0].strip()
    except Exception:
        pass

    wg_ver = "unknown"
    try:
        proc_v = subprocess.run(
            [str(wg_bin), "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc_v.returncode == 0 and proc_v.stdout.strip():
            wg_ver = proc_v.stdout.strip().splitlines()[0].strip()
    except Exception:
        pass

    wg_bin_sha = _sha256_file(wg_bin.resolve()) if wg_bin.is_file() else ""
    host_prov = collect_host_provenance(cwd, ns.tier)
    phys_cores = host_prov["cpu_physical_cores"]

    use_cache_ctl = cache_ctl if (cache_ctl.is_file() and os.access(cache_ctl, os.X_OK)) else None
    modes = ["warm", "cold"] if ns.mode == "both" else [ns.mode]

    # Output-Parity Oracle ALWAYS checks every filtered query (both benchmark=true and benchmark=false)
    print(f"=== Output-Parity Oracle ({len(queries)} queries): {wg_ver} vs {rg_ver} ===")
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
            f"  [{status}] {pr.query_id:<34s} rc={pr.wg_exit} lines={pr.wg_lines:<8d} "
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
            "tier": ns.tier,
            "wg_bin": str(wg_bin),
            "wg_version": wg_ver,
            "wg_bin_sha256": wg_bin_sha,
            "rg_bin": str(rg_bin),
            "rg_version": rg_ver,
            "cache_ctl": str(use_cache_ctl) if use_cache_ctl else "fallback(taskset+perf_counter_ns)",
            "modes": modes if not ns.parity_only else [],
            "rounds": ns.rounds,
            "warmup": ns.warmup,
            "cpu_pin": ns.cpu,
            "cpu_mt": ns.cpu_mt,
            "include_parity_only": ns.include_parity_only,
            **host_prov,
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
            if "cold" in modes:
                # Pre-read executable binaries into OS page cache once so round 0 isn't penalized by binary page faults.
                warm_binary_pages(use_cache_ctl, wg_bin, rg_bin)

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
                        cpu_mt_arg=ns.cpu_mt,
                        phys_cores=phys_cores,
                        allow_tmpfs=ns.allow_tmpfs,
                        cwd=cwd,
                        env=env,
                    )
                    mode_rows.append(row)
                    wg_r = row["wg"]
                    rg_r = row["rg"]
                    warn = " [CV>3%!]" if (wg_r["high_variance"] or rg_r["high_variance"]) else ""
                    print(
                        f"  {row['id']:<34s} wg={wg_r['median_ms']:7.2f}ms "
                        f"(u={wg_r['utime_ms_median']:5.1f} s={wg_r['stime_ms_median']:4.1f} CV {wg_r['cv_pct']:4.1f}%, {wg_r['throughput_mibs']:6.1f} MiB/s) | "
                        f"rg={rg_r['median_ms']:7.2f}ms (CV {rg_r['cv_pct']:4.1f}%) | "
                        f"rg/wg={row['speedup_rg_over_wg']:5.2f}x{warn}"
                    )

                overall = _summarize_ratio_group(mode_rows)
                uncomp_rows = [r for r in mode_rows if r["category"] != "compressed"]
                comp_rows = [r for r in mode_rows if r["category"] == "compressed"]
                uncomp_sum = _summarize_ratio_group(uncomp_rows) if uncomp_rows else {"count": 0, "geomean_speedup": 1.0, "ci95_low": 1.0, "ci95_high": 1.0}
                comp_sum = _summarize_ratio_group(comp_rows) if comp_rows else {"count": 0, "geomean_speedup": 1.0, "ci95_low": 1.0, "ci95_high": 1.0}

                by_cat: dict[str, dict[str, Any]] = {}
                for cat in sorted({r["category"] for r in mode_rows}):
                    by_cat[cat] = _summarize_ratio_group([r for r in mode_rows if r["category"] == cat])

                report["results_by_mode"][mode] = {
                    "summary": {
                        "count": len(mode_rows),
                        "geomean_speedup": overall["geomean_speedup"],
                        "ci95_low": overall["ci95_low"],
                        "ci95_high": overall["ci95_high"],
                        "uncompressed": uncomp_sum,
                        "compressed": comp_sum,
                        "by_category": by_cat,
                    },
                    "queries": mode_rows,
                }
                print(
                    f"\n>>> [{mode.upper()}] Overall Geomean Speedup (rg/wg): "
                    f"{overall['geomean_speedup']:.3f}x (95% CI: [{overall['ci95_low']:.3f}x, {overall['ci95_high']:.3f}x])"
                )
                if uncomp_sum["count"] > 0:
                    print(
                        f"    Uncompressed ({uncomp_sum['count']}): {uncomp_sum['geomean_speedup']:.3f}x "
                        f"[{uncomp_sum['ci95_low']:.3f}x, {uncomp_sum['ci95_high']:.3f}x]"
                    )
                if comp_sum["count"] > 0:
                    print(
                        f"    Compressed   ({comp_sum['count']}): {comp_sum['geomean_speedup']:.3f}x "
                        f"[{comp_sum['ci95_low']:.3f}x, {comp_sum['ci95_high']:.3f}x]"
                    )
                print()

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
