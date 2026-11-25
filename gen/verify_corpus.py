#!/usr/bin/env python3
"""Strict statistical quality auditor and Schema 1.2 manifest verifier for libwebgrep-corpus.

Computes per-file entropy (H1, H2) over >=16 stratified windows, zstd-3 compression ratio,
line-length distribution (min, p50, p95, p99, max, mean, stddev, skew), line-ending counts,
UTF-8 validity %, NUL bytes, top-10 byte share, Zipf unique tokens, encoding round-trip
checks, security fixture assertions, 100% expected_counts.json ground-truth reconciliation,
query catalog validation (--check-queries), bit-for-bit reproducibility checks
(--check-repro), and cross-platform Schema 1.2 cryptographic manifests.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import compression.zstd as _py_zstd  # Python 3.14+ stdlib
except ImportError:
    _py_zstd = None

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures_gen  # noqa: E402
import lexicon  # noqa: E402

TOKEN_RE = re.compile(rb"[A-Za-z0-9_\x80-\xff]{2,}")
CORPUS_LICENSE = "MIT-0 / Synthetic-Zero-PII"
MANIFEST_SCHEMA_VERSION = "1.2"
STRATIFIED_WINDOWS = 16


def clean_env() -> Dict[str, str]:
    """Fixed sanitized environment block for deterministic CLI subprocess execution."""
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }


def _zstd_compress(data: bytes, level: int = 3) -> bytes:
    if _py_zstd is not None:
        return _py_zstd.compress(data, level=level)
    proc = subprocess.run(
        ["zstd", "-q", f"-{level}", "-c"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


def _zstd_decompress(data: bytes) -> bytes:
    if _py_zstd is not None:
        return _py_zstd.decompress(data)
    proc = subprocess.run(
        ["zstd", "-d", "-q", "-c"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


def _count_gzip_members(data: bytes) -> Tuple[int, bytes]:
    """Decompress a single- or multi-member RFC 1952 gzip stream and count members."""
    members = 0
    chunks: List[bytes] = []
    rem = data
    while rem:
        d = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        chunks.append(d.decompress(rem))
        chunks.append(d.flush())
        if not d.eof:
            raise ValueError("truncated gzip member")
        members += 1
        rem = d.unused_data
    return members, b"".join(chunks)


def _count_zstd_frames(data: bytes) -> int:
    """Return seekable zstd frame count if a seek table footer is present, else 1."""
    if len(data) >= 17:
        num_frames, desc, fmagic = struct.unpack("<IBI", data[-9:])
        if fmagic == 0x8F92EAB1 and desc == 0 and num_frames > 0:
            st_len = 8 + num_frames * 8 + 9
            if st_len <= len(data):
                smagic, sfsize = struct.unpack("<II", data[-st_len : -st_len + 8])
                if smagic == 0x184D2A5E and sfsize == num_frames * 8 + 9:
                    return int(num_frames)
    return 1


def _collect_tool_versions() -> Dict[str, str]:
    versions: Dict[str, str] = {"python": sys.version.split()[0]}
    tool_cmds = (
        ("gzip", ["gzip", "--version"]),
        ("zstd", ["zstd", "--version"]),
        ("xz", ["xz", "--version"]),
        ("bzip2", ["bzip2", "--help"]),
        ("lz4", ["lz4", "--version"]),
        ("brotli", ["brotli", "--version"]),
    )
    for tool, cmd in tool_cmds:
        if not shutil.which(tool):
            continue
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=5,
                check=False,
            )
            first = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
            if first:
                versions[tool] = first[0]
        except Exception:
            pass
    return versions


def _stratified_windows(data: bytes, max_bytes: int, windows: int = STRATIFIED_WINDOWS) -> List[bytes]:
    """Extract >=16 evenly spaced windows spanning [0, len(data)) so mid/tail corruption cannot hide."""
    n = len(data)
    if n <= max_bytes or windows <= 1:
        return [data]
    win_sz = max(1, max_bytes // windows)
    if win_sz * windows >= n:
        return [data]
    span = n - win_sz
    out: List[bytes] = []
    for i in range(windows):
        off = (i * span) // (windows - 1)
        out.append(data[off : off + win_sz])
    return out


def _stratified_sample(data: bytes, max_bytes: int, windows: int = STRATIFIED_WINDOWS) -> bytes:
    return b"".join(_stratified_windows(data, max_bytes, windows=windows))


def _shannon_h1_and_top10(data: bytes) -> Tuple[float, float]:
    n = len(data)
    if n == 0:
        return 0.0, 0.0
    sample = data if n <= 4 * 1024 * 1024 else _stratified_sample(data, 2 * 1024 * 1024, STRATIFIED_WINDOWS)
    sn = len(sample)
    counts = [sample.count(b) for b in range(256)]
    h1 = 0.0
    for c in counts:
        if c:
            p = c / sn
            h1 -= p * math.log2(p)
    counts.sort(reverse=True)
    top10 = sum(counts[:10]) / sn
    return round(h1, 4), round(top10, 4)


def _bigram_h2(data: bytes) -> float:
    if len(data) < 2:
        return 0.0
    wins = _stratified_windows(data, 512 * 1024, STRATIFIED_WINDOWS)
    uni: collections.Counter[int] = collections.Counter()
    bi: collections.Counter[Tuple[int, int]] = collections.Counter()
    total_pairs = 0
    for w in wins:
        if len(w) < 2:
            continue
        uni.update(w[:-1])
        bi.update(zip(w, w[1:]))
        total_pairs += len(w) - 1
    if total_pairs <= 0:
        return 0.0
    h_joint = 0.0
    for c in bi.values():
        p = c / total_pairs
        h_joint -= p * math.log2(p)
    h_prev = 0.0
    for c in uni.values():
        p = c / total_pairs
        h_prev -= p * math.log2(p)
    return round(max(0.0, h_joint - h_prev), 4)


def _zstd3_ratio(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 1.0
    comp = _zstd_compress(data, level=3)
    return round(n / max(1, len(comp)), 4)


def _utf8_validity(data: bytes) -> Tuple[float, int]:
    """Returns (valid_byte_pct, invalid_byte_position_count)."""
    n = len(data)
    if n == 0:
        return 100.0, 0
    try:
        data.decode("utf-8")
        return 100.0, 0
    except UnicodeDecodeError:
        pass

    i = 0
    valid_bytes = 0
    invalid_seqs = 0
    while i < n:
        b = data[i]
        if b < 0x80:
            valid_bytes += 1
            i += 1
        elif 0xC2 <= b <= 0xDF:
            if i + 1 < n and 0x80 <= data[i + 1] <= 0xBF:
                valid_bytes += 2
                i += 2
            else:
                invalid_seqs += 1
                i += 1
        elif 0xE0 <= b <= 0xEF:
            if (
                i + 2 < n
                and 0x80 <= data[i + 1] <= 0xBF
                and 0x80 <= data[i + 2] <= 0xBF
                and not (b == 0xE0 and data[i + 1] < 0xA0)
                and not (b == 0xED and data[i + 1] >= 0xA0)
            ):
                valid_bytes += 3
                i += 3
            else:
                invalid_seqs += 1
                i += 1
        elif 0xF0 <= b <= 0xF4:
            if (
                i + 3 < n
                and 0x80 <= data[i + 1] <= 0xBF
                and 0x80 <= data[i + 2] <= 0xBF
                and 0x80 <= data[i + 3] <= 0xBF
                and not (b == 0xF0 and data[i + 1] < 0x90)
                and not (b == 0xF4 and data[i + 1] > 0x8F)
            ):
                valid_bytes += 4
                i += 4
            else:
                invalid_seqs += 1
                i += 1
        else:
            invalid_seqs += 1
            i += 1
    return round((valid_bytes / n) * 100.0, 4), invalid_seqs


def _decode_for_line_stats(data: bytes, category: str) -> bytes:
    """Decode UTF-16/UTF-32 payloads to UTF-8 before splitting lines so embedded 0x0A code-unit bytes do not corrupt line counts."""
    if category == "multilingual_utf16le":
        try:
            raw = data[2:] if data.startswith(b"\xff\xfe") else data
            return raw.decode("utf-16-le").encode("utf-8")
        except UnicodeDecodeError:
            return data
    if category == "multilingual_utf16be":
        try:
            raw = data[2:] if data.startswith(b"\xfe\xff") else data
            return raw.decode("utf-16-be").encode("utf-8")
        except UnicodeDecodeError:
            return data
    if category == "multilingual_utf32le":
        try:
            raw = data[4:] if data.startswith(b"\xff\xfe\x00\x00") else data
            return raw.decode("utf-32-le").encode("utf-8")
        except UnicodeDecodeError:
            return data
    if category == "multilingual_utf32be":
        try:
            raw = data[4:] if data.startswith(b"\x00\x00\xfe\xff") else data
            return raw.decode("utf-32-be").encode("utf-8")
        except UnicodeDecodeError:
            return data
    return data


def _line_stats(data: bytes, category: str = "") -> Tuple[int, int, int, bool, Dict[str, float]]:
    if not data:
        return 0, 0, 0, False, {
            "min": 0, "p50": 0, "p95": 0, "p99": 0, "max": 0,
            "mean": 0.0, "stddev": 0.0, "skew": 0.0,
        }
    line_data = _decode_for_line_stats(data, category)
    trailing_nl = line_data.endswith(b"\n")
    raw_lines = line_data.split(b"\n")
    if trailing_nl:
        raw_lines.pop()
    crlf_lines = 0
    lf_lines = 0
    lengths: List[int] = []
    n_lines = len(raw_lines)
    for idx, ln in enumerate(raw_lines):
        has_nl = (idx < n_lines - 1) or trailing_nl
        if has_nl and ln.endswith(b"\r"):
            crlf_lines += 1
            lengths.append(len(ln) - 1)
        else:
            if has_nl:
                lf_lines += 1
            lengths.append(len(ln))

    lengths.sort()
    m = len(lengths)
    mean = sum(lengths) / m
    var = sum((x - mean) ** 2 for x in lengths) / m
    stddev = math.sqrt(var)
    if stddev > 1e-9:
        skew = (sum(((x - mean) / stddev) ** 3 for x in lengths)) / m
    else:
        skew = 0.0

    def pct(p: float) -> int:
        pos = min(m - 1, max(0, int(round(p * (m - 1)))))
        return lengths[pos]

    return n_lines, crlf_lines, lf_lines, trailing_nl, {
        "min": lengths[0],
        "p50": pct(0.50),
        "p95": pct(0.95),
        "p99": pct(0.99),
        "max": lengths[-1],
        "mean": round(mean, 2),
        "stddev": round(stddev, 2),
        "skew": round(skew, 3),
    }


def _classify_file(rel_posix: str) -> str:
    p = rel_posix
    if p.endswith("expected_counts.json"):
        return "metadata"
    if "/security/" in p:
        return "security"
    if "/compressed/" in p or "/compressed_standard/" in p:
        if p.endswith((".tar", ".tar.gz", ".tar.zst", ".tar.xz", ".tar.bz2", ".tar.lz4", ".zip")):
            return "archive"
        if p.endswith((".gz", ".zst", ".xz", ".bz2", ".lz4", ".zlib", ".deflate", ".br")):
            return "compressed"
        return "prose_fixture"
    if "/boundaries/" in p:
        if p.endswith(".bin"):
            return "binary"
        return "boundary"
    if "/encodings/" in p:
        if p.endswith("malformed_utf8.bin"):
            return "malformed_utf8"
        if p.endswith("gbk_sample.txt"):
            return "multilingual_gbk"
        if p.endswith(("utf16le_bom.txt", "utf16le_nobom.txt")):
            return "multilingual_utf16le"
        if p.endswith(("utf16be_bom.txt", "utf16be_nobom.txt")):
            return "multilingual_utf16be"
        if p.endswith("utf32le_bom.txt"):
            return "multilingual_utf32le"
        if p.endswith("utf32be_bom.txt"):
            return "multilingual_utf32be"
        if p.endswith("latin1_sample.txt"):
            return "latin1"
        if p.endswith(("gb18030_4byte.txt", "shift_jis.txt", "euc_jp.txt", "big5.txt", "euc_kr.txt", "windows1252.txt", "windows1251.txt")):
            return "legacy_encoding"
        return "multilingual_utf8_fixture"
    if "/adversarial/" in p:
        return "adversarial_fixture"
    if "/walk_tree/" in p or "/walk_tree_extended/" in p:
        return "binary" if p.endswith((".o", ".bin")) else "walk_tree"
    if p.endswith("prose_en.txt"):
        return "prose"
    if "/code_tree/" in p:
        return "binary" if p.endswith(".o") else "code"
    if p.endswith(("logs_ndjson.jsonl", "logs_access_syslog.log")):
        return "logs"
    if p.endswith(("multilingual_utf8.txt", "multilingual_full_utf8.txt")):
        return "multilingual_utf8"
    if p.endswith("multilingual_gbk.txt"):
        return "multilingual_gbk"
    if p.endswith("multilingual_utf16le.txt"):
        return "multilingual_utf16le"
    if p.endswith("adversarial_prefilter.txt"):
        return "adversarial"
    return "other"


def _canonical_zip_digest(data: bytes) -> Tuple[int, str, int]:
    """Compute compressor-independent (uncompressed_size, sha256, entry_count) over a valid ZIP."""
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        infos = sorted(zf.infolist(), key=lambda zi: zi.filename)
        total_uncomp = 0
        h = hashlib.sha256()
        for zi in infos:
            payload = zf.read(zi.filename)
            total_uncomp += len(payload)
            p_sha = hashlib.sha256(payload).hexdigest()
            h.update(f"{zi.filename}\0{len(payload)}\0{p_sha}\n".encode("utf-8"))
        return total_uncomp, h.hexdigest(), len(infos)


def _count_tar_entries(tar_bytes: bytes) -> int:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as tf:
        return len(tf.getmembers())


def _inspect_compressed_meta(rel: str, data: bytes) -> Optional[Dict[str, Any]]:
    """Return cross-platform decompressed payload invariants for valid compressed/zip files.

    Intentionally corrupt or encrypted security fixtures return None (they are verified by exact raw SHA-256).
    """
    base = rel.rsplit("/", 1)[-1]
    if base.startswith("corrupt_truncated.") or base == "encrypted_entry.zip":
        return None

    if rel.endswith(".tar.gz"):
        members, raw = _count_gzip_members(data)
        return {
            "codec": "tar.gz",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "member_count": members,
            "entry_count": _count_tar_entries(raw),
        }
    if rel.endswith(".tar.zst"):
        raw = _zstd_decompress(data)
        return {
            "codec": "tar.zst",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "member_count": _count_zstd_frames(data),
            "entry_count": _count_tar_entries(raw),
        }
    if rel.endswith(".tar.xz"):
        raw = subprocess.run(["xz", "-d", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "tar.xz",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "entry_count": _count_tar_entries(raw),
        }
    if rel.endswith(".tar.bz2"):
        raw = subprocess.run(["bzip2", "-d", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "tar.bz2",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "entry_count": _count_tar_entries(raw),
        }
    if rel.endswith(".tar.lz4"):
        raw = subprocess.run(["lz4", "-d", "-q", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "tar.lz4",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "entry_count": _count_tar_entries(raw),
        }
    if rel.endswith(".zip"):
        uncomp_sz, uncomp_sha, entry_cnt = _canonical_zip_digest(data)
        return {
            "codec": "zip",
            "uncompressed_size": uncomp_sz,
            "uncompressed_sha256": uncomp_sha,
            "entry_count": entry_cnt,
        }
    if rel.endswith(".gz"):
        members, raw = _count_gzip_members(data)
        return {
            "codec": "gzip",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "member_count": members,
        }
    if rel.endswith(".zst"):
        raw = _zstd_decompress(data)
        return {
            "codec": "zstd",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
            "member_count": _count_zstd_frames(data),
        }
    if rel.endswith(".xz"):
        raw = subprocess.run(["xz", "-d", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "xz",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if rel.endswith(".bz2"):
        raw = subprocess.run(["bzip2", "-d", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "bzip2",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if rel.endswith(".lz4"):
        raw = subprocess.run(["lz4", "-d", "-q", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "lz4",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if rel.endswith(".br"):
        raw = subprocess.run(["brotli", "-d", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        return {
            "codec": "brotli",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if rel.endswith(".zlib"):
        raw = zlib.decompress(data)
        return {
            "codec": "zlib",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if rel.endswith(".deflate"):
        raw = zlib.decompress(data, -15)
        return {
            "codec": "deflate",
            "uncompressed_size": len(raw),
            "uncompressed_sha256": hashlib.sha256(raw).hexdigest(),
        }
    return None


def analyze_file(corpus_root: Path, file_path: Path) -> Dict[str, Any]:
    rel = file_path.relative_to(corpus_root).as_posix()
    data = file_path.read_bytes()
    cat = _classify_file(rel)
    sha = hashlib.sha256(data).hexdigest()
    h1, top10 = _shannon_h1_and_top10(data)
    h2 = _bigram_h2(data)
    zratio = _zstd3_ratio(data)
    n_lines, crlf, lf, trailing_nl, line_len = _line_stats(data, cat)
    utf8_pct, invalid_seqs = _utf8_validity(data)
    nul_bytes = data.count(0)

    is_textish = cat not in (
        "compressed", "archive", "security", "binary",
        "multilingual_utf16le", "multilingual_utf16be",
        "multilingual_utf32le", "multilingual_utf32be",
    )
    if is_textish and data:
        tok_set = set()
        for win in _stratified_windows(data, 1024 * 1024, STRATIFIED_WINDOWS):
            tok_set.update(TOKEN_RE.findall(win))
        uniq_tokens = len(tok_set)
    else:
        uniq_tokens = 0

    compressed_meta = _inspect_compressed_meta(rel, data)
    tar_entry_count: Optional[int] = None
    if rel.endswith(".tar") and not rel.rsplit("/", 1)[-1].startswith("corrupt_truncated."):
        tar_entry_count = _count_tar_entries(data)

    return {
        "path": rel,
        "category": cat,
        "license": CORPUS_LICENSE,
        "size_bytes": len(data),
        "sha256": sha,
        "line_count": n_lines,
        "shannon_h1": h1,
        "bigram_h2": h2,
        "zstd3_ratio": zratio,
        "line_len": line_len,
        "crlf_lines": crlf,
        "lf_lines": lf,
        "trailing_newline": trailing_nl,
        "utf8_valid_pct": utf8_pct,
        "utf8_invalid_seqs": invalid_seqs,
        "nul_bytes": nul_bytes,
        "top10_byte_share": top10,
        "zipf_unique_tokens": uniq_tokens,
        "compressed_meta": compressed_meta,
        "tar_entry_count": tar_entry_count,
    }


def _is_uncompressed_text_entry(e: Dict[str, Any]) -> bool:
    return (
        e["compressed_meta"] is None
        and e["category"] not in ("compressed", "archive", "security", "binary")
    )


def _to_manifest_file_entry(e: Dict[str, Any], tier: str) -> Dict[str, Any]:
    """Serialize compact cross-platform Schema 1.2 per-file manifest record."""
    cm = e["compressed_meta"]
    if cm is not None:
        rec: Dict[str, Any] = {
            "path": e["path"],
            "category": e["category"],
            "codec": cm["codec"],
            "uncompressed_size": cm["uncompressed_size"],
            "uncompressed_sha256": cm["uncompressed_sha256"],
        }
        if "member_count" in cm:
            rec["member_count"] = cm["member_count"]
        if "entry_count" in cm:
            rec["entry_count"] = cm["entry_count"]
        if tier == "fixtures":
            rec["size_bytes"] = e["size_bytes"]
            rec["sha256"] = e["sha256"]
            rec["compressed_sha256"] = e["sha256"]
        else:
            rec["compressed_size_bytes"] = e["size_bytes"]
            rec["compressed_sha256"] = e["sha256"]
        return rec

    rec = {
        "path": e["path"],
        "category": e["category"],
        "size_bytes": e["size_bytes"],
        "sha256": e["sha256"],
    }
    if _is_uncompressed_text_entry(e):
        rec["line_count"] = e["line_count"]
        rec["utf8_valid_pct"] = e["utf8_valid_pct"]
    if e["tar_entry_count"] is not None:
        rec["entry_count"] = e["tar_entry_count"]
    return rec


def _verify_expected_counts(fx: Path, exp: Dict[str, Any], check) -> None:
    """Reconcile 100% of expected_counts.json ground-truth keys against files on disk."""
    expected_top_keys = {
        "generator_version", "seed", "ext_seed",
        "encodings", "boundaries", "adversarial", "compressed", "security",
        "walk_tree", "walk_tree_extended",
    }
    check(set(exp.keys()) == expected_top_keys,
          f"expected_counts.json top-level key mismatch: extra={sorted(set(exp) - expected_top_keys)}, missing={sorted(expected_top_keys - set(exp))}")
    check(exp.get("generator_version") == lexicon.GENERATOR_VERSION,
          f"expected_counts generator_version={exp.get('generator_version')!r} != {lexicon.GENERATOR_VERSION!r}")
    check(exp.get("seed") == fixtures_gen.FIXTURE_SEED,
          f"expected_counts seed={exp.get('seed')} != {fixtures_gen.FIXTURE_SEED}")
    check(exp.get("ext_seed") == fixtures_gen.FIXTURE_EXT_SEED,
          f"expected_counts ext_seed={exp.get('ext_seed')} != {fixtures_gen.FIXTURE_EXT_SEED}")

    # ------------------------------------------------------------------
    # 1. Encodings (100% of keys)
    # ------------------------------------------------------------------
    enc_exp = exp.get("encodings", {})
    checked_enc_keys = set()

    utf8_txt = (fx / "encodings/utf8_multilingual.txt").read_text(encoding="utf-8")
    checked_enc_keys.add("utf8_multilingual.txt")
    u8_meta = enc_exp["utf8_multilingual.txt"]
    check(len(utf8_txt.splitlines()) == u8_meta["line_count"],
          f"utf8_multilingual.txt line_count mismatch: got {len(utf8_txt.splitlines())}, want {u8_meta['line_count']}")
    for tok, want in u8_meta["counts"].items():
        got = utf8_txt.count(tok)
        check(got == want, f"expected_counts utf8_multilingual.txt {tok!r}: got {got}, want {want}")
    script_preds = {
        r"\p{Han}+": fixtures_gen._is_han,
        r"\p{Greek}+": fixtures_gen._is_greek,
        r"\p{Cyrillic}+": fixtures_gen._is_cyrillic,
    }
    for pat, want_sc in u8_meta.get("script_counts", {}).items():
        check(pat in script_preds, f"unknown script_counts pattern on utf8_multilingual.txt: {pat!r}")
        if pat in script_preds:
            got_sc = fixtures_gen._compute_script_counts(utf8_txt, script_preds[pat])
            check(got_sc == want_sc, f"utf8_multilingual.txt script_counts[{pat!r}]: got {got_sc}, want {want_sc}")

    # Canonical transcoded set (v1.0 triplet + v1.1 extended UTF-8 BOM, UTF-16 no-BOM, UTF-32 BOM)
    checked_enc_keys.update({"transcoded_triplet", "transcoded_extended_files"})
    triplet_decoders = {
        "gbk_sample.txt": ("gbk", b""),
        "utf16le_bom.txt": ("utf-16", b"\xff\xfe"),
        "utf16be_bom.txt": ("utf-16", b"\xfe\xff"),
        "utf8_bom.txt": ("utf-8-sig", b"\xef\xbb\xbf"),
        "utf16le_nobom.txt": ("utf-16-le", b""),
        "utf16be_nobom.txt": ("utf-16-be", b""),
        "utf32le_bom.txt": ("utf-32", b"\xff\xfe\x00\x00"),
        "utf32be_bom.txt": ("utf-32", b"\x00\x00\xfe\xff"),
    }
    check(enc_exp["transcoded_triplet"]["files"] == ["gbk_sample.txt", "utf16le_bom.txt", "utf16be_bom.txt"],
          "transcoded_triplet.files mismatch")
    check(enc_exp["transcoded_extended_files"] == ["utf8_bom.txt", "utf16le_nobom.txt", "utf16be_nobom.txt", "utf32le_bom.txt", "utf32be_bom.txt"],
          "transcoded_extended_files mismatch")
    canon_ref: Optional[str] = None
    for fname, (codec, bom) in triplet_decoders.items():
        p = fx / "encodings" / fname
        check(p.exists(), f"Missing encoding fixture: {fname}")
        if not p.exists():
            continue
        raw = p.read_bytes()
        if bom:
            check(raw.startswith(bom), f"{fname} missing expected BOM {bom.hex()}")
        decoded = raw.decode(codec)
        if canon_ref is None:
            canon_ref = decoded
        else:
            check(decoded == canon_ref, f"{fname} decoded text differs from canonical gbk_sample.txt")
    if canon_ref is not None:
        check(len(canon_ref.splitlines()) == enc_exp["transcoded_triplet"]["line_count"],
              "transcoded_triplet line_count mismatch")
        for tok, want in enc_exp["transcoded_triplet"]["counts"].items():
            got = canon_ref.count(tok)
            check(got == want, f"expected_counts transcoded_triplet {tok!r}: got {got}, want {want}")
        for pat, want_sc in enc_exp["transcoded_triplet"].get("script_counts", {}).items():
            got_sc = fixtures_gen._compute_script_counts(canon_ref, script_preds[pat])
            check(got_sc == want_sc, f"transcoded_triplet script_counts[{pat!r}]: got {got_sc}, want {want_sc}")

    legacy_specs = [
        ("latin1_sample.txt", "iso-8859-1"),
        ("gb18030_4byte.txt", "gb18030"),
        ("shift_jis.txt", "shift_jis"),
        ("euc_jp.txt", "euc_jp"),
        ("big5.txt", "big5"),
        ("euc_kr.txt", "euc_kr"),
        ("windows1252.txt", "cp1252"),
        ("windows1251.txt", "cp1251"),
        ("utf8_chunk_boundary.txt", "utf-8"),
    ]
    for fname, codec in legacy_specs:
        checked_enc_keys.add(fname)
        meta = enc_exp.get(fname)
        check(meta is not None, f"expected_counts missing key encodings.{fname}")
        if meta is None:
            continue
        raw = (fx / "encodings" / fname).read_bytes()
        txt = raw.decode(codec)
        check(raw == txt.encode(codec), f"{fname} failed lossless {codec} round-trip")
        check(len(txt.splitlines()) == meta["line_count"],
              f"{fname} line_count={len(txt.splitlines())} != {meta['line_count']}")
        if "size_bytes" in meta:
            check(len(raw) == meta["size_bytes"], f"{fname} size_bytes={len(raw)} != {meta['size_bytes']}")
        for tok, want in meta["counts"].items():
            got = txt.count(tok)
            check(got == want, f"expected_counts {fname} {tok!r}: got {got}, want {want}")

    cb_raw = (fx / "encodings/utf8_chunk_boundary.txt").read_bytes()
    for off in enc_exp["utf8_chunk_boundary.txt"]["straddle_offsets"]:
        check(0x80 <= cb_raw[off] <= 0xBF, f"utf8_chunk_boundary.txt offset {off} is not a UTF-8 continuation byte (0x{cb_raw[off]:02x})")

    checked_enc_keys.add("malformed_utf8.bin")
    mal_raw = (fx / "encodings/malformed_utf8.bin").read_bytes()
    mal_meta = enc_exp["malformed_utf8.bin"]
    _, mal_inv = _utf8_validity(mal_raw)
    mal_lines = mal_raw.splitlines()
    mal_bad_lines = sum(1 for ln in mal_lines if _utf8_validity(ln)[1] > 0)
    check(len(mal_lines) == mal_meta["line_count"], f"malformed_utf8.bin line_count={len(mal_lines)} != {mal_meta['line_count']}")
    check(mal_bad_lines == mal_meta["malformed_lines"], f"malformed_utf8.bin malformed_lines={mal_bad_lines} != {mal_meta['malformed_lines']}")
    check(mal_inv == mal_meta["invalid_byte_positions"],
          f"malformed_utf8.bin invalid_byte_positions={mal_inv} != {mal_meta['invalid_byte_positions']}")
    check(mal_raw.count(b"VALID_NEEDLE_OK") == mal_meta["counts"]["VALID_NEEDLE_OK"],
          "malformed_utf8.bin VALID_NEEDLE_OK count mismatch")
    check(set(enc_exp.keys()) == checked_enc_keys,
          f"Unreconciled encodings keys: {sorted(set(enc_exp.keys()) - checked_enc_keys)}")

    # ------------------------------------------------------------------
    # 2. Boundaries (100% of keys, including empty, single_byte, blank_lines, dense_matches_line)
    # ------------------------------------------------------------------
    bnd_exp = exp.get("boundaries", {})
    checked_bnd_keys = set()

    for fname in ("empty.txt", "single_byte.txt"):
        checked_bnd_keys.add(fname)
        raw = (fx / "boundaries" / fname).read_bytes()
        n_lines, _, _, _, _ = _line_stats(raw, "boundary")
        check(len(raw) == bnd_exp[fname]["size_bytes"], f"boundaries/{fname} size_bytes mismatch")
        check(n_lines == bnd_exp[fname]["line_count"], f"boundaries/{fname} line_count mismatch")

    checked_bnd_keys.add("blank_lines.txt")
    blank_raw = (fx / "boundaries/blank_lines.txt").read_bytes()
    b_lines, b_crlf, b_lf, _, _ = _line_stats(blank_raw, "boundary")
    check(b_lines == bnd_exp["blank_lines.txt"]["line_count"], "blank_lines.txt line_count mismatch")
    check(b_crlf == bnd_exp["blank_lines.txt"]["crlf_lines"], "blank_lines.txt crlf_lines mismatch")
    check(b_lf == bnd_exp["blank_lines.txt"]["lf_lines"], "blank_lines.txt lf_lines mismatch")

    checked_bnd_keys.add("dense_matches_line.txt")
    dense_txt = (fx / "boundaries/dense_matches_line.txt").read_text(encoding="ascii")
    dense_meta = bnd_exp["dense_matches_line.txt"]
    check(len(dense_txt.splitlines()) == dense_meta["line_count"], "dense_matches_line.txt line_count mismatch")
    check(dense_txt.count("DENSE_TOK") == dense_meta["counts"]["DENSE_TOK"], "dense_matches_line.txt DENSE_TOK mismatch")
    aba_non_ov = len(re.findall(r"aba", dense_txt))
    check(aba_non_ov == dense_meta["counts"]["aba_non_overlapping"],
          f"dense_matches_line.txt aba_non_overlapping: got {aba_non_ov}, want {dense_meta['counts']['aba_non_overlapping']}")

    for fname in (
        "crlf_mixed.txt", "long_lines.txt", "binary_early_nul.bin", "binary_late_nul.bin",
        "null_data_records.bin", "cr_only_mixed.txt", "buffer_edge_lines.txt", "binary_nul_64k_edge.bin",
    ):
        checked_bnd_keys.add(fname)
        meta = bnd_exp[fname]
        raw = (fx / "boundaries" / fname).read_bytes()
        for tok, want in meta["counts"].items():
            got = raw.count(tok.encode("utf-8"))
            check(got == want, f"expected_counts boundaries/{fname} {tok!r}: got {got}, want {want}")
        if "first_nul_offset" in meta:
            got_off = raw.find(b"\x00")
            check(got_off == meta["first_nul_offset"],
                  f"boundaries/{fname} NUL offset={got_off} != {meta['first_nul_offset']}")
        if "line_count" in meta:
            n_lines, crlf, lf, trailing_nl, _ = _line_stats(raw, "boundary")
            check(n_lines == meta["line_count"], f"boundaries/{fname} line_count={n_lines} != {meta['line_count']}")
            if "crlf_lines" in meta:
                check(crlf == meta["crlf_lines"], f"boundaries/{fname} crlf_lines mismatch")
            if "lf_lines" in meta:
                check(lf == meta["lf_lines"], f"boundaries/{fname} lf_lines mismatch")
            if "trailing_newline" in meta:
                check(trailing_nl == meta["trailing_newline"], f"boundaries/{fname} trailing_newline mismatch")
        if "line_lengths" in meta:
            got_lens = [len(ln) for ln in raw.splitlines()]
            check(got_lens == meta["line_lengths"], f"boundaries/{fname} line_lengths mismatch")
        if "record_count" in meta:
            recs = raw.split(b"\x00")
            if raw.endswith(b"\x00"):
                recs.pop()
            check(len(recs) == meta["record_count"], f"boundaries/{fname} record_count={len(recs)} != {meta['record_count']}")
    check(set(bnd_exp.keys()) == checked_bnd_keys,
          f"Unreconciled boundaries keys: {sorted(set(bnd_exp.keys()) - checked_bnd_keys)}")

    # ------------------------------------------------------------------
    # 3. Adversarial (100% of keys, including ReDoS & multiline regex ground truth)
    # ------------------------------------------------------------------
    adv_exp = exp.get("adversarial", {})
    checked_adv_keys = set()
    for fname in ("redos_traps.txt", "redos_extended.txt", "prefilter_fp_trap.txt", "multiline_blocks.txt"):
        checked_adv_keys.add(fname)
        meta = adv_exp[fname]
        txt = (fx / "adversarial" / fname).read_text(encoding="utf-8")
        lines = txt.splitlines()
        check(len(lines) == meta["line_count"], f"adversarial/{fname} line_count={len(lines)} != {meta['line_count']}")
        for tok, want in meta["counts"].items():
            got = txt.count(tok)
            check(got == want, f"expected_counts adversarial/{fname} {tok!r}: got {got}, want {want}")
        if fname in ("redos_traps.txt", "redos_extended.txt"):
            got_redos = fixtures_gen._compute_redos_ground_truth(lines)
            check(got_redos == meta.get("regex_matches"),
                  f"adversarial/{fname} regex_matches mismatch: got {got_redos}, want {meta.get('regex_matches')}")
        elif fname == "multiline_blocks.txt":
            got_ml = fixtures_gen._compute_multiline_ground_truth(txt)
            check(got_ml == meta.get("regex_matches"),
                  f"adversarial/{fname} regex_matches mismatch: got {got_ml}, want {meta.get('regex_matches')}")
    check(set(adv_exp.keys()) == checked_adv_keys,
          f"Unreconciled adversarial keys: {sorted(set(adv_exp.keys()) - checked_adv_keys)}")

    # ------------------------------------------------------------------
    # 4. Compressed & Archives (100% of keys)
    # ------------------------------------------------------------------
    cmp_exp = exp.get("compressed", {})
    checked_cmp_keys = set()

    checked_cmp_keys.add("sample.txt")
    sample_raw = (fx / "compressed/sample.txt").read_bytes()
    sample_txt = sample_raw.decode("utf-8")
    sm = cmp_exp["sample.txt"]
    check(len(sample_raw) == sm["size_bytes"], "compressed/sample.txt size_bytes mismatch")
    check(len(sample_txt.splitlines()) == sm["line_count"], "compressed/sample.txt line_count mismatch")
    for tok, want in sm["counts"].items():
        check(sample_txt.count(tok) == want, f"compressed/sample.txt {tok!r} mismatch")
    for pat, want_rm in sm.get("regex_matches", {}).items():
        got_rm = fixtures_gen._compute_line_regex_counts(sample_txt, pat)
        check(got_rm == want_rm, f"compressed/sample.txt regex_matches[{pat!r}] mismatch: got {got_rm}, want {want_rm}")

    for cname in ("sample.txt.zlib", "sample.txt.deflate", "sample.txt.br"):
        checked_cmp_keys.add(cname)
        cmeta = cmp_exp[cname]
        craw = (fx / "compressed" / cname).read_bytes()
        check(len(craw) == cmeta["size_bytes"], f"compressed/{cname} size_bytes mismatch")
        check(len(sample_raw) == cmeta["decompressed_bytes"], f"compressed/{cname} decompressed_bytes mismatch")

    checked_cmp_keys.add("sample_multimember.txt.gz")
    mm_members, mm_dec = _count_gzip_members((fx / "compressed/sample_multimember.txt.gz").read_bytes())
    check(mm_members == cmp_exp["sample_multimember.txt.gz"]["members"], f"sample_multimember.txt.gz members={mm_members}")
    check(len(mm_dec) == cmp_exp["sample_multimember.txt.gz"]["decompressed_bytes"], "sample_multimember.txt.gz decompressed_bytes mismatch")

    checked_cmp_keys.add("sample_seekable.txt.zst")
    sz_raw = (fx / "compressed/sample_seekable.txt.zst").read_bytes()
    sz_meta = cmp_exp["sample_seekable.txt.zst"]
    check(len(sz_raw) == sz_meta["size_bytes"], "sample_seekable.txt.zst size_bytes mismatch")
    check(_count_zstd_frames(sz_raw) == sz_meta["frames"], "sample_seekable.txt.zst frames mismatch")
    check(len(_zstd_decompress(sz_raw)) == sz_meta["decompressed_bytes"], "sample_seekable.txt.zst decompressed_bytes mismatch")

    checked_cmp_keys.update({"archive_entries", "archive_long_path_len", "archive_needle_count", "archive.tar", "archive_pax.tar"})
    for tname in ("archive.tar", "archive_pax.tar"):
        tmeta = cmp_exp[tname]
        with tarfile.open(fx / "compressed" / tname, "r") as tf:
            members = [m for m in tf.getmembers() if m.isfile()]
            check(len(members) == tmeta["entries"] == cmp_exp["archive_entries"], f"{tname} entry count mismatch")
            max_len = max(len(m.name) for m in members)
            check(max_len == cmp_exp["archive_long_path_len"], f"{tname} long path len={max_len} != {cmp_exp['archive_long_path_len']}")
            texts = [tf.extractfile(m).read().decode("utf-8") for m in members]
            for tok, want in tmeta["counts"].items():
                got = sum(t.count(tok) for t in texts)
                check(got == want, f"{tname} count[{tok!r}]={got} != {want}")
            if "archive_needle_count" in tmeta:
                check(tmeta["archive_needle_count"] == cmp_exp["archive_needle_count"], f"{tname} archive_needle_count mismatch")
            for pat, want_rm in tmeta["regex_matches"].items():
                got_m = sum(fixtures_gen._compute_line_regex_counts(t, pat)["matches"] for t in texts)
                got_ml = sum(fixtures_gen._compute_line_regex_counts(t, pat)["matched_lines"] for t in texts)
                check({"matches": got_m, "matched_lines": got_ml} == want_rm, f"{tname} regex_matches[{pat!r}] mismatch")

    checked_cmp_keys.update({"nested_zip_inner_tar_gz", "nested_depth3.zip"})
    with zipfile.ZipFile(fx / "compressed/nested.zip", "r") as zf:
        check(cmp_exp["nested_zip_inner_tar_gz"] in zf.namelist(), "nested.zip missing recorded inner tar.gz")
    nd3_meta = cmp_exp["nested_depth3.zip"]
    check(nd3_meta["depth"] == 3, "nested_depth3.zip depth != 3")
    with zipfile.ZipFile(fx / "compressed/nested_depth3.zip", "r") as zf0:
        d1 = zf0.read("top.txt").decode("utf-8")
        with zipfile.ZipFile(io.BytesIO(zf0.read("level1.zip")), "r") as zf1:
            d2 = zf1.read("mid.txt").decode("utf-8")
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(zf1.read("level2.tar.gz"))), mode="r") as tf2:
                d3 = tf2.extractfile("deep/leaf.txt").read().decode("utf-8")
    all_d = d1 + d2 + d3
    for tok, want in nd3_meta["counts"].items():
        check(all_d.count(tok) == want, f"nested_depth3.zip {tok!r} count mismatch")
    check(set(cmp_exp.keys()) == checked_cmp_keys,
          f"Unreconciled compressed keys: {sorted(set(cmp_exp.keys()) - checked_cmp_keys)}")

    # ------------------------------------------------------------------
    # 5. Security (100% of keys)
    # ------------------------------------------------------------------
    sec_exp = exp.get("security", {})
    checked_sec_keys = set()

    for bname, dec_fn in (
        ("zip_bomb.gz", lambda b: gzip.decompress(b)),
        ("zip_bomb.zst", lambda b: _zstd_decompress(b)),
        ("zip_bomb.zip", lambda b: zipfile.ZipFile(io.BytesIO(b), "r").read("bomb.txt")),
    ):
        checked_sec_keys.add(bname)
        bmeta = sec_exp[bname]
        braw = (fx / "security" / bname).read_bytes()
        bdec = dec_fn(braw)
        check(len(braw) == bmeta["compressed_bytes"], f"security/{bname} compressed_bytes mismatch")
        check(len(bdec) == bmeta["decompressed_bytes"], f"security/{bname} decompressed_bytes mismatch")
        check(round(len(bdec) / len(braw), 2) == bmeta["compression_ratio"], f"security/{bname} compression_ratio mismatch")

    checked_sec_keys.add("zip_slip.tar")
    with tarfile.open(fx / "security/zip_slip.tar", "r") as tf:
        ms = tf.getmembers()
        syms = [m for m in ms if m.issym()]
        safe = [m for m in ms if m.isfile() and m.name.startswith("safe/")]
        mal = [m for m in ms if m.isfile() and not m.name.startswith("safe/")]
        check(len(syms) == sec_exp["zip_slip.tar"]["symlink_entries"], "zip_slip.tar symlink_entries mismatch")
        check(len(safe) == sec_exp["zip_slip.tar"]["safe_entries"], "zip_slip.tar safe_entries mismatch")
        check(len(mal) == sec_exp["zip_slip.tar"]["malicious_entries"], "zip_slip.tar malicious_entries mismatch")

    checked_sec_keys.add("zip_slip.zip")
    with zipfile.ZipFile(fx / "security/zip_slip.zip", "r") as zf:
        infos = zf.infolist()
        syms = [zi for zi in infos if ((zi.external_attr >> 16) & 0o170000) == 0o120000]
        safe = [zi for zi in infos if zi.filename.startswith("safe/")]
        mal = [zi for zi in infos if zi not in syms and zi not in safe]
        check(len(syms) == sec_exp["zip_slip.zip"]["symlink_entries"], "zip_slip.zip symlink_entries mismatch")
        check(len(safe) == sec_exp["zip_slip.zip"]["safe_entries"], "zip_slip.zip safe_entries mismatch")
        check(len(mal) == sec_exp["zip_slip.zip"]["malicious_entries"], "zip_slip.zip malicious_entries mismatch")

    checked_sec_keys.add("zip_slip_hardlink.tar")
    with tarfile.open(fx / "security/zip_slip_hardlink.tar", "r") as tf:
        ms = tf.getmembers()
        lnks = [m for m in ms if m.islnk()]
        safe = [m for m in ms if m.isfile() and m.name.startswith("safe/")]
        mal = [m for m in ms if m.isfile() and not m.name.startswith("safe/")]
        check(len(lnks) == sec_exp["zip_slip_hardlink.tar"]["hardlink_entries"], "zip_slip_hardlink.tar hardlink_entries mismatch")
        check(len(safe) == sec_exp["zip_slip_hardlink.tar"]["safe_entries"], "zip_slip_hardlink.tar safe_entries mismatch")
        check(len(mal) == sec_exp["zip_slip_hardlink.tar"]["malicious_entries"], "zip_slip_hardlink.tar malicious_entries mismatch")

    for cname in (
        "corrupt_truncated.gz", "corrupt_truncated.zst", "corrupt_truncated.xz",
        "corrupt_truncated.bz2", "corrupt_truncated.lz4", "corrupt_truncated.br",
        "corrupt_truncated.zlib", "corrupt_truncated.tar", "corrupt_truncated.zip",
    ):
        checked_sec_keys.add(cname)
        craw = (fx / "security" / cname).read_bytes()
        check(len(craw) == sec_exp[cname]["size_bytes"], f"security/{cname} size_bytes mismatch")

    checked_sec_keys.add("encrypted_entry.zip")
    enc_meta = sec_exp["encrypted_entry.zip"]
    enc_raw = (fx / "security/encrypted_entry.zip").read_bytes()
    check(len(enc_raw) == enc_meta["size_bytes"], "security/encrypted_entry.zip size_bytes mismatch")
    with zipfile.ZipFile(io.BytesIO(enc_raw), "r") as zf:
        infos = zf.infolist()
        check(len(infos) == enc_meta["entries"], "encrypted_entry.zip entries mismatch")
        check((infos[0].flag_bits & 0x0001) == enc_meta["flag_bits"], "encrypted_entry.zip flag_bits mismatch")
        check(infos[0].compress_type == enc_meta["compress_type"], "encrypted_entry.zip compress_type mismatch")

    checked_sec_keys.add("many_entries.tar")
    me_meta = sec_exp["many_entries.tar"]
    with tarfile.open(fx / "security/many_entries.tar", "r") as tf:
        ms = [m for m in tf.getmembers() if m.isfile()]
        check(len(ms) == me_meta["entry_count"], "many_entries.tar entry_count mismatch")
        for tok, want in me_meta["counts"].items():
            got = sum(tf.extractfile(m).read().decode("utf-8").count(tok) for m in ms)
            check(got == want, f"many_entries.tar {tok!r}={got} != {want}")
    check(set(sec_exp.keys()) == checked_sec_keys,
          f"Unreconciled security keys: {sorted(set(sec_exp.keys()) - checked_sec_keys)}")

    # ------------------------------------------------------------------
    # 6. Walk Trees (100% disk walk reconciliation)
    # ------------------------------------------------------------------
    wt_dir = fx / "walk_tree"
    wt_exp = exp["walk_tree"]
    wt_disk = sorted(p.relative_to(wt_dir).as_posix() for p in wt_dir.rglob("*") if p.is_file())
    wt_vis = wt_exp["visible_default_files"]
    wt_ign = wt_exp["ignored_files"]
    wt_dot = wt_exp["dotfiles"]
    check(len(wt_vis) == wt_exp["visible_default_count"], "walk_tree visible_default_count mismatch")
    check(sorted(wt_vis + wt_ign + wt_dot) == wt_disk,
          f"walk_tree disk file partition mismatch: disk={len(wt_disk)}, listed={len(wt_vis) + len(wt_ign) + len(wt_dot)}")
    wt_needle_hits = sum(1 for rel in wt_vis if b"WALK_TREE_NEEDLE" in (wt_dir / rel).read_bytes())
    check(wt_needle_hits == wt_exp["needle_in_visible_default"],
          f"walk_tree needle_in_visible_default={wt_needle_hits} != {wt_exp['needle_in_visible_default']}")
    for drel in wt_dot:
        check(any(part.startswith(".") for part in Path(drel).parts), f"walk_tree dotfile {drel!r} has no dot component")

    wte_dir = fx / "walk_tree_extended"
    wte_exp = exp["walk_tree_extended"]
    wte_disk = sorted(p.relative_to(wte_dir).as_posix() for p in wte_dir.rglob("*") if p.is_file())
    wte_vis_all = wte_exp["visible_default_all_files"]
    wte_vis_txt = wte_exp["visible_default_text_files"]
    wte_ign = wte_exp["ignored_files"]
    wte_hid = wte_exp["hidden_files"]
    check(len(wte_vis_all) == wte_exp["visible_default_all_count"], "walk_tree_extended visible_default_all_count mismatch")
    check(sorted(wte_vis_all + wte_ign + wte_hid) == wte_disk,
          f"walk_tree_extended disk file partition mismatch: disk={len(wte_disk)}")
    check(sorted(wte_vis_txt + ["visible_binary.bin"]) == sorted(wte_vis_all),
          "walk_tree_extended visible_default_text_files + visible_binary.bin != visible_default_all_files")
    wte_needle_hits = sum(1 for rel in wte_vis_txt if b"WALK_EXT_NEEDLE" in (wte_dir / rel).read_bytes())
    check(wte_needle_hits == wte_exp["needle_in_visible_text_files"],
          f"walk_tree_extended needle_in_visible_text_files={wte_needle_hits} != {wte_exp['needle_in_visible_text_files']}")
    check((wte_dir / "big_visible.txt").stat().st_size == wte_exp["big_visible_size_bytes"],
          "walk_tree_extended big_visible_size_bytes mismatch")
    check(b"\x00" in (wte_dir / "visible_binary.bin").read_bytes(),
          "walk_tree_extended visible_binary.bin missing NUL byte")


def _verify_tier_gates(corpus_root: Path, tier: str, entries: List[Dict[str, Any]]) -> List[str]:
    errors: List[str] = []
    by_rel = {e["path"]: e for e in entries}

    def check(cond: bool, msg: str) -> None:
        if not cond:
            errors.append(msg)

    # Tier 0 fixture gates
    if tier == "fixtures":
        fx = corpus_root / "fixtures"
        exp_path = fx / "expected_counts.json"
        check(exp_path.exists(), "Missing corpus/fixtures/expected_counts.json")
        if exp_path.exists():
            exp = json.loads(exp_path.read_text(encoding="utf-8"))
            _verify_expected_counts(fx, exp, check)

        mal_e = by_rel.get("fixtures/encodings/malformed_utf8.bin")
        check(mal_e is not None and mal_e["utf8_valid_pct"] < 100.0, "malformed_utf8.bin must have invalid UTF-8 bytes")

        # Security bombs (gz, zst, zip)
        bomb_gz_raw = (fx / "security/zip_bomb.gz").read_bytes()
        bomb_gz_dec = gzip.decompress(bomb_gz_raw)
        check(len(bomb_gz_dec) >= 8 * 1024 * 1024 and (len(bomb_gz_dec) / len(bomb_gz_raw)) >= 500.0,
              "zip_bomb.gz failed bomb criteria")

        bomb_zst_raw = (fx / "security/zip_bomb.zst").read_bytes()
        bomb_zst_dec = _zstd_decompress(bomb_zst_raw)
        check(len(bomb_zst_dec) >= 8 * 1024 * 1024 and (len(bomb_zst_dec) / len(bomb_zst_raw)) >= 500.0,
              "zip_bomb.zst failed bomb criteria")

        bomb_zip_raw = (fx / "security/zip_bomb.zip").read_bytes()
        with zipfile.ZipFile(io.BytesIO(bomb_zip_raw), "r") as zf:
            bomb_zip_dec = zf.read("bomb.txt")
        check(len(bomb_zip_dec) >= 8 * 1024 * 1024 and (len(bomb_zip_dec) / len(bomb_zip_raw)) >= 500.0,
              "zip_bomb.zip failed bomb criteria")

        # Zip-slip tar, zip, hardlink tar, many_entries tar
        with tarfile.open(fx / "security/zip_slip.tar", "r") as tf:
            members = tf.getmembers()
            check(any(".." in m.name for m in members), "zip_slip.tar missing '..' traversal entry")
            check(any(m.issym() for m in members), "zip_slip.tar missing symlink entry")
        with zipfile.ZipFile(fx / "security/zip_slip.zip", "r") as zf:
            check(any(".." in n for n in zf.namelist()), "zip_slip.zip missing '..' traversal entry")
        with tarfile.open(fx / "security/zip_slip_hardlink.tar", "r") as tf:
            members = tf.getmembers()
            check(any(m.islnk() for m in members), "zip_slip_hardlink.tar missing hardlink entry")
            check(any(".." in m.name for m in members), "zip_slip_hardlink.tar missing '..' entry")
        with tarfile.open(fx / "security/many_entries.tar", "r") as tf:
            check(len(tf.getmembers()) == 250, f"many_entries.tar entry count != 250 ({len(tf.getmembers())})")

        # Corrupt truncated codecs & archives + encrypted zip must fail cleanly
        def must_fail(label: str, fn) -> None:
            failed = False
            try:
                fn()
            except Exception:
                failed = True
            check(failed, f"{label} unexpectedly succeeded cleanly")

        must_fail("corrupt_truncated.gz", lambda: gzip.decompress((fx / "security/corrupt_truncated.gz").read_bytes()))
        must_fail("corrupt_truncated.zst", lambda: _zstd_decompress((fx / "security/corrupt_truncated.zst").read_bytes()))
        must_fail("corrupt_truncated.xz", lambda: subprocess.run(["xz", "-d", "-c"], input=(fx / "security/corrupt_truncated.xz").read_bytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True))
        must_fail("corrupt_truncated.bz2", lambda: subprocess.run(["bzip2", "-d", "-c"], input=(fx / "security/corrupt_truncated.bz2").read_bytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True))
        must_fail("corrupt_truncated.lz4", lambda: subprocess.run(["lz4", "-d", "-q", "-c"], input=(fx / "security/corrupt_truncated.lz4").read_bytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True))
        must_fail("corrupt_truncated.br", lambda: subprocess.run(["brotli", "-d", "-c"], input=(fx / "security/corrupt_truncated.br").read_bytes(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True))
        must_fail("corrupt_truncated.zlib", lambda: zlib.decompress((fx / "security/corrupt_truncated.zlib").read_bytes()))
        must_fail("corrupt_truncated.tar", lambda: tarfile.open(fx / "security/corrupt_truncated.tar", "r").getmembers())
        must_fail("corrupt_truncated.zip", lambda: zipfile.ZipFile(fx / "security/corrupt_truncated.zip", "r").testzip())
        must_fail("encrypted_entry.zip", lambda: zipfile.ZipFile(fx / "security/encrypted_entry.zip", "r").read("secret_encrypted.txt"))

        # Non-corrupt compressed fixtures round-trip cleanly to sample.txt
        ref = (fx / "compressed/sample.txt").read_bytes()
        check(gzip.decompress((fx / "compressed/sample.txt.gz").read_bytes()) == ref, "sample.txt.gz mismatch")
        check(gzip.decompress((fx / "compressed/sample_multimember.txt.gz").read_bytes()) == ref, "sample_multimember.txt.gz mismatch")
        check(_zstd_decompress((fx / "compressed/sample.txt.zst").read_bytes()) == ref, "sample.txt.zst mismatch")
        check(zlib.decompress((fx / "compressed/sample.txt.zlib").read_bytes()) == ref, "sample.txt.zlib mismatch")
        check(zlib.decompress((fx / "compressed/sample.txt.deflate").read_bytes(), -15) == ref, "sample.txt.deflate mismatch")
        check(subprocess.run(["brotli", "-d", "-c"], input=(fx / "compressed/sample.txt.br").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.br mismatch")
        check(subprocess.run(["xz", "-d", "-c"], input=(fx / "compressed/sample.txt.xz").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.xz mismatch")
        check(subprocess.run(["bzip2", "-d", "-c"], input=(fx / "compressed/sample.txt.bz2").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.bz2 mismatch")
        check(subprocess.run(["lz4", "-d", "-q", "-c"], input=(fx / "compressed/sample.txt.lz4").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.lz4 mismatch")

        # Seekable Zstd format header/footer + full decompression parity
        sz_raw = (fx / "compressed/sample_seekable.txt.zst").read_bytes()
        check(_zstd_decompress(sz_raw) == ref, "sample_seekable.txt.zst decompressed content mismatch")
        num_frames, desc, fmagic = struct.unpack("<IBI", sz_raw[-9:])
        check(fmagic == 0x8F92EAB1 and desc == 0 and num_frames == 4, "sample_seekable.txt.zst invalid seek-table footer")
        st_len = 8 + num_frames * 8 + 9
        smagic, sfsize = struct.unpack("<II", sz_raw[-st_len : -st_len + 8])
        check(smagic == 0x184D2A5E and sfsize == num_frames * 8 + 9, "sample_seekable.txt.zst invalid skippable frame header")

        # Archives round-trip parity (tar, tar.gz, tar.zst, tar.xz, tar.bz2, tar.lz4, pax.tar, zip, nested.zip, nested_depth3.zip)
        tar_ref = (fx / "compressed/archive.tar").read_bytes()
        check(gzip.decompress((fx / "compressed/archive.tar.gz").read_bytes()) == tar_ref, "archive.tar.gz mismatch")
        check(_zstd_decompress((fx / "compressed/archive.tar.zst").read_bytes()) == tar_ref, "archive.tar.zst mismatch")
        check(subprocess.run(["xz", "-d", "-c"], input=(fx / "compressed/archive.tar.xz").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == tar_ref, "archive.tar.xz mismatch")
        check(subprocess.run(["bzip2", "-d", "-c"], input=(fx / "compressed/archive.tar.bz2").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == tar_ref, "archive.tar.bz2 mismatch")
        check(subprocess.run(["lz4", "-d", "-q", "-c"], input=(fx / "compressed/archive.tar.lz4").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == tar_ref, "archive.tar.lz4 mismatch")

        for tname in ("archive.tar", "archive_pax.tar"):
            with tarfile.open(fx / "compressed" / tname, "r") as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
                check(len(members) == 3, f"{tname}: expected 3 file entries, got {len(members)}")
                hits = sum(tf.extractfile(m).read().count(b"ARCHIVE_NEEDLE_HIT") for m in members)
                check(hits == 3, f"{tname}: expected 3 ARCHIVE_NEEDLE_HIT, got {hits}")
        with zipfile.ZipFile(fx / "compressed/archive.zip", "r") as zf:
            check(len(zf.namelist()) == 3, "archive.zip expected 3 entries")
            check(sum(zf.read(n).count(b"ARCHIVE_NEEDLE_HIT") for n in zf.namelist()) == 3, "archive.zip needle mismatch")
        with zipfile.ZipFile(fx / "compressed/nested.zip", "r") as zf:
            check("inner/bundle.tar.gz" in zf.namelist(), "nested.zip missing inner/bundle.tar.gz")
            check(gzip.decompress(zf.read("inner/bundle.tar.gz")) == tar_ref, "nested.zip inner tar.gz mismatch")
        with zipfile.ZipFile(fx / "compressed/nested_depth3.zip", "r") as zf0:
            check(b"DEPTH1_NEEDLE" in zf0.read("top.txt"), "nested_depth3.zip missing DEPTH1_NEEDLE")
            with zipfile.ZipFile(io.BytesIO(zf0.read("level1.zip")), "r") as zf1:
                check(b"DEPTH2_NEEDLE" in zf1.read("mid.txt"), "nested_depth3.zip missing DEPTH2_NEEDLE")
                inner_tar = gzip.decompress(zf1.read("level2.tar.gz"))
                with tarfile.open(fileobj=io.BytesIO(inner_tar), mode="r") as tf2:
                    check(b"DEPTH3_NEEDLE" in tf2.extractfile("deep/leaf.txt").read(), "nested_depth3.zip missing DEPTH3_NEEDLE")
        return errors

    # Tier 1+ (smoke / standard / large) strict statistical realism gates
    base = f"generated/{tier}"
    code_meta_suffixes = (".gitignore", ".ignore", ".rgignore", ".env.sample", ".tmp")
    for e in entries:
        cat = e["category"]
        p = e["path"]
        if cat == "prose":
            check(4.2 <= e["shannon_h1"] <= 4.85, f"{p}: H1={e['shannon_h1']} outside [4.2, 4.85]")
            check(2.2 <= e["bigram_h2"] <= 4.0, f"{p}: H2={e['bigram_h2']} outside [2.2, 4.0]")
            check(1.8 <= e["zstd3_ratio"] <= 6.0, f"{p}: zstd3_ratio={e['zstd3_ratio']} outside [1.8, 6.0]")
            check(e["line_len"]["stddev"] >= 15.0, f"{p}: line stddev={e['line_len']['stddev']} < 15")
            check(35 <= e["line_len"]["p50"] <= 95, f"{p}: line p50={e['line_len']['p50']} outside [35, 95]")
            check(e["utf8_valid_pct"] == 100.0, f"{p}: invalid UTF-8 ({e['utf8_valid_pct']}%)")
            check(e["nul_bytes"] == 0, f"{p}: unexpected NUL bytes ({e['nul_bytes']})")
            check(e["zipf_unique_tokens"] >= 1500, f"{p}: too few unique tokens ({e['zipf_unique_tokens']})")
        elif cat == "logs":
            check(4.1 <= e["shannon_h1"] <= 5.2, f"{p}: H1={e['shannon_h1']} outside [4.1, 5.2]")
            check(e["zstd3_ratio"] < 7.5, f"{p}: zstd3_ratio={e['zstd3_ratio']} >= 7.5")
            check(e["line_len"]["stddev"] >= 10.0, f"{p}: line stddev={e['line_len']['stddev']} < 10")
            check(e["utf8_valid_pct"] == 100.0, f"{p}: invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: unexpected NUL bytes")
        elif cat == "multilingual_utf8":
            check(4.7 <= e["shannon_h1"] <= 6.45, f"{p}: H1={e['shannon_h1']} outside [4.7, 6.45]")
            check(e["zstd3_ratio"] < 7.0, f"{p}: zstd3_ratio={e['zstd3_ratio']} >= 7.0")
            check(e["line_len"]["stddev"] >= 10.0, f"{p}: line stddev={e['line_len']['stddev']} < 10")
            check(e["utf8_valid_pct"] == 100.0, f"{p}: invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: unexpected NUL bytes")
        elif cat == "adversarial":
            check(4.3 <= e["shannon_h1"] <= 5.6, f"{p}: H1={e['shannon_h1']} outside [4.3, 5.6]")
            check(e["zstd3_ratio"] < 7.5, f"{p}: zstd3_ratio={e['zstd3_ratio']} >= 7.5")
            check(e["utf8_valid_pct"] == 100.0, f"{p}: invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: unexpected NUL bytes")
        elif cat == "code" and not p.endswith(code_meta_suffixes):
            check(e["utf8_valid_pct"] == 100.0, f"{p}: code file invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: code file unexpected NUL bytes")
            if e["line_count"] >= 10:
                check(e["line_len"]["stddev"] >= 5.0, f"{p}: uniform code line lengths (stddev={e['line_len']['stddev']})")

    # Aggregate code_tree realism check
    code_entries = [e for e in entries if e["category"] == "code" and not e["path"].endswith(code_meta_suffixes)]
    if code_entries:
        total_code_sz = sum(e["size_bytes"] for e in code_entries)
        weighted_h1 = sum(e["shannon_h1"] * e["size_bytes"] for e in code_entries) / max(1, total_code_sz)
        chunks: List[bytes] = []
        acc_sz = 0
        for e in code_entries:
            b = (corpus_root / e["path"]).read_bytes()
            chunks.append(b)
            acc_sz += len(b)
            if acc_sz >= 4 * 1024 * 1024:
                break
        agg_zratio = _zstd3_ratio(b"".join(chunks))
        check(4.5 <= weighted_h1 <= 5.4, f"{base}/code_tree: aggregate H1={weighted_h1:.4f} outside [4.5, 5.4]")
        check(agg_zratio < 7.0, f"{base}/code_tree: cross-file zstd3_ratio={agg_zratio:.4f} >= 7.0")
        check(any("/code_tree/config/" in e["path"] and e["path"].endswith(".json") for e in code_entries),
              f"{base}/code_tree/config/ missing .json files")

    # Multilingual UTF-8 <-> GBK <-> UTF-16LE lossless round-trip & logical line parity check
    u8_p = corpus_root / base / "multilingual_utf8.txt"
    gbk_p = corpus_root / base / "multilingual_gbk.txt"
    u16_p = corpus_root / base / "multilingual_utf16le.txt"
    if u8_p.exists() and gbk_p.exists() and u16_p.exists():
        t_u8 = u8_p.read_text(encoding="utf-8")
        gbk_raw = gbk_p.read_bytes()
        u16_raw = u16_p.read_bytes()
        check(u16_raw.startswith(b"\xff\xfe"), f"{base}/multilingual_utf16le.txt missing FF FE BOM")
        check(gbk_raw.decode("gbk") == t_u8, f"{base}/multilingual_gbk.txt failed exact round-trip vs UTF-8")
        check(u16_raw.decode("utf-16") == t_u8, f"{base}/multilingual_utf16le.txt failed exact round-trip vs UTF-8")
        check("MULTILINGUAL_NEEDLE" in t_u8, f"{base}/multilingual_utf8.txt missing MULTILINGUAL_NEEDLE")
        e_u8 = by_rel.get(f"{base}/multilingual_utf8.txt")
        e_u16 = by_rel.get(f"{base}/multilingual_utf16le.txt")
        if e_u8 and e_u16:
            check(e_u8["line_count"] == e_u16["line_count"],
                  f"{base}/multilingual_utf16le.txt line_count={e_u16['line_count']} != utf8 {e_u8['line_count']}")

    # Full-Unicode standalone file check (Korean + Arabic + Emoji)
    full_u8_p = corpus_root / base / "multilingual_full_utf8.txt"
    if full_u8_p.exists():
        t_full = full_u8_p.read_text(encoding="utf-8")
        check(any("\uac00" <= c <= "\ud7a3" for c in t_full), f"{base}/multilingual_full_utf8.txt missing Korean Hangul")
        check(any("\u0600" <= c <= "\u06ff" for c in t_full), f"{base}/multilingual_full_utf8.txt missing Arabic")
        check(any(ord(c) > 0xFFFF for c in t_full), f"{base}/multilingual_full_utf8.txt missing 4-byte Emoji")

    # Verify Python Traceback & Java IOException both appear in logs_access_syslog.log
    sys_p = corpus_root / base / "logs_access_syslog.log"
    if sys_p.exists():
        sys_b = sys_p.read_bytes()
        check(b"Traceback (most recent call last):" in sys_b, f"{base}/logs_access_syslog.log missing Python tracebacks")
        check(b"java.io.IOException:" in sys_b, f"{base}/logs_access_syslog.log missing Java stack traces")

    # Tier 1+ compressed_standard round-trip integrity check
    cmp_dir = corpus_root / base / "compressed_standard"
    prose_p = corpus_root / base / "prose_en.txt"
    if cmp_dir.exists() and prose_p.exists():
        gz_sub = gzip.decompress((cmp_dir / "prose_en_sub.txt.gz").read_bytes())
        check(prose_p.read_bytes().startswith(gz_sub), f"{base}/compressed_standard/prose_en_sub.txt.gz is not exact prefix of prose_en.txt")
        if (cmp_dir / "prose_en_sub_multimember.txt.gz").exists():
            mm_cnt, mm_raw = _count_gzip_members((cmp_dir / "prose_en_sub_multimember.txt.gz").read_bytes())
            check(mm_cnt == 3 and mm_raw == gz_sub,
                  f"{base}/compressed_standard/prose_en_sub_multimember.txt.gz mismatch (members={mm_cnt})")
        check(_zstd_decompress((cmp_dir / "prose_en_sub.txt.zst").read_bytes()) == gz_sub, f"{base}/compressed_standard/prose_en_sub.txt.zst mismatch")
        check(subprocess.run(["xz", "-d", "-c"], input=(cmp_dir / "prose_en_sub.txt.xz").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == gz_sub,
              f"{base}/compressed_standard/prose_en_sub.txt.xz mismatch")
        check(subprocess.run(["bzip2", "-d", "-c"], input=(cmp_dir / "prose_en_sub.txt.bz2").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == gz_sub,
              f"{base}/compressed_standard/prose_en_sub.txt.bz2 mismatch")
        check(subprocess.run(["lz4", "-d", "-q", "-c"], input=(cmp_dir / "prose_en_sub.txt.lz4").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == gz_sub,
              f"{base}/compressed_standard/prose_en_sub.txt.lz4 mismatch")

        # code_bundle archive parity
        tgz_raw = gzip.decompress((cmp_dir / "code_bundle.tar.gz").read_bytes())
        if (cmp_dir / "code_bundle.tar.zst").exists():
            check(_zstd_decompress((cmp_dir / "code_bundle.tar.zst").read_bytes()) == tgz_raw,
                  f"{base}/compressed_standard/code_bundle.tar.zst mismatch vs .tar.gz")
        with tarfile.open(fileobj=io.BytesIO(tgz_raw), mode="r") as tf, zipfile.ZipFile(cmp_dir / "code_bundle.zip", "r") as zf:
            tar_names = sorted(m.name for m in tf.getmembers() if m.isfile())
            zip_names = sorted(zf.namelist())
            check(tar_names == zip_names and len(tar_names) > 0,
                  f"{base}/compressed_standard code_bundle tar vs zip entry mismatch")

    return errors


def verify_tier(
    corpus_root: Path,
    tier: str,
    write_manifest: bool,
    check_manifest: bool,
    strict_compressed_hash: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    t0 = time.perf_counter()
    target_dir = (corpus_root / "fixtures") if tier == "fixtures" else (corpus_root / "generated" / tier)
    if not target_dir.exists():
        print(f"[verify_corpus] ERROR: Tier '{tier}' directory does not exist: {target_dir}", file=sys.stderr)
        return False, {}

    files = sorted(p for p in target_dir.rglob("*") if p.is_file())
    entries = [analyze_file(corpus_root, p) for p in files]
    gate_errors = _verify_tier_gates(corpus_root, tier, entries)

    code_meta_suffixes = (".gitignore", ".ignore", ".rgignore", ".env.sample", ".tmp")
    code_entries = [e for e in entries if e["category"] == "code" and not e["path"].endswith(code_meta_suffixes)]
    code_summary: Optional[Dict[str, Any]] = None
    if code_entries:
        tot = sum(e["size_bytes"] for e in code_entries)
        wh1 = sum(e["shannon_h1"] * e["size_bytes"] for e in code_entries) / max(1, tot)
        wh2 = sum(e["bigram_h2"] * e["size_bytes"] for e in code_entries) / max(1, tot)
        chunks = []
        acc = 0
        for e in code_entries:
            b = (corpus_root / e["path"]).read_bytes()
            chunks.append(b)
            acc += len(b)
            if acc >= 4 * 1024 * 1024:
                break
        code_summary = {
            "file_count": len(code_entries),
            "size_bytes": tot,
            "weighted_shannon_h1": round(wh1, 4),
            "weighted_bigram_h2": round(wh2, 4),
            "cross_file_zstd3_ratio": _zstd3_ratio(b"".join(chunks)),
            "avg_line_p50": round(sum(e["line_len"]["p50"] for e in code_entries) / len(code_entries), 1),
            "avg_line_p95": round(sum(e["line_len"]["p95"] for e in code_entries) / len(code_entries), 1),
            "avg_line_stddev": round(sum(e["line_len"]["stddev"] for e in code_entries) / len(code_entries), 1),
            "utf8_valid_pct": min(e["utf8_valid_pct"] for e in code_entries),
        }

    manifest_files = [_to_manifest_file_entry(e, tier) for e in entries]
    major_stats = (
        [
            {
                "path": e["path"],
                "category": e["category"],
                "size_bytes": e["size_bytes"],
                "line_count": e["line_count"],
                "shannon_h1": e["shannon_h1"],
                "bigram_h2": e["bigram_h2"],
                "line_p50": e["line_len"]["p50"],
                "line_p95": e["line_len"]["p95"],
                "line_stddev": e["line_len"]["stddev"],
                "utf8_valid_pct": e["utf8_valid_pct"],
                "zipf_unique_tokens": e["zipf_unique_tokens"],
            }
            for e in entries
            if e["category"] in ("prose", "logs", "multilingual_utf8", "multilingual_gbk", "multilingual_utf16le", "adversarial")
        ]
        if tier != "fixtures"
        else []
    )

    manifest_path = corpus_root / "manifests" / f"{tier}.manifest.json"
    manifest_obj: Dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "tier": tier,
        "license": CORPUS_LICENSE,
        "generator_version": lexicon.GENERATOR_VERSION,
        "seed": fixtures_gen_seed(tier),
    }
    if tier == "fixtures":
        manifest_obj["ext_seed"] = fixtures_gen.FIXTURE_EXT_SEED
    manifest_obj.update({
        "tool_versions": _collect_tool_versions(),
        "file_count": len(entries),
        "total_bytes": sum(e["size_bytes"] for e in entries),
        "code_tree_summary": code_summary,
        "major_file_stats": major_stats if major_stats else None,
        "files": manifest_files,
    })

    if check_manifest:
        if not manifest_path.exists():
            gate_errors.append(f"Manifest not found for --check-manifest: {manifest_path}")
        else:
            ref = json.loads(manifest_path.read_text(encoding="utf-8"))
            ref_map = {f["path"]: f for f in ref.get("files", [])}
            cur_map = {f["path"]: f for f in manifest_files}
            if set(ref_map.keys()) != set(cur_map.keys()):
                missing = sorted(set(ref_map) - set(cur_map))
                extra = sorted(set(cur_map) - set(ref_map))
                gate_errors.append(f"Manifest file set mismatch: missing={missing[:5]}, extra={extra[:5]}")
            for path_k, ref_f in ref_map.items():
                cur_f = cur_map.get(path_k)
                if cur_f is None:
                    continue
                is_compressed_ref = "uncompressed_sha256" in ref_f
                if is_compressed_ref:
                    for key in ("codec", "uncompressed_size", "uncompressed_sha256", "member_count", "entry_count"):
                        if key in ref_f and cur_f.get(key) != ref_f.get(key):
                            gate_errors.append(
                                f"Manifest {key} mismatch for {path_k}: "
                                f"expected {ref_f.get(key)!r}, got {cur_f.get(key)!r}"
                            )
                    if tier == "fixtures" or strict_compressed_hash:
                        ref_csha = ref_f.get("compressed_sha256", ref_f.get("sha256"))
                        cur_csha = cur_f.get("compressed_sha256", cur_f.get("sha256"))
                        ref_csz = ref_f.get("size_bytes", ref_f.get("compressed_size_bytes"))
                        cur_csz = cur_f.get("size_bytes", cur_f.get("compressed_size_bytes"))
                        if cur_csha != ref_csha or cur_csz != ref_csz:
                            gate_errors.append(
                                f"Compressed SHA-256/size mismatch for {path_k}: "
                                f"expected {str(ref_csha)[:12]}({ref_csz}), got {str(cur_csha)[:12]}({cur_csz})"
                            )
                else:
                    if cur_f.get("sha256") != ref_f.get("sha256") or cur_f.get("size_bytes") != ref_f.get("size_bytes"):
                        gate_errors.append(
                            f"SHA-256/size mismatch for {path_k}: "
                            f"expected {str(ref_f.get('sha256'))[:12]}({ref_f.get('size_bytes')}), "
                            f"got {str(cur_f.get('sha256'))[:12]}({cur_f.get('size_bytes')})"
                        )
                    for key in ("line_count", "utf8_valid_pct", "entry_count"):
                        if key in ref_f and cur_f.get(key) != ref_f.get(key):
                            gate_errors.append(
                                f"Manifest {key} mismatch for {path_k}: "
                                f"expected {ref_f.get(key)!r}, got {cur_f.get(key)!r}"
                            )

    if write_manifest and not gate_errors:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_bytes((json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    dt = time.perf_counter() - t0
    status = "PASS" if not gate_errors else "FAIL"
    print(
        f"[verify_corpus] Tier '{tier}': {status} "
        f"({len(entries)} files, {manifest_obj['total_bytes'] / (1024 * 1024):.2f} MiB, {dt:.2f}s)"
    )

    major = [
        e for e in entries
        if e["category"] not in ("code", "walk_tree", "metadata")
        and "/code_tree/build/" not in e["path"]
    ]
    if major:
        print(f"  {'Path':<56} {'Size':>10} {'H1':>6} {'H2':>6} {'Zstd3':>6} {'p50/p95/sd':>15} {'UTF8%':>6}")
        for e in major:
            ll = e["line_len"]
            sz_s = f"{e['size_bytes'] / (1024 * 1024):.2f} MiB" if e["size_bytes"] >= 1024 * 1024 else f"{e['size_bytes'] / 1024:.1f} KiB"
            p_str = f"{ll['p50']}/{ll['p95']}/{ll['stddev']:.1f}"
            print(
                f"  {e['path']:<56} {sz_s:>10} {e['shannon_h1']:>6.3f} {e['bigram_h2']:>6.3f} "
                f"{e['zstd3_ratio']:>6.2f} {p_str:>15} {e['utf8_valid_pct']:>6.1f}"
            )
    if code_summary:
        cs = code_summary
        p_str = f"{cs['avg_line_p50']:.0f}/{cs['avg_line_p95']:.0f}/{cs['avg_line_stddev']:.1f}"
        code_label = f"generated/{tier}/code_tree/ ({cs['file_count']} files)"
        print(
            f"  {code_label:<56} "
            f"{cs['size_bytes'] / (1024 * 1024):>6.2f} MiB "
            f"{cs['weighted_shannon_h1']:>6.3f} {cs['weighted_bigram_h2']:>6.3f} "
            f"{cs['cross_file_zstd3_ratio']:>6.2f} {p_str:>15} {cs['utf8_valid_pct']:>6.1f}"
        )

    if gate_errors:
        print("  QUALITY GATE FAILURES:", file=sys.stderr)
        for err in gate_errors:
            print(f"    - {err}", file=sys.stderr)
        return False, manifest_obj

    if write_manifest:
        print(f"  Wrote manifest: {manifest_path}")
    return True, manifest_obj


def verify_queries(repo_root: Path, queries_path: Path) -> bool:
    """Validate suites/queries/standard_queries.json schema, targets, unique IDs, and hit-count sanity."""
    errors: List[str] = []
    if not queries_path.exists():
        print(f"[verify_corpus] ERROR: Queries file not found: {queries_path}", file=sys.stderr)
        return False
    doc = json.loads(queries_path.read_text(encoding="utf-8"))
    queries = doc.get("queries")
    if not isinstance(queries, list) or not queries:
        print("[verify_corpus] ERROR: 'queries' must be a non-empty list", file=sys.stderr)
        return False

    seen_ids = set()
    valid_models = {"count", "grep", "extract", "replace", "files"}
    rg_bin = shutil.which("rg")
    expected_miss_ids = {"lit_zero_miss", "adv_late_nul_binary_skip"}
    env = clean_env()

    for idx, q in enumerate(queries):
        for req in ("id", "category", "name", "description", "model", "target", "args", "threads", "sort_output"):
            if req not in q:
                errors.append(f"Query #{idx} missing required field {req!r}")
        qid = q.get("id", f"#{idx}")
        if qid in seen_ids:
            errors.append(f"Duplicate query id: {qid}")
        seen_ids.add(qid)
        if q.get("model") not in valid_models:
            errors.append(f"Query {qid}: invalid model {q.get('model')!r}")
        if "benchmark" in q and not isinstance(q["benchmark"], bool):
            errors.append(f"Query {qid}: 'benchmark' must be boolean")

        target = q.get("target")
        if not isinstance(target, str) or not target.strip():
            errors.append(f"Query {qid}: 'target' must be a non-empty relative path string")
            continue
        target_p = repo_root / target
        if not target_p.exists():
            errors.append(f"Query {qid}: target does not exist: {target}")
            continue
        if rg_bin:
            cmd = [rg_bin, *q["args"], target]
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if proc.returncode not in (0, 1):
                errors.append(f"Query {qid}: rg returned error exit code {proc.returncode}: {proc.stderr.decode('utf-8', 'replace').strip()[:160]}")
            elif qid in expected_miss_ids or q.get("expect_no_match", False):
                if proc.returncode != 1:
                    errors.append(f"Query {qid}: expected exit 1 (no match), got {proc.returncode}")
            else:
                if proc.returncode != 0 or not proc.stdout:
                    errors.append(f"Query {qid}: expected >=1 match (rc=0), got rc={proc.returncode}")

    if errors:
        print(f"[verify_corpus] Query catalog FAIL ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return False

    bench_n = sum(1 for q in queries if q.get("benchmark", True))
    parity_only_n = len(queries) - bench_n
    print(f"[verify_corpus] Query catalog PASS ({len(queries)} queries: {bench_n} benchmark, {parity_only_n} parity-only)")
    return True


def verify_repro(corpus_root: Path, tiers: List[str]) -> bool:
    """Regenerate requested tier(s) into a temporary directory and verify 100% bit-for-bit SHA-256 identity."""
    import generate_corpus  # noqa: E402

    all_ok = True
    with tempfile.TemporaryDirectory(prefix="wg_repro_") as tmp:
        tmp_root = Path(tmp)
        for tier in tiers:
            t0 = time.perf_counter()
            seed = fixtures_gen_seed(tier)
            generate_corpus.generate_tier(tmp_root, tier, seed)
            orig_dir = (corpus_root / "fixtures") if tier == "fixtures" else (corpus_root / "generated" / tier)
            new_dir = (tmp_root / "fixtures") if tier == "fixtures" else (tmp_root / "generated" / tier)
            orig_files = {p.relative_to(orig_dir).as_posix(): p for p in orig_dir.rglob("*") if p.is_file()}
            new_files = {p.relative_to(new_dir).as_posix(): p for p in new_dir.rglob("*") if p.is_file()}
            diffs: List[str] = []
            if set(orig_files) != set(new_files):
                diffs.append(f"file set differs: missing={sorted(set(orig_files) - set(new_files))[:5]} extra={sorted(set(new_files) - set(orig_files))[:5]}")
            for rel in sorted(set(orig_files) & set(new_files)):
                h1 = hashlib.sha256(orig_files[rel].read_bytes()).hexdigest()
                h2 = hashlib.sha256(new_files[rel].read_bytes()).hexdigest()
                if h1 != h2:
                    diffs.append(f"{rel}: {h1[:12]} != {h2[:12]}")
            dt = time.perf_counter() - t0
            if diffs:
                all_ok = False
                print(f"[verify_corpus] Repro tier '{tier}': FAIL ({len(diffs)} diffs, {dt:.2f}s)", file=sys.stderr)
                for d in diffs[:10]:
                    print(f"  - {d}", file=sys.stderr)
            else:
                print(f"[verify_corpus] Repro tier '{tier}': PASS ({len(orig_files)} files 100% bit-for-bit identical, {dt:.2f}s)")
    return all_ok


def fixtures_gen_seed(tier: str) -> int:
    return fixtures_gen.FIXTURE_SEED if tier == "fixtures" else lexicon.DEFAULT_SEED


def main() -> int:
    parser = argparse.ArgumentParser(description="Statistical quality auditor and Schema 1.2 manifest verifier")
    parser.add_argument(
        "--tier",
        choices=["fixtures", "smoke", "standard", "large", "all"],
        default="all",
        help="Corpus tier to verify ('all' verifies fixtures and standard)",
    )
    parser.add_argument("--write-manifest", action="store_true", help="Write corpus/manifests/<tier>.manifest.json")
    parser.add_argument("--check-manifest", action="store_true", help="Verify Schema 1.2 hashes, sizes, line counts, and decompressed invariants against saved manifest")
    parser.add_argument("--strict-compressed-hash", action="store_true", help="Also fail on compressed-stream SHA-256/size drift on generated tiers (host-compressor dependent)")
    parser.add_argument("--check-queries", action="store_true", help="Validate suites/queries/standard_queries.json schema and hits")
    parser.add_argument("--check-repro", action="store_true", help="Regenerate tier(s) in temp dir and assert bit-for-bit SHA-256 identity")
    parser.add_argument("--queries-file", type=Path, default=None, help="Override queries JSON path for --check-queries")
    parser.add_argument("--corpus-root", type=Path, default=None, help="Override corpus/ root directory")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    corpus_root = args.corpus_root or (repo_root / "corpus")

    tiers = ["fixtures", "standard"] if args.tier == "all" else [args.tier]
    all_ok = True
    for t in tiers:
        ok, _ = verify_tier(
            corpus_root,
            t,
            args.write_manifest,
            args.check_manifest,
            strict_compressed_hash=args.strict_compressed_hash,
        )
        all_ok = all_ok and ok

    if args.check_queries:
        qpath = args.queries_file or (repo_root / "suites" / "queries" / "standard_queries.json")
        all_ok = verify_queries(repo_root, qpath) and all_ok

    if args.check_repro:
        all_ok = verify_repro(corpus_root, tiers) and all_ok

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
