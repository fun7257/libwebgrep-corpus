#!/usr/bin/env python3
"""Strict statistical quality auditor and SHA-256 manifest verifier for libwebgrep-corpus.

Computes per-file entropy (H1, H2), zstd-3 compression ratio, line-length distribution
(min, p50, p95, p99, max, mean, stddev, skew), line-ending counts, UTF-8 validity %,
NUL bytes, top-10 byte share, Zipf unique tokens, encoding round-trip checks, security
fixture assertions, active expected_counts.json ground-truth validation, query catalog
validation (--check-queries), bit-for-bit reproducibility checks (--check-repro), and
SHA-256 cryptographic manifests.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import io
import json
import math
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
import lexicon  # noqa: E402

TOKEN_RE = re.compile(rb"[A-Za-z0-9_\x80-\xff]{2,}")
CORPUS_LICENSE = "MIT-0 / Synthetic-Zero-PII"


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


def _collect_tool_versions() -> Dict[str, str]:
    versions: Dict[str, str] = {"python": sys.version.split()[0]}
    for tool in ("gzip", "zstd", "xz", "bzip2", "lz4", "brotli"):
        if not shutil.which(tool):
            continue
        try:
            proc = subprocess.run(
                [tool, "--version"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=5,
                check=False,
            )
            first = (proc.stdout or "").strip().splitlines()
            if first:
                versions[tool] = first[0].strip()
        except Exception:
            pass
    return versions


def _stratified_sample(data: bytes, max_bytes: int) -> bytes:
    n = len(data)
    if n <= max_bytes:
        return data
    third = max_bytes // 3
    mid = (n - third) // 2
    return data[:third] + data[mid : mid + third] + data[n - (max_bytes - 2 * third) :]


def _shannon_h1_and_top10(data: bytes) -> Tuple[float, float]:
    n = len(data)
    if n == 0:
        return 0.0, 0.0
    sample = data if n <= 4 * 1024 * 1024 else _stratified_sample(data, 2 * 1024 * 1024)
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
    sample = _stratified_sample(data, 384 * 1024)
    n = len(sample) - 1
    if n <= 0:
        return 0.0
    uni = collections.Counter(sample[:-1])
    bi = collections.Counter(zip(sample, sample[1:]))
    h_joint = 0.0
    for c in bi.values():
        p = c / n
        h_joint -= p * math.log2(p)
    h_prev = 0.0
    for c in uni.values():
        p = c / n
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
        tok_sample = _stratified_sample(data, 1024 * 1024)
        uniq_tokens = len(set(TOKEN_RE.findall(tok_sample)))
    else:
        uniq_tokens = 0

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
    }


def _verify_expected_counts(fx: Path, exp: Dict[str, Any], check) -> None:
    """Actively cross-verify ground-truth counts and invariants in expected_counts.json against disk."""
    enc_exp = exp.get("encodings", {})
    utf8_txt = (fx / "encodings/utf8_multilingual.txt").read_text(encoding="utf-8")
    for tok, want in enc_exp["utf8_multilingual.txt"]["counts"].items():
        got = utf8_txt.count(tok)
        check(got == want, f"expected_counts utf8_multilingual.txt {tok!r}: got {got}, want {want}")

    # Canonical transcoded set (v1.0 triplet + v1.1 extended UTF-8 BOM, UTF-16 no-BOM, UTF-32 BOM)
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
        for tok, want in enc_exp["transcoded_triplet"]["counts"].items():
            got = canon_ref.count(tok)
            check(got == want, f"expected_counts transcoded_triplet {tok!r}: got {got}, want {want}")

    # Legacy & extended single-encoding fixtures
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
        meta = enc_exp.get(fname)
        check(meta is not None, f"expected_counts missing key encodings.{fname}")
        if meta is None:
            continue
        raw = (fx / "encodings" / fname).read_bytes()
        txt = raw.decode(codec)
        check(raw == txt.encode(codec), f"{fname} failed lossless {codec} round-trip")
        for tok, want in meta["counts"].items():
            got = txt.count(tok)
            check(got == want, f"expected_counts {fname} {tok!r}: got {got}, want {want}")

    # Verify utf8_chunk_boundary.txt actually straddles each recorded offset with a continuation byte
    cb_raw = (fx / "encodings/utf8_chunk_boundary.txt").read_bytes()
    for off in enc_exp["utf8_chunk_boundary.txt"]["straddle_offsets"]:
        check(0x80 <= cb_raw[off] <= 0xBF, f"utf8_chunk_boundary.txt offset {off} is not a UTF-8 continuation byte (0x{cb_raw[off]:02x})")

    # Malformed UTF-8
    mal_raw = (fx / "encodings/malformed_utf8.bin").read_bytes()
    _, mal_inv = _utf8_validity(mal_raw)
    check(mal_inv == enc_exp["malformed_utf8.bin"]["invalid_byte_positions"],
          f"malformed_utf8.bin invalid_byte_positions={mal_inv} != {enc_exp['malformed_utf8.bin']['invalid_byte_positions']}")
    check(mal_raw.count(b"VALID_NEEDLE_OK") == enc_exp["malformed_utf8.bin"]["counts"]["VALID_NEEDLE_OK"],
          "malformed_utf8.bin VALID_NEEDLE_OK count mismatch")

    # Boundaries
    bnd_exp = exp.get("boundaries", {})
    for fname in ("crlf_mixed.txt", "long_lines.txt", "binary_early_nul.bin", "binary_late_nul.bin",
                  "null_data_records.bin", "cr_only_mixed.txt", "buffer_edge_lines.txt", "binary_nul_64k_edge.bin"):
        raw = (fx / "boundaries" / fname).read_bytes()
        for tok, want in bnd_exp[fname]["counts"].items():
            got = raw.count(tok.encode("utf-8"))
            check(got == want, f"expected_counts boundaries/{fname} {tok!r}: got {got}, want {want}")
        if "first_nul_offset" in bnd_exp[fname]:
            got_off = raw.find(b"\x00")
            check(got_off == bnd_exp[fname]["first_nul_offset"],
                  f"boundaries/{fname} NUL offset={got_off} != {bnd_exp[fname]['first_nul_offset']}")

    # Adversarial
    adv_exp = exp.get("adversarial", {})
    for fname in ("redos_traps.txt", "redos_extended.txt", "prefilter_fp_trap.txt", "multiline_blocks.txt"):
        txt = (fx / "adversarial" / fname).read_text(encoding="utf-8")
        for tok, want in adv_exp[fname]["counts"].items():
            got = txt.count(tok)
            check(got == want, f"expected_counts adversarial/{fname} {tok!r}: got {got}, want {want}")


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

        # Corrupt truncated codecs & archives must fail cleanly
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
        must_fail("corrupt_truncated.tar", lambda: tarfile.open(fx / "security/corrupt_truncated.tar", "r").getmembers())
        must_fail("corrupt_truncated.zip", lambda: zipfile.ZipFile(fx / "security/corrupt_truncated.zip", "r").testzip())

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
            check(gzip.decompress((cmp_dir / "prose_en_sub_multimember.txt.gz").read_bytes()) == gz_sub,
                  f"{base}/compressed_standard/prose_en_sub_multimember.txt.gz mismatch")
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

    manifest_path = corpus_root / "manifests" / f"{tier}.manifest.json"
    manifest_obj: Dict[str, Any] = {
        "schema_version": "1.1",
        "tier": tier,
        "license": CORPUS_LICENSE,
        "generator_version": lexicon.GENERATOR_VERSION,
        "seed": fixtures_gen_seed(tier),
        "tool_versions": _collect_tool_versions(),
        "file_count": len(entries),
        "total_bytes": sum(e["size_bytes"] for e in entries),
        "code_tree_summary": code_summary,
        "files": entries,
    }

    if check_manifest:
        if not manifest_path.exists():
            gate_errors.append(f"Manifest not found for --check-manifest: {manifest_path}")
        else:
            ref = json.loads(manifest_path.read_text(encoding="utf-8"))
            ref_map = {f["path"]: f for f in ref.get("files", [])}
            cur_map = {f["path"]: f for f in entries}
            if set(ref_map.keys()) != set(cur_map.keys()):
                missing = sorted(set(ref_map) - set(cur_map))
                extra = sorted(set(cur_map) - set(ref_map))
                gate_errors.append(f"Manifest file set mismatch: missing={missing[:5]}, extra={extra[:5]}")
            for path_k, ref_f in ref_map.items():
                cur_f = cur_map.get(path_k)
                if cur_f is None:
                    continue
                if cur_f["sha256"] != ref_f["sha256"] or cur_f["size_bytes"] != ref_f["size_bytes"]:
                    gate_errors.append(
                        f"SHA-256/size mismatch for {path_k}: "
                        f"expected {ref_f['sha256'][:12]}({ref_f['size_bytes']}), "
                        f"got {cur_f['sha256'][:12]}({cur_f['size_bytes']})"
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
        target_p = repo_root / q.get("target", "")
        if not target_p.exists():
            errors.append(f"Query {qid}: target does not exist: {q.get('target')}")
            continue
        if rg_bin:
            cmd = [rg_bin, *q["args"], q["target"]]
            proc = subprocess.run(cmd, cwd=str(repo_root), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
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
    return 0x5745_4247_4649_5830 if tier == "fixtures" else lexicon.DEFAULT_SEED


def main() -> int:
    parser = argparse.ArgumentParser(description="Statistical quality auditor and manifest verifier")
    parser.add_argument(
        "--tier",
        choices=["fixtures", "smoke", "standard", "large", "all"],
        default="all",
        help="Corpus tier to verify ('all' verifies fixtures and standard)",
    )
    parser.add_argument("--write-manifest", action="store_true", help="Write corpus/manifests/<tier>.manifest.json")
    parser.add_argument("--check-manifest", action="store_true", help="Verify SHA-256 and sizes against saved manifest")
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
        ok, _ = verify_tier(corpus_root, t, args.write_manifest, args.check_manifest)
        all_ok = all_ok and ok

    if args.check_queries:
        qpath = args.queries_file or (repo_root / "suites" / "queries" / "standard_queries.json")
        all_ok = verify_queries(repo_root, qpath) and all_ok

    if args.check_repro:
        all_ok = verify_repro(corpus_root, tiers) and all_ok

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
