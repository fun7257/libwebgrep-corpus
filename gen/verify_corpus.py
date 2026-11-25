#!/usr/bin/env python3
"""Strict statistical quality auditor and SHA-256 manifest verifier for libwebgrep-corpus.

Computes per-file entropy (H1, H2), zstd-3 compression ratio, line-length distribution
(min, p50, p95, p99, max, mean, stddev, skew), line-ending counts, UTF-8 validity %,
NUL bytes, top-10 byte share, Zipf unique tokens, encoding round-trip checks, security
fixture assertions, and SHA-256 cryptographic manifests.
"""

from __future__ import annotations

import argparse
import collections
import compression.zstd as zstd
import gzip
import hashlib
import io
import json
import math
import re
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lexicon  # noqa: E402

TOKEN_RE = re.compile(rb"[A-Za-z0-9_\x80-\xff]{2,}")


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
    # Use exact full-file counts for <= 4 MiB, deterministic 2 MiB stratified sample above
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
    # Conditional entropy H(X_t | X_{t-1}) = H(X_{t-1}, X_t) - H(X_{t-1})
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
    comp = zstd.compress(data, level=3)
    return round(n / max(1, len(comp)), 4)


def _utf8_validity(data: bytes) -> Tuple[float, int]:
    """Returns (valid_byte_pct, invalid_sequence_count)."""
    n = len(data)
    if n == 0:
        return 100.0, 0
    try:
        data.decode("utf-8")
        return 100.0, 0
    except UnicodeDecodeError:
        pass

    # Exact UTF-8 sequence scanner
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


def _line_stats(data: bytes) -> Tuple[int, int, int, bool, Dict[str, float]]:
    if not data:
        return 0, 0, 0, False, {
            "min": 0, "p50": 0, "p95": 0, "p99": 0, "max": 0,
            "mean": 0.0, "stddev": 0.0, "skew": 0.0,
        }
    trailing_nl = data.endswith(b"\n")
    raw_lines = data.split(b"\n")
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
        if p.endswith((".tar", ".tar.gz", ".tar.zst", ".tar.xz", ".zip")):
            return "archive"
        if p.endswith((".gz", ".zst", ".xz", ".bz2", ".lz4")):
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
        if p.endswith("utf16le_bom.txt"):
            return "multilingual_utf16le"
        if p.endswith("utf16be_bom.txt"):
            return "multilingual_utf16be"
        if p.endswith("latin1_sample.txt"):
            return "latin1"
        return "multilingual_utf8_fixture"
    if "/adversarial/" in p:
        return "adversarial_fixture"
    if "/walk_tree/" in p:
        return "binary" if p.endswith(".o") else "walk_tree"
    if p.endswith("prose_en.txt"):
        return "prose"
    if "/code_tree/" in p:
        return "binary" if p.endswith(".o") else "code"
    if p.endswith(("logs_ndjson.jsonl", "logs_access_syslog.log")):
        return "logs"
    if p.endswith("multilingual_utf8.txt"):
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
    n_lines, crlf, lf, trailing_nl, line_len = _line_stats(data)
    utf8_pct, invalid_seqs = _utf8_validity(data)
    nul_bytes = data.count(0)

    is_textish = cat not in ("compressed", "archive", "security", "binary", "multilingual_utf16le", "multilingual_utf16be")
    if is_textish and data:
        tok_sample = _stratified_sample(data, 1024 * 1024)
        uniq_tokens = len(set(TOKEN_RE.findall(tok_sample)))
    else:
        uniq_tokens = 0

    return {
        "path": rel,
        "category": cat,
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

        # Transcoded triplet round-trip check
        gbk_raw = (fx / "encodings/gbk_sample.txt").read_bytes()
        u16le_raw = (fx / "encodings/utf16le_bom.txt").read_bytes()
        u16be_raw = (fx / "encodings/utf16be_bom.txt").read_bytes()
        check(u16le_raw.startswith(b"\xff\xfe"), "utf16le_bom.txt missing FF FE BOM")
        check(u16be_raw.startswith(b"\xfe\xff"), "utf16be_bom.txt missing FE FF BOM")
        try:
            t_gbk = gbk_raw.decode("gbk")
            t_le = u16le_raw.decode("utf-16")
            t_be = u16be_raw.decode("utf-16")
            check(t_gbk == t_le == t_be, "Fixture GBK / UTF-16LE / UTF-16BE decoded texts do not match!")
        except Exception as exc:
            errors.append(f"Fixture encoding decode failed: {exc}")

        # Latin-1 check
        lat_raw = (fx / "encodings/latin1_sample.txt").read_bytes()
        check(any(b >= 0x80 for b in lat_raw), "latin1_sample.txt contains no non-ASCII Latin-1 bytes")

        # Malformed UTF-8 check
        mal_e = by_rel.get("fixtures/encodings/malformed_utf8.bin")
        check(mal_e is not None and mal_e["utf8_valid_pct"] < 100.0, "malformed_utf8.bin must have invalid UTF-8 bytes")

        # NUL offset checks
        early_raw = (fx / "boundaries/binary_early_nul.bin").read_bytes()
        late_raw = (fx / "boundaries/binary_late_nul.bin").read_bytes()
        check(early_raw.find(b"\x00") == 128, f"binary_early_nul.bin NUL offset != 128 ({early_raw.find(b'\x00')})")
        check(late_raw.find(b"\x00") == 96 * 1024, f"binary_late_nul.bin NUL offset != 98304 ({late_raw.find(b'\x00')})")

        # Security fixture checks
        bomb_raw = (fx / "security/zip_bomb.gz").read_bytes()
        bomb_dec = gzip.decompress(bomb_raw)
        bomb_ratio = len(bomb_dec) / len(bomb_raw)
        check(len(bomb_dec) >= 8 * 1024 * 1024 and bomb_ratio >= 500.0,
              f"zip_bomb.gz failed bomb criteria: dec={len(bomb_dec)}, ratio={bomb_ratio:.1f}")

        # Zip-slip tar & zip contain traversal entries
        with tarfile.open(fx / "security/zip_slip.tar", "r") as tf:
            names = [m.name for m in tf.getmembers()]
            check(any(".." in n for n in names), "zip_slip.tar missing '..' traversal entry")
            check(any(m.issym() for m in tf.getmembers()), "zip_slip.tar missing symlink entry")
        with zipfile.ZipFile(fx / "security/zip_slip.zip", "r") as zf:
            znames = zf.namelist()
            check(any(".." in n for n in znames), "zip_slip.zip missing '..' traversal entry")

        # Corrupt truncated .gz and .zst fail decompression cleanly
        gz_failed = False
        try:
            gzip.decompress((fx / "security/corrupt_truncated.gz").read_bytes())
        except Exception:
            gz_failed = True
        check(gz_failed, "corrupt_truncated.gz unexpectedly decompressed cleanly")

        zst_failed = False
        try:
            zstd.decompress((fx / "security/corrupt_truncated.zst").read_bytes())
        except Exception:
            zst_failed = True
        check(zst_failed, "corrupt_truncated.zst unexpectedly decompressed cleanly")

        # Non-corrupt compressed fixtures round-trip cleanly to sample.txt
        ref = (fx / "compressed/sample.txt").read_bytes()
        check(gzip.decompress((fx / "compressed/sample.txt.gz").read_bytes()) == ref, "sample.txt.gz mismatch")
        check(gzip.decompress((fx / "compressed/sample_multimember.txt.gz").read_bytes()) == ref, "sample_multimember.txt.gz mismatch")
        check(zstd.decompress((fx / "compressed/sample.txt.zst").read_bytes()) == ref, "sample.txt.zst mismatch")
        check(subprocess.run(["xz", "-d", "-c"], input=(fx / "compressed/sample.txt.xz").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.xz mismatch")
        check(subprocess.run(["bzip2", "-d", "-c"], input=(fx / "compressed/sample.txt.bz2").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.bz2 mismatch")
        check(subprocess.run(["lz4", "-d", "-q", "-c"], input=(fx / "compressed/sample.txt.lz4").read_bytes(), stdout=subprocess.PIPE, check=True).stdout == ref, "sample.txt.lz4 mismatch")
        return errors

    # Tier 1+ (smoke / standard / large) strict statistical realism gates
    base = f"generated/{tier}"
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
            check(4.7 <= e["shannon_h1"] <= 6.4, f"{p}: H1={e['shannon_h1']} outside [4.7, 6.4]")
            check(e["zstd3_ratio"] < 7.0, f"{p}: zstd3_ratio={e['zstd3_ratio']} >= 7.0")
            check(e["line_len"]["stddev"] >= 10.0, f"{p}: line stddev={e['line_len']['stddev']} < 10")
            check(e["utf8_valid_pct"] == 100.0, f"{p}: invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: unexpected NUL bytes")
        elif cat == "adversarial":
            check(4.3 <= e["shannon_h1"] <= 5.6, f"{p}: H1={e['shannon_h1']} outside [4.3, 5.6]")
            check(e["zstd3_ratio"] < 7.5, f"{p}: zstd3_ratio={e['zstd3_ratio']} >= 7.5")
            check(e["utf8_valid_pct"] == 100.0, f"{p}: invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: unexpected NUL bytes")
        elif cat == "code":
            check(e["utf8_valid_pct"] == 100.0, f"{p}: code file invalid UTF-8")
            check(e["nul_bytes"] == 0, f"{p}: code file unexpected NUL bytes")
            if e["line_count"] >= 10:
                check(e["line_len"]["stddev"] >= 5.0, f"{p}: uniform code line lengths (stddev={e['line_len']['stddev']})")

    # Aggregate code_tree realism check (entropy + cross-file zstd ratio on concatenated sample)
    code_entries = [e for e in entries if e["category"] == "code" and not e["path"].endswith((".gitignore", ".ignore"))]
    if code_entries:
        total_code_sz = sum(e["size_bytes"] for e in code_entries)
        weighted_h1 = sum(e["shannon_h1"] * e["size_bytes"] for e in code_entries) / max(1, total_code_sz)
        # Concatenate deterministic sample of code files (up to 4 MiB) to check cross-file compressibility!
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

    # Multilingual UTF-8 <-> GBK <-> UTF-16LE lossless round-trip check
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

    # Aggregate summary for code_tree (convenient for reporting & manifest)
    code_entries = [e for e in entries if e["category"] == "code" and not e["path"].endswith((".gitignore", ".ignore"))]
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
        "schema_version": "1.0",
        "tier": tier,
        "generator_version": lexicon.GENERATOR_VERSION,
        "seed": fixtures_gen_seed(tier),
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

    # Print concise quality table for major files
    major = [
        e for e in entries
        if e["category"] not in ("code", "walk_tree", "metadata")
        and "/code_tree/build/" not in e["path"]
    ]
    if major:
        print(f"  {'Path':<52} {'Size':>10} {'H1':>6} {'H2':>6} {'Zstd3':>6} {'p50/p95/sd':>15} {'UTF8%':>6}")
        for e in major:
            ll = e["line_len"]
            sz_s = f"{e['size_bytes'] / (1024 * 1024):.2f} MiB" if e["size_bytes"] >= 1024 * 1024 else f"{e['size_bytes'] / 1024:.1f} KiB"
            p_str = f"{ll['p50']}/{ll['p95']}/{ll['stddev']:.1f}"
            print(
                f"  {e['path']:<52} {sz_s:>10} {e['shannon_h1']:>6.3f} {e['bigram_h2']:>6.3f} "
                f"{e['zstd3_ratio']:>6.2f} {p_str:>15} {e['utf8_valid_pct']:>6.1f}"
            )
    if code_summary:
        cs = code_summary
        p_str = f"{cs['avg_line_p50']:.0f}/{cs['avg_line_p95']:.0f}/{cs['avg_line_stddev']:.1f}"
        code_label = f"generated/{tier}/code_tree/ ({cs['file_count']} files)"
        print(
            f"  {code_label:<52} "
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
    parser.add_argument("--corpus-root", type=Path, default=None, help="Override corpus/ root directory")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    corpus_root = args.corpus_root or (repo_root / "corpus")

    tiers = ["fixtures", "standard"] if args.tier == "all" else [args.tier]
    all_ok = True
    for t in tiers:
        ok, _ = verify_tier(corpus_root, t, args.write_manifest, args.check_manifest)
        all_ok = all_ok and ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
