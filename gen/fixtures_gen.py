#!/usr/bin/env python3
"""Deterministic Tier 0 golden edge, encoding, archive, and security fixture generator.

Produces corpus/fixtures/ (checked into git) and corpus/fixtures/expected_counts.json.
Every binary, archive, and compressed file is bit-for-bit deterministic across runs.
"""

from __future__ import annotations

import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Callable, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lexicon  # noqa: E402

FIXTURE_SEED = 0x5745_4247_4649_5830  # "WEBGFIX0"
FIXTURE_EXT_SEED = 0x5745_4247_4558_5431  # "WEBGEXT1" (isolated PRNG for additive v1.1 fixtures)
FIXED_MTIME = 1700000000
FIXED_ZIP_TIME = (2025, 1, 1, 0, 0, 0)


def _run_cli(cmd: List[str], inp: bytes) -> bytes:
    proc = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return proc.stdout


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _is_han(cp: int) -> bool:
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x2A6DF
        or 0x2A700 <= cp <= 0x2CEAF
        or 0x2CEB0 <= cp <= 0x2EBEF
        or 0x30000 <= cp <= 0x323AF
        or cp in (0x3005, 0x3007, 0x303B)
    )


def _is_greek(cp: int) -> bool:
    return (0x0370 <= cp <= 0x03FF and cp not in (0x0374, 0x037E, 0x0385, 0x0387)) or (0x1F00 <= cp <= 0x1FFF)


def _is_cyrillic(cp: int) -> bool:
    return (0x0400 <= cp <= 0x04FF) or (0x0500 <= cp <= 0x052F) or (0x2DE0 <= cp <= 0x2DFF) or (0xA640 <= cp <= 0xA69F)


def _compute_script_counts(text: str, pred: Callable[[int], bool]) -> Dict:
    """Compute exact non-overlapping \\p{Script}+ run counts, line numbers, and codepoint counts."""
    matches = 0
    line_numbers: List[int] = []
    codepoints = 0
    for idx, line in enumerate(text.splitlines(), 1):
        in_run = False
        line_hits = 0
        for ch in line:
            if pred(ord(ch)):
                codepoints += 1
                if not in_run:
                    in_run = True
                    line_hits += 1
            else:
                in_run = False
        if line_hits:
            matches += line_hits
            line_numbers.append(idx)
    return {
        "matches": matches,
        "matched_lines": len(line_numbers),
        "line_numbers": line_numbers,
        "codepoints": codepoints,
    }


# Mathematically equivalent linear-time regexes for ReDoS patterns so Python computes
# exact leftmost-first non-overlapping ground-truth counts in O(n) without backtracking.
REDOS_LINEAR_EQUIV: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("(a+)+b", re.compile(r"a+b")),
    ("(a|aa)+b", re.compile(r"a+b")),
    ("a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaa", re.compile(r"a{20,40}")),
    ("([a-zA-Z]+)*$", re.compile(r"[a-zA-Z]*$")),
    (r"\s+\s+\s+!$", re.compile(r"\s{3,}!$")),
)


def _compute_redos_ground_truth(lines: List[str]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    for orig_pat, linear_re in REDOS_LINEAR_EQUIV:
        total_matches = 0
        line_numbers: List[int] = []
        for idx, line in enumerate(lines, 1):
            hits = list(linear_re.finditer(line))
            if hits:
                total_matches += len(hits)
                line_numbers.append(idx)
        out[orig_pat] = {
            "matches": total_matches,
            "matched_lines": len(line_numbers),
            "line_numbers": line_numbers,
        }
    return out


def _compute_multiline_ground_truth(text: str) -> Dict[str, Dict]:
    patterns = (
        r"[A-Za-z_][A-Za-z0-9_ ]*\{\n[^\}]*\}",
        r"(?s)struct\s+\w+\s*\{.*?\}",
        r"Traceback.+IllegalStateException",
        r"(?s)Traceback.+IllegalStateException",
    )
    out: Dict[str, Dict] = {}
    for pat in patterns:
        ms = list(re.finditer(pat, text))
        start_lines = [text.count("\n", 0, m.start()) + 1 for m in ms]
        out[pat] = {
            "matches": len(ms),
            "matched_lines": len(start_lines),
            "line_numbers": start_lines,
        }
    return out


def _compute_line_regex_counts(text: str, pattern: str) -> Dict[str, int]:
    rx = re.compile(pattern)
    matches = 0
    matched_lines = 0
    for line in text.splitlines():
        n = len(rx.findall(line))
        if n:
            matches += n
            matched_lines += 1
    return {"matches": matches, "matched_lines": matched_lines}


def _build_encrypted_entry_zip() -> bytes:
    """Build a deterministic, structurally valid ZIP with encrypted flag (0x0001) & method 99 (WinZip AES)."""
    name = b"secret_encrypted.txt"
    payload = b"\x01\x02\x03\x04ENCRYPTED_PAYLOAD_PLACEHOLDER\n"
    flags = 0x0001  # general purpose bit 0 = encrypted
    method = 99     # WinZip AES (unsupported compression method)
    dos_time = 0
    dos_date = ((2025 - 1980) << 9) | (1 << 5) | 1  # 2025-01-01
    crc32 = 0
    comp_sz = len(payload)
    uncomp_sz = len(payload)

    lfh = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,  # Local file header signature
            51,          # version needed to extract (5.1)
            flags,
            method,
            dos_time,
            dos_date,
            crc32,
            comp_sz,
            uncomp_sz,
            len(name),
            0,           # extra length
        )
        + name
    )
    cd_offset = len(lfh) + len(payload)
    cdh = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,       # Central directory file header signature
            (3 << 8) | 51,    # version made by (UNIX, 5.1)
            51,               # version needed
            flags,
            method,
            dos_time,
            dos_date,
            crc32,
            comp_sz,
            uncomp_sz,
            len(name),
            0,                # extra length
            0,                # comment length
            0,                # disk number start
            0,                # internal attrs
            0o100644 << 16,   # external attrs (regular file 0644)
            0,                # relative offset of local header
        )
        + name
    )
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,  # End of central directory signature
        0,           # number of this disk
        0,           # disk with start of CD
        1,           # entries on this disk
        1,           # total entries
        len(cdh),    # size of central directory
        cd_offset,   # offset of central directory
        0,           # comment length
    )
    return lfh + payload + cdh + eocd


def _make_realistic_prose_lines(rng: random.Random, vocab_pool: List[str], n_lines: int, seed_tag: str = "") -> List[str]:
    lines: List[str] = []
    pool_mask = len(vocab_pool) - 1
    p_nouns = lexicon.PROPER_NOUNS
    for i in range(n_lines):
        target_len = lexicon.lognormal_int(rng, 4.1, 0.45, 24, 150)
        words: List[str] = []
        cur = 0
        while cur < target_len:
            if rng.randrange(18) == 0:
                w = p_nouns[rng.randrange(len(p_nouns))]
            else:
                w = vocab_pool[rng.getrandbits(16) & pool_mask]
            if not words:
                w = w[0].upper() + w[1:]
            words.append(w)
            cur += len(w) + 1
        line = " ".join(words)
        if i % 7 == 0 and seed_tag:
            line = f"{line} [{seed_tag}:{i:04d}]."
        else:
            line = line + ("." if i % 3 else ";")
        lines.append(line)
    return lines


def _build_encodings(root: Path, expected: Dict) -> None:
    enc_dir = root / "encodings"
    enc_dir.mkdir(parents=True, exist_ok=True)

    # 1. utf8_multilingual.txt — authentic multilingual + Unicode case-folding + word-boundary traps
    utf8_lines = [
        "# Multilingual UTF-8 Golden Fixture (English, Chinese, Japanese, Korean, Cyrillic, Greek, Emoji)",
        "Sherlock Holmes inspected the dossier in London before boarding the midnight express.",
        "SHERLOCK_UTF8_NEEDLE: English narrative line with standard ASCII tokens and punctuation.",
        "中文检索测试：分布式文本检索引擎支持多种编码与高性能矢量匹配。",
        "中文检索测试：在复杂日志与多语言文档中保持精确的词边界和行号计算。",
        "日本語テスト：高速検索エンジンは正規表現とマルチリテラル検索を線形時間で実行します。",
        "한국어 검색 테스트: 고성능 텍스트 검색 엔진은 유니코드 경계와 다국어 문서를 정확히 처리합니다.",
        "Кириллица тест: Привет мир! ПРИВЕТ алгоритм быстрого поиска в больших текстовых корпусах.",
        "Ελληνικά δοκιμή: Δέλτα και δέλτα — ο αλγόριθμος αναζήτησης λειτουργεί σε γραμμικό χρόνο.",
        "Emoji surrogate-pair traps: 🔍 search 🚀 fast 🧪 test ⚙️ engine 🌍 global 📊 metrics 🔐 secure.",
        "Case-folding trap (Kelvin U+212A): temperature measured in Kelvin and Kelvin and kelvin units.",
        "Case-folding trap (long s U+017F): Conſider every ſearch pattern against standard search rules.",
        "Case-folding trap (Sharp S ß/ẞ): Die straße in Berlin matches STRASSE and STRAẞE cleanly.",
        "Case-folding trap (Turkish İ/ı): İstanbul and ıstanbul test dotted and dotless I boundaries.",
        "Unicode word-boundary traps: café naïve résumé façade éclair über señor 中文词边界 foo_bar alpha_beta.",
        "Combining mark trap: cafe\u0301 vs precomposed café, plus standalone word foo and foo_bar and bar_foo.",
        "SHERLOCK_UTF8_NEEDLE: Second calibrated marker with café and 中文检索测试 on the same line.",
        "Final verification line: Kelvin K, long s ſ, straße, STRAẞE, café, naïve, foo_bar, 🔍.",
    ]
    utf8_text = "\n".join(utf8_lines) + "\n"
    _write_bytes(enc_dir / "utf8_multilingual.txt", utf8_text.encode("utf-8"))

    # 2. Canonical bilingual source transcoded cleanly to GBK, UTF-16LE+BOM, UTF-16BE+BOM
    # 100% lossless round-trip across UTF-8, GBK, UTF-16LE, UTF-16BE!
    canonical_lines = [
        "EngineStatus=READY req-1001 检索引擎初始化完成，加载词典与矢量索引。",
        "WorkerNode=02 req-1002 日志流式扫描开始，监控吞吐量与内存预算。",
        "EngineStatus=ACTIVE req-1003 多语言文本处理模块验证中文、日文高速検索与英文混排。",
        "AuditRecord=OK req-1004 编码转换器保持字节偏移映射与行号完全一致。",
        "EngineStatus=READY req-1005 检索引擎在分块流式读取下输出完全相同的匹配结果。",
        "MetricsFlush=OK req-1006 压缩归档解压与安全限额校验已全部启用。",
        "EngineStatus=ACTIVE req-1007 检索引擎执行多模式匹配并统计候选误报率。",
        "AuditRecord=OK req-1008 Кириллица тест: проверка перекодировки без потерь.",
        "EngineStatus=DONE req-1009 最终校验通过，检索引擎正常关闭。",
    ]
    canonical_text = "\n".join(canonical_lines) + "\n"
    gbk_bytes = canonical_text.encode("gbk")
    assert gbk_bytes.decode("gbk") == canonical_text
    utf16le_bytes = b"\xff\xfe" + canonical_text.encode("utf-16-le")
    utf16be_bytes = b"\xfe\xff" + canonical_text.encode("utf-16-be")
    assert utf16le_bytes.decode("utf-16") == canonical_text
    assert utf16be_bytes.decode("utf-16") == canonical_text

    _write_bytes(enc_dir / "gbk_sample.txt", gbk_bytes)
    _write_bytes(enc_dir / "utf16le_bom.txt", utf16le_bytes)
    _write_bytes(enc_dir / "utf16be_bom.txt", utf16be_bytes)

    # 3. latin1_sample.txt — Western European ISO-8859-1 prose
    latin1_lines = [
        "Le café de la gare servait un éclair chaud près de la façade rénovée.",
        "LATIN1_MARKER: Le résumé était naïve mais très précis sur l'échelle Ångström.",
        "Über die Straße ging der ältere Herr mit einem großen Regenschirm.",
        "El señor explicó que mañana revisará el catálogo técnico en español.",
        "LATIN1_MARKER: Au café central, le protégé relisait son résumé avec attention.",
        "Das Büro öffnete pünktlich und prüfte sämtliche Berichte über den Verkehr.",
        "LATIN1_MARKER: Fin du document ISO-8859-1 avec café, naïve et über.",
    ]
    latin1_text = "\n".join(latin1_lines) + "\n"
    latin1_bytes = latin1_text.encode("iso-8859-1")
    _write_bytes(enc_dir / "latin1_sample.txt", latin1_bytes)

    # 4. malformed_utf8.bin — exact known count of invalid UTF-8 byte sequences (12 invalid sequences)
    malformed_chunks: List[bytes] = [
        b"line01 VALID_NEEDLE_OK clean utf8 ascii start\n",
        b"line02 overlong2=\xc0\xaf VALID_NEEDLE_OK after overlong 2-byte\n",          # 2 invalid bytes (C0, AF -> 2 or 1 seq; track exact seqs)
        b"line03 overlong3=\xe0\x80\xaf end\n",                                        # overlong 3-byte
        b"line04 overlong4=\xf0\x80\x80\xaf end\n",                                    # overlong 4-byte
        b"line05 truncated2=\xc2 VALID_NEEDLE_OK after truncated 2-byte\n",            # truncated 2-byte
        b"line06 truncated3=\xe4\xb8 end\n",                                           # truncated 3-byte
        b"line07 truncated4=\xf0\x9f\x98 end\n",                                       # truncated 4-byte
        b"line08 lone_cont_a=\x80 and lone_cont_b=\xbf VALID_NEEDLE_OK\n",             # 2 lone continuation bytes
        b"line09 surrogate_hi=\xed\xa0\x80 and surrogate_lo=\xed\xbf\xbf end\n",       # 2 UTF-16 surrogates
        b"line10 invalid_fe_ff=\xfe\xff VALID_NEEDLE_OK\n",                            # 2 invalid lead bytes
        b"line11 clean utf8 \xe4\xb8\xad\xe6\x96\x87 VALID_NEEDLE_OK end\n",
    ]
    malformed_data = b"".join(malformed_chunks)
    _write_bytes(enc_dir / "malformed_utf8.bin", malformed_data)

    expected["encodings"] = {
        "utf8_multilingual.txt": {
            "line_count": len(utf8_lines),
            "counts": {
                "SHERLOCK_UTF8_NEEDLE": utf8_text.count("SHERLOCK_UTF8_NEEDLE"),
                "中文检索测试": utf8_text.count("中文检索测试"),
                "café": utf8_text.count("café"),
                "straße": utf8_text.count("straße"),
                "Kelvin": utf8_text.count("Kelvin"),
                "foo_bar": utf8_text.count("foo_bar"),
                "🔍": utf8_text.count("🔍"),
            },
            "script_counts": {
                r"\p{Han}+": _compute_script_counts(utf8_text, _is_han),
                r"\p{Greek}+": _compute_script_counts(utf8_text, _is_greek),
                r"\p{Cyrillic}+": _compute_script_counts(utf8_text, _is_cyrillic),
            },
        },
        "transcoded_triplet": {
            "files": ["gbk_sample.txt", "utf16le_bom.txt", "utf16be_bom.txt"],
            "line_count": len(canonical_lines),
            "counts": {
                "EngineStatus": canonical_text.count("EngineStatus"),
                "检索引擎": canonical_text.count("检索引擎"),
                "req-100": canonical_text.count("req-100"),
                "高速検索": canonical_text.count("高速検索"),
            },
            "script_counts": {
                r"\p{Han}+": _compute_script_counts(canonical_text, _is_han),
            },
        },
        "latin1_sample.txt": {
            "line_count": len(latin1_lines),
            "counts": {
                "LATIN1_MARKER": latin1_text.count("LATIN1_MARKER"),
                "café": latin1_text.count("café"),
                "résumé": latin1_text.count("résumé"),
                "über": latin1_text.count("über"),
            },
        },
        "malformed_utf8.bin": {
            "line_count": len(malformed_chunks),
            "malformed_lines": 9,
            "injected_invalid_sequences": 12,
            "invalid_byte_positions": 25,
            "counts": {
                "VALID_NEEDLE_OK": malformed_data.count(b"VALID_NEEDLE_OK"),
            },
        },
    }


def _build_boundaries(root: Path, rng: random.Random, vocab_pool: List[str], expected: Dict) -> None:
    bnd_dir = root / "boundaries"
    bnd_dir.mkdir(parents=True, exist_ok=True)

    # 1. crlf_mixed.txt (mixed \r\n, \n, empty lines, NO trailing newline)
    crlf_bytes = (
        b"BOUNDARY_HIT line 1 ends with CRLF\r\n"
        b"line 2 ends with LF\n"
        b"\r\n"
        b"BOUNDARY_HIT line 4 ends with CRLF\r\n"
        b"\n"
        b"BOUNDARY_HIT line 6 ends with LF\n"
        b"BOUNDARY_HIT line 7 has NO trailing newline"
    )
    _write_bytes(bnd_dir / "crlf_mixed.txt", crlf_bytes)

    # 2. empty.txt & single_byte.txt
    _write_bytes(bnd_dir / "empty.txt", b"")
    _write_bytes(bnd_dir / "single_byte.txt", b"x")

    # 3. long_lines.txt (64 KiB, 256 KiB, 512 KiB lines with matches at start/middle/end)
    pool_mask = len(vocab_pool) - 1

    def make_exact_long_line(target_size: int, tag: str) -> bytes:
        prefix = f"LONG_START {tag} ".encode("ascii")
        middle = f" LONG_MID {tag} ".encode("ascii")
        suffix = f" LONG_END {tag}".encode("ascii")
        half_budget = (target_size - len(prefix) - len(middle) - len(suffix)) // 2
        other_budget = target_size - len(prefix) - len(middle) - len(suffix) - half_budget

        def fill_words(n_bytes: int) -> bytes:
            parts: List[str] = []
            cur = 0
            while cur < n_bytes:
                w = vocab_pool[rng.getrandbits(16) & pool_mask]
                parts.append(w)
                cur += len(w) + 1
            raw = " ".join(parts).encode("ascii")
            if len(raw) >= n_bytes:
                return raw[:n_bytes]
            return raw + b" " * (n_bytes - len(raw))

        line = prefix + fill_words(half_budget) + middle + fill_words(other_budget) + suffix
        assert len(line) == target_size
        return line

    long_lines = [
        b"header short line before long lines",
        make_exact_long_line(64 * 1024, "L64K"),
        make_exact_long_line(256 * 1024, "L256K"),
        make_exact_long_line(512 * 1024, "L512K"),
        b"footer short line after long lines",
    ]
    long_data = b"\n".join(long_lines) + b"\n"
    _write_bytes(bnd_dir / "long_lines.txt", long_data)

    # 4. binary_early_nul.bin (NUL at exact offset 128)
    early_prefix = b"EARLY_BEFORE_NUL realistic text header before binary sentinel offset 128; padding to exact byte boundary now! "
    early_prefix = (early_prefix + b"abcdefghij" * 4)[:128]
    assert len(early_prefix) == 128
    early_suffix = b"\x00\x01\x02\x03\nEARLY_AFTER_NUL payload line following early NUL byte\nsecond line after nul\n"
    early_data = early_prefix + early_suffix
    assert early_data.index(b"\x00") == 128
    _write_bytes(bnd_dir / "binary_early_nul.bin", early_data)

    # 5. binary_late_nul.bin (NUL at exact offset 96 KiB = 98304, past 64 KiB buffer!)
    late_offset = 96 * 1024
    prose_before = _make_realistic_prose_lines(rng, vocab_pool, 1600, "LATE_TXT")
    prose_before[10] = "LATE_BEFORE_NUL " + prose_before[10]
    prose_before[500] = "LATE_BEFORE_NUL " + prose_before[500]
    joined = ("\n".join(prose_before) + "\n").encode("ascii")
    assert len(joined) > late_offset
    late_prefix = joined[: late_offset - 1] + b"\n"
    assert len(late_prefix) == late_offset
    assert b"\x00" not in late_prefix
    late_suffix = (
        b"\x00BINARY_SENTINEL_AT_96K\n"
        b"LATE_AFTER_NUL line appearing strictly after the 96 KiB NUL sentinel.\n"
        b"Another trailing line after late binary marker.\n"
    )
    late_data = late_prefix + late_suffix
    assert late_data.index(b"\x00") == late_offset
    _write_bytes(bnd_dir / "binary_late_nul.bin", late_data)

    expected["boundaries"] = {
        "crlf_mixed.txt": {
            "line_count": 7,
            "crlf_lines": 3,
            "lf_lines": 3,
            "trailing_newline": False,
            "counts": {"BOUNDARY_HIT": 4},
        },
        "empty.txt": {"size_bytes": 0, "line_count": 0},
        "single_byte.txt": {"size_bytes": 1, "line_count": 1},
        "long_lines.txt": {
            "line_count": 5,
            "line_lengths": [len(x) for x in long_lines],
            "counts": {"LONG_START": 3, "LONG_MID": 3, "LONG_END": 3},
        },
        "binary_early_nul.bin": {
            "first_nul_offset": 128,
            "counts": {"EARLY_BEFORE_NUL": 1, "EARLY_AFTER_NUL": 1},
        },
        "binary_late_nul.bin": {
            "first_nul_offset": late_offset,
            "counts": {
                "LATE_BEFORE_NUL": late_prefix.count(b"LATE_BEFORE_NUL"),
                "LATE_AFTER_NUL": late_suffix.count(b"LATE_AFTER_NUL"),
            },
        },
    }


def _build_adversarial(root: Path, rng: random.Random, vocab_pool: List[str], expected: Dict) -> None:
    adv_dir = root / "adversarial"
    adv_dir.mkdir(parents=True, exist_ok=True)

    # 1. redos_traps.txt
    redos_lines = [
        "# ReDoS linear-time automata guard fixtures",
        "a" * 25 + "!",
        "a" * 30 + "!",
        "a" * 35 + "!",
        "a" * 50 + "!",
        "a" * 100 + "!",
        "a" * 512 + "!",
        "a" * 4096 + "!",
        "a" * 30 + "b",  # true match for (a+)+b and a?^n a^n
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaab",  # 29 a's + b
        "alphaBetaGammaDeltaEpsilonZetaEtaThetaIotaKappaLambdaMuNuXiOmicronPiRhoSigmaTau!" ,
        "x" + (" " * 4096) + "=x" + (" " * 2048) + "=y!",
        "<script" + (" " * 2048) + "src='https://example.org/app.js'" + (" " * 1024) + ">",
        "user." + "sub." * 120 + "invalid-email-end!",
        "REDOS_SENTINEL_MATCH valid marker at end of adversarial file.",
    ]
    redos_text = "\n".join(redos_lines) + "\n"
    _write_bytes(adv_dir / "redos_traps.txt", redos_text.encode("utf-8"))

    # 2. prefilter_fp_trap.txt (high-frequency prefix false positives + Teddy ghost-byte collisions)
    fp_lines: List[str] = []
    ghost_tokens = ["DEB", "DE8", "D6B", "FEB", "4EB", "DEA", "D6A", "F6B", "46B", "CEB"]
    prefix_decoys = [
        "SHERLOCK_FALCON", "SHERLOCK_HOUND", "SHERLOCK_HOLMEZ", "SHERLOCK_HOMES",
        "ERROR_HANDLED", "ERROR_HOOKED", "ERROR_HALTED", "ERROR_HEADER",
        "foobar_decoy", "foobaz_decoy", "fooqux_decoy", "footstep_decoy",
    ]
    pool_mask = len(vocab_pool) - 1
    for i in range(420):
        decoys = [prefix_decoys[rng.randrange(len(prefix_decoys))] for _ in range(3)]
        ghosts = [ghost_tokens[rng.randrange(len(ghost_tokens))] for _ in range(4)]
        words = [vocab_pool[rng.getrandbits(16) & pool_mask] for _ in range(rng.randrange(4, 10))]
        if i in (42, 189, 355):
            fp_lines.append(f"{decoys[0]} {' '.join(ghosts)} SHERLOCK_HOLMES_TRUE {' '.join(words)}")
        elif i in (88, 271):
            fp_lines.append(f"{decoys[1]} {' '.join(ghosts)} ERROR_CRITICAL_PANIC {' '.join(words)}")
        else:
            fp_lines.append(f"{decoys[0]} {ghosts[0]} {decoys[1]} {ghosts[1]} {ghosts[2]} {' '.join(words)} {decoys[2]} {ghosts[3]}")
    fp_text = "\n".join(fp_lines) + "\n"
    _write_bytes(adv_dir / "prefilter_fp_trap.txt", fp_text.encode("utf-8"))

    # 3. multiline_blocks.txt (cross-line C/Zig/Rust structs, Python tracebacks, Java stack traces)
    ml_text = """// Cross-line C struct definition
typedef struct wg_stream_state {
    uint64_t absolute_offset;
    uint32_t line_number;
    uint32_t flags;
    const char *codec_name;
} wg_stream_state_t;

// Cross-line Zig struct definition
pub const SearchWindow = struct {
    start_offset: u64,
    end_offset: u64,
    line_count: usize,
    is_truncated: bool,

    pub fn byteLen(self: SearchWindow) u64 {
        return self.end_offset - self.start_offset;
    }
};

// Cross-line Rust struct definition
#[derive(Debug, Clone)]
pub struct CorpusMetrics {
    pub shannon_h1: f64,
    pub bigram_h2: f64,
    pub zstd3_ratio: f64,
}

Traceback (most recent call last):
  File "/srv/app/indexer/pipeline.py", line 142, in run_batch
    result = engine.search_archive(stream, budget)
  File "/srv/app/indexer/engine.py", line 89, in search_archive
    raise ValueError("archive compression ratio exceeded limit: 512 > 100")
ValueError: archive compression ratio exceeded limit: 512 > 100

2025-05-14T09:12:44.102Z ERROR [http-worker-04] Unhandled exception on /api/v2/search
java.lang.IllegalStateException: Stream cursor desynchronized at offset 65536
\tat org.example.webgrep.StreamDecoder.refill(StreamDecoder.java:214)
\tat org.example.webgrep.LineScanner.nextLine(LineScanner.java:108)
\tat org.example.webgrep.SearchHandler.handle(SearchHandler.java:63)
Caused by: java.io.EOFException: Unexpected end of ZLIB input stream
\tat java.base/java.util.zip.InflaterInputStream.fill(InflaterInputStream.java:244)

Traceback (most recent call last):
  File "/srv/app/worker/consumer.py", line 77, in dispatch
    payload = decoder.decode_gbk(raw_chunk)
  File "/srv/app/worker/decoder.py", line 31, in decode_gbk
    raise RuntimeError("truncated multibyte sequence at chunk boundary")
RuntimeError: truncated multibyte sequence at chunk boundary
"""
    _write_bytes(adv_dir / "multiline_blocks.txt", ml_text.encode("utf-8"))

    expected["adversarial"] = {
        "redos_traps.txt": {
            "line_count": len(redos_lines),
            "counts": {"REDOS_SENTINEL_MATCH": 1},
            "regex_matches": _compute_redos_ground_truth(redos_lines),
        },
        "prefilter_fp_trap.txt": {
            "line_count": len(fp_lines),
            "counts": {
                "SHERLOCK_HOLMES_TRUE": 3,
                "ERROR_CRITICAL_PANIC": 2,
            },
        },
        "multiline_blocks.txt": {
            "line_count": ml_text.count("\n"),
            "counts": {
                "Traceback (most recent call last):": 2,
                "IllegalStateException": 1,
                "SearchWindow": 2,
            },
            "regex_matches": _compute_multiline_ground_truth(ml_text),
        },
    }


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mtime = FIXED_MTIME
    ti.mode = 0o644
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tf.addfile(ti, io.BytesIO(data))


def _add_zip_bytes(zf: zipfile.ZipFile, name: str, data: bytes, compress_type: int) -> None:
    zi = zipfile.ZipInfo(filename=name, date_time=FIXED_ZIP_TIME)
    zi.compress_type = compress_type
    zi.external_attr = 0o100644 << 16
    zf.writestr(zi, data, compress_type=compress_type)


def _build_compressed_and_security(root: Path, rng: random.Random, vocab_pool: List[str], expected: Dict) -> None:
    cmp_dir = root / "compressed"
    sec_dir = root / "security"
    cmp_dir.mkdir(parents=True, exist_ok=True)
    sec_dir.mkdir(parents=True, exist_ok=True)

    # High-entropy realistic sample.txt (~18 KiB)
    sample_lines = _make_realistic_prose_lines(rng, vocab_pool, 210, "LOG")
    needle_positions = [5, 42, 99, 145, 198]
    for pos in needle_positions:
        sample_lines[pos] = f"COMPRESS_NEEDLE_ALPHA {sample_lines[pos]}"
    sample_lines[12] = "Sherlock Holmes examined the compressed manifest with Watson."
    sample_lines[120] = "ERROR [http] req=a1b2c3d4e5f6 timeout waiting for archive worker."
    sample_text = "\n".join(sample_lines) + "\n"
    sample_bytes = sample_text.encode("utf-8")
    _write_bytes(cmp_dir / "sample.txt", sample_bytes)

    # Real CLI compression formats (deterministic flags)
    gz_bytes = _run_cli(["gzip", "-n", "-6", "-c"], sample_bytes)
    _write_bytes(cmp_dir / "sample.txt.gz", gz_bytes)

    # 3-member concatenated gzip stream (decompresses to exact sample.txt)
    split1 = len(sample_bytes) // 3
    split2 = (2 * len(sample_bytes)) // 3
    multi_gz = (
        _run_cli(["gzip", "-n", "-6", "-c"], sample_bytes[:split1])
        + _run_cli(["gzip", "-n", "-6", "-c"], sample_bytes[split1:split2])
        + _run_cli(["gzip", "-n", "-6", "-c"], sample_bytes[split2:])
    )
    _write_bytes(cmp_dir / "sample_multimember.txt.gz", multi_gz)

    zst_bytes = _run_cli(["zstd", "-q", "-3", "-c"], sample_bytes)
    _write_bytes(cmp_dir / "sample.txt.zst", zst_bytes)

    xz_bytes = _run_cli(["xz", "-1", "-c"], sample_bytes)
    _write_bytes(cmp_dir / "sample.txt.xz", xz_bytes)

    bz2_bytes = _run_cli(["bzip2", "-6", "-c"], sample_bytes)
    _write_bytes(cmp_dir / "sample.txt.bz2", bz2_bytes)

    lz4_bytes = _run_cli(["lz4", "-q", "-1", "-c"], sample_bytes)
    _write_bytes(cmp_dir / "sample.txt.lz4", lz4_bytes)

    # Archives with >110-byte GNU @LongLink path
    long_path = (
        "deep/nested/directory/structure/for/gnu_longlink_and_pax_header_verification/"
        "component_alpha/component_beta/long_entry_document.txt"
    )
    assert len(long_path) > 110

    entry_a = ("\n".join(_make_realistic_prose_lines(rng, vocab_pool, 40, "ARC_A")) + "\nARCHIVE_NEEDLE_HIT entry alpha\n").encode("utf-8")
    entry_b = ("\n".join(_make_realistic_prose_lines(rng, vocab_pool, 35, "ARC_B")) + "\nARCHIVE_NEEDLE_HIT entry beta\n").encode("utf-8")
    entry_long = ("\n".join(_make_realistic_prose_lines(rng, vocab_pool, 25, "ARC_LONG")) + "\nARCHIVE_NEEDLE_HIT longlink entry\n").encode("utf-8")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        _add_tar_bytes(tf, "docs/alpha.txt", entry_a)
        _add_tar_bytes(tf, "logs/beta.log", entry_b)
        _add_tar_bytes(tf, long_path, entry_long)
    tar_bytes = tar_buf.getvalue()
    _write_bytes(cmp_dir / "archive.tar", tar_bytes)
    _write_bytes(cmp_dir / "archive.tar.gz", _run_cli(["gzip", "-n", "-6", "-c"], tar_bytes))
    _write_bytes(cmp_dir / "archive.tar.zst", _run_cli(["zstd", "-q", "-3", "-c"], tar_bytes))
    _write_bytes(cmp_dir / "archive.tar.xz", _run_cli(["xz", "-1", "-c"], tar_bytes))

    # archive.zip (Store + Deflate entries)
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w") as zf:
        _add_zip_bytes(zf, "stored/alpha.txt", entry_a, zipfile.ZIP_STORED)
        _add_zip_bytes(zf, "deflated/beta.log", entry_b, zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, long_path, entry_long, zipfile.ZIP_DEFLATED)
    _write_bytes(cmp_dir / "archive.zip", zip_buf.getvalue())

    # nested.zip (contains plain entry + inner .tar.gz)
    inner_targz = _run_cli(["gzip", "-n", "-6", "-c"], tar_bytes)
    nested_buf = io.BytesIO()
    with zipfile.ZipFile(nested_buf, mode="w") as zf:
        _add_zip_bytes(zf, "outer/readme.txt", b"NESTED_OUTER_NEEDLE outer zip text file\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, "inner/bundle.tar.gz", inner_targz, zipfile.ZIP_STORED)
    _write_bytes(cmp_dir / "nested.zip", nested_buf.getvalue())

    # --- Security fixtures ---
    # 1. zip_bomb.gz: ~10 KiB expanding to 10 MiB (>1000:1 compression ratio)
    bomb_plain = b"A" * (10 * 1024 * 1024)  # 10,485,760 bytes = 10 MiB
    bomb_gz = _run_cli(["gzip", "-n", "-9", "-c"], bomb_plain)
    _write_bytes(sec_dir / "zip_bomb.gz", bomb_gz)

    # 2. zip_slip.tar
    slip_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=slip_tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        _add_tar_bytes(tf, "safe/readme.txt", b"SAFE_ENTRY benign file inside zip_slip.tar\n")
        _add_tar_bytes(tf, "../escape.txt", b"EVIL_TRAVERSAL parent escape payload\n")
        _add_tar_bytes(tf, "/etc/shadow_fake", b"EVIL_TRAVERSAL absolute path payload\n")
        _add_tar_bytes(tf, "sub/../../escape2.txt", b"EVIL_TRAVERSAL nested traversal payload\n")
        _add_tar_bytes(tf, r"a\..\win_escape.txt", b"EVIL_TRAVERSAL backslash traversal payload\n")
        sym = tarfile.TarInfo(name="link_escape")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        sym.mtime = FIXED_MTIME
        sym.mode = 0o777
        sym.uid = 0
        sym.gid = 0
        sym.uname = "root"
        sym.gname = "root"
        tf.addfile(sym)
    _write_bytes(sec_dir / "zip_slip.tar", slip_tar_buf.getvalue())

    # 3. zip_slip.zip
    slip_zip_buf = io.BytesIO()
    with zipfile.ZipFile(slip_zip_buf, mode="w") as zf:
        _add_zip_bytes(zf, "safe/readme.txt", b"SAFE_ENTRY benign file inside zip_slip.zip\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, "../escape.txt", b"EVIL_TRAVERSAL parent escape payload\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, "/etc/shadow_fake", b"EVIL_TRAVERSAL absolute path payload\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, "sub/../../escape2.txt", b"EVIL_TRAVERSAL nested traversal payload\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, r"a\..\win_escape.txt", b"EVIL_TRAVERSAL backslash traversal payload\n", zipfile.ZIP_DEFLATED)
        sym_zi = zipfile.ZipInfo(filename="link_escape", date_time=FIXED_ZIP_TIME)
        sym_zi.compress_type = zipfile.ZIP_STORED
        sym_zi.external_attr = (0o120777 << 16)
        zf.writestr(sym_zi, b"/etc/passwd")
    _write_bytes(sec_dir / "zip_slip.zip", slip_zip_buf.getvalue())

    # 4. corrupt_truncated.gz & corrupt_truncated.zst
    cut_gz = bytearray(gz_bytes[: max(64, int(len(gz_bytes) * 0.45))])
    cut_gz[-5] ^= 0xFF
    _write_bytes(sec_dir / "corrupt_truncated.gz", bytes(cut_gz))

    cut_zst = bytearray(zst_bytes[: max(64, int(len(zst_bytes) * 0.45))])
    cut_zst[-5] ^= 0xFF
    _write_bytes(sec_dir / "corrupt_truncated.zst", bytes(cut_zst))

    archive_entry_texts = [
        entry_a.decode("utf-8"),
        entry_b.decode("utf-8"),
        entry_long.decode("utf-8"),
    ]
    archive_word_matches = sum(
        _compute_line_regex_counts(t, r"[A-Za-z]{5,}")["matches"] for t in archive_entry_texts
    )
    archive_word_lines = sum(
        _compute_line_regex_counts(t, r"[A-Za-z]{5,}")["matched_lines"] for t in archive_entry_texts
    )
    archive_needle_hits = sum(t.count("ARCHIVE_NEEDLE_HIT") for t in archive_entry_texts)
    archive_alpha_hits = sum(t.count("COMPRESS_NEEDLE_ALPHA") for t in archive_entry_texts)

    expected["compressed"] = {
        "sample.txt": {
            "size_bytes": len(sample_bytes),
            "line_count": len(sample_lines),
            "counts": {
                "COMPRESS_NEEDLE_ALPHA": len(needle_positions),
                "Sherlock Holmes": sample_text.count("Sherlock Holmes"),
                "ERROR [http]": sample_text.count("ERROR [http]"),
            },
            "regex_matches": {
                r"[A-Za-z]{5,}": _compute_line_regex_counts(sample_text, r"[A-Za-z]{5,}"),
            },
        },
        "sample_multimember.txt.gz": {
            "members": 3,
            "decompressed_bytes": len(sample_bytes),
        },
        "archive.tar": {
            "entries": 3,
            "counts": {
                "ARCHIVE_NEEDLE_HIT": archive_needle_hits,
                "COMPRESS_NEEDLE_ALPHA": archive_alpha_hits,
            },
            "regex_matches": {
                r"[A-Za-z]{5,}": {
                    "matches": archive_word_matches,
                    "matched_lines": archive_word_lines,
                },
            },
        },
        "archive_entries": 3,
        "archive_long_path_len": len(long_path),
        "archive_needle_count": archive_needle_hits,
        "nested_zip_inner_tar_gz": "inner/bundle.tar.gz",
    }
    expected["security"] = {
        "zip_bomb.gz": {
            "compressed_bytes": len(bomb_gz),
            "decompressed_bytes": len(bomb_plain),
            "compression_ratio": round(len(bomb_plain) / len(bomb_gz), 2),
        },
        "zip_slip.tar": {"malicious_entries": 4, "symlink_entries": 1, "safe_entries": 1},
        "zip_slip.zip": {"malicious_entries": 4, "symlink_entries": 1, "safe_entries": 1},
        "corrupt_truncated.gz": {"size_bytes": len(cut_gz)},
        "corrupt_truncated.zst": {"size_bytes": len(cut_zst)},
    }


def _build_walk_tree(root: Path, expected: Dict) -> None:
    wt = root / "walk_tree"
    if wt.exists():
        shutil.rmtree(wt)
    wt.mkdir(parents=True, exist_ok=True)

    files: Dict[str, str] = {
        ".gitignore": "*.gen.c\n*.local.log\nignored_dir/\nbuild/\n*.tmp\n",
        ".ignore": "ignore_only.txt\n",
        ".rgignore": "rgignore_only.txt\n",
        ".env.example": "APP_ENV=development\nSEARCH_MARKER=WALK_TREE_HIDDEN\n",
        ".hidden_note": "Hidden dotfile containing WALK_TREE_NEEDLE for --hidden testing.\n",
        "sub/.gitignore": "*.bak\n!keep.bak\n",
        "sub/drop.bak": "Ignored backup file with WALK_TREE_NEEDLE inside.\n",
        "sub/keep.bak": "Negated backup file kept visible with WALK_TREE_NEEDLE inside.\n",
        "foo.gen.c": "/* Generated C artifact ignored by *.gen.c */\nconst char *tag = \"WALK_TREE_NEEDLE\";\n",
        "app.local.log": "2025-05-14T10:00:00Z INFO WALK_TREE_NEEDLE ignored by *.local.log\n",
        "ignore_only.txt": "Ignored via .ignore with WALK_TREE_NEEDLE.\n",
        "rgignore_only.txt": "Ignored via .rgignore with WALK_TREE_NEEDLE.\n",
        "ignored_dir/secret.txt": "Ignored directory file containing WALK_TREE_NEEDLE.\n",
        "build/artifact.o": "",  # overwritten as binary below
        "main.zig": (
            'const std = @import("std");\n'
            'pub const tag = "WALK_TREE_NEEDLE";\n'
            'pub fn main() void {\n'
            '    const count: usize = 42;\n'
            '    _ = count;\n'
            '}\n'
        ),
        "lib.rs": (
            'pub const TAG: &str = "WALK_TREE_NEEDLE";\n'
            'pub fn compute_checksum(buf: &[u8]) -> u64 {\n'
            '    buf.iter().fold(0u64, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u64))\n'
            '}\n'
        ),
        "core.h": (
            '#ifndef CORE_H\n#define CORE_H\n'
            '#include <stddef.h>\n'
            '/* WALK_TREE_NEEDLE header declaration */\n'
            'size_t wg_walk_score(const char *buf, size_t len);\n'
            '#endif\n'
        ),
        "core.c": (
            '#include "core.h"\n'
            'const char *wg_marker = "WALK_TREE_NEEDLE";\n'
            'size_t wg_walk_score(const char *buf, size_t len) {\n'
            '    size_t s = 0;\n'
            '    for (size_t i = 0; i < len; ++i) s += (unsigned char)buf[i];\n'
            '    return s;\n'
            '}\n'
        ),
        "app.py": (
            '"""Walk tree Python fixture module."""\n'
            'MARKER = "WALK_TREE_NEEDLE"\n\n'
            'def summarize(items: list[str]) -> int:\n'
            '    return sum(len(x) for x in items)\n'
        ),
        "index.ts": (
            'export const WALK_TAG: string = "WALK_TREE_NEEDLE";\n'
            'export function parseMetric(line: string): number {\n'
            '  return line.trim().length;\n'
            '}\n'
        ),
        "util.js": (
            'export const UTIL_TAG = "WALK_TREE_NEEDLE";\n'
            'export function normalizePath(p) { return p.replace(/\\\\/g, "/"); }\n'
        ),
        "config.json": (
            '{\n  "service": "walk-fixture",\n  "marker": "WALK_TREE_NEEDLE",\n  "threads": 4\n}\n'
        ),
        "README.md": (
            '# Walk Tree Fixture\n\n'
            'Contains realistic source types and layered ignore rules (`WALK_TREE_NEEDLE`).\n'
        ),
        "Makefile": (
            '# WALK_TREE_NEEDLE Makefile\n'
            '.PHONY: all\n'
            'all:\n\t@echo "build ok"\n'
        ),
        "Dockerfile": (
            'FROM alpine:3.20\n'
            'LABEL marker="WALK_TREE_NEEDLE"\n'
            'CMD ["sh"]\n'
        ),
        "script.sh": (
            '#!/bin/sh\n'
            '# WALK_TREE_NEEDLE shell fixture\n'
            'set -eu\n'
            'printf "%s\\n" "ok"\n'
        ),
    }

    for rel, content in files.items():
        p = wt / rel
        if rel == "build/artifact.o":
            _write_bytes(p, b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 24 + b"WALK_TREE_NEEDLE\x00binary\n")
        else:
            _write_bytes(p, content.encode("utf-8"))

    visible_default = [
        "Dockerfile", "Makefile", "README.md", "app.py", "config.json",
        "core.c", "core.h", "index.ts", "lib.rs", "main.zig",
        "script.sh", "sub/keep.bak", "util.js",
    ]
    expected["walk_tree"] = {
        "visible_default_files": visible_default,
        "visible_default_count": len(visible_default),
        "needle_in_visible_default": len(visible_default),
        "ignored_files": [
            "app.local.log", "build/artifact.o", "foo.gen.c",
            "ignore_only.txt", "ignored_dir/secret.txt", "rgignore_only.txt", "sub/drop.bak",
        ],
        "dotfiles": [".env.example", ".gitignore", ".hidden_note", ".ignore", ".rgignore", "sub/.gitignore"],
    }


def _build_seekable_zstd(data: bytes, n_frames: int = 4) -> bytes:
    """Build an official Zstd Seekable Format stream (skippable seek-table frame 0x184D2A5E / 0x8F92EAB1)."""
    n = len(data)
    step = (n + n_frames - 1) // n_frames
    comp_frames: List[bytes] = []
    entries: List[Tuple[int, int]] = []
    for i in range(n_frames):
        lo = i * step
        hi = min(n, (i + 1) * step)
        if lo >= n:
            break
        chunk = data[lo:hi]
        comp = _run_cli(["zstd", "-q", "-3", "-c"], chunk)
        comp_frames.append(comp)
        entries.append((len(comp), len(chunk)))

    num_frames = len(entries)
    frame_size = num_frames * 8 + 9
    table = bytearray()
    table += struct.pack("<II", 0x184D2A5E, frame_size)
    for csz, usz in entries:
        table += struct.pack("<II", csz, usz)
    table += struct.pack("<IBI", num_frames, 0x00, 0x8F92EAB1)
    return b"".join(comp_frames) + bytes(table)


def _build_extended_fixtures(root: Path, rng_ext: random.Random, vocab_pool: List[str], expected: Dict) -> None:
    """Additive v1.1 Tier 0 fixtures using an isolated PRNG so all v1.0 fixture hashes stay bit-for-bit identical."""
    enc_dir = root / "encodings"
    bnd_dir = root / "boundaries"
    adv_dir = root / "adversarial"
    cmp_dir = root / "compressed"
    sec_dir = root / "security"
    wte_dir = root / "walk_tree_extended"

    # ------------------------------------------------------------------
    # 1. Extended Encodings (full 17-encoding matrix + UTF-8 chunk boundary)
    # ------------------------------------------------------------------
    canonical_text = (enc_dir / "gbk_sample.txt").read_bytes().decode("gbk")
    _write_bytes(enc_dir / "utf8_bom.txt", b"\xef\xbb\xbf" + canonical_text.encode("utf-8"))
    _write_bytes(enc_dir / "utf16le_nobom.txt", canonical_text.encode("utf-16-le"))
    _write_bytes(enc_dir / "utf16be_nobom.txt", canonical_text.encode("utf-16-be"))
    _write_bytes(enc_dir / "utf32le_bom.txt", b"\xff\xfe\x00\x00" + canonical_text.encode("utf-32-le"))
    _write_bytes(enc_dir / "utf32be_bom.txt", b"\x00\x00\xfe\xff" + canonical_text.encode("utf-32-be"))

    gb18030_lines = [
        "GB18030_NEEDLE 四字节汉字测试：𠀀 (U+20000) 与 检索引擎 编码验证。",
        "音乐符号四字节序列：𝄞 (U+1D11E) 和表情符号 🔍 (U+1F50D)。",
        "GB18030_NEEDLE 欧元符号 € (U+20AC) 与多语言混合文本处理。",
        "标准兼容行：检索引擎保持字节偏移映射与行号完全精确。",
        "扩展示例：𠀁 (U+20001) 与 𪚥 (U+2A6A5) 超出 GBK 双字节范围。",
        "GB18030_NEEDLE 结束标记：𠀀 𝄞 🔍 €。",
    ]
    gb18030_text = "\n".join(gb18030_lines) + "\n"
    gb18030_bytes = gb18030_text.encode("gb18030")
    assert gb18030_bytes.decode("gb18030") == gb18030_text
    try:
        gb18030_text.encode("gbk")
        raise AssertionError("gb18030_4byte.txt unexpectedly encoded cleanly as GBK")
    except UnicodeEncodeError:
        pass
    _write_bytes(enc_dir / "gb18030_4byte.txt", gb18030_bytes)

    ja_lines = [
        "SHIFTJIS_NEEDLE 日本語テキスト高速検索エンジンの検証データです。",
        "正規表現とマルチリテラル検索を線形時間で処理します。",
        "SHIFTJIS_NEEDLE ストリーミング変換で高速検索と行番号を保持します。",
        "東京と大阪のログ解析システムで正規表現の一致数を確認します。",
        "高速検索の境界テストと文字コード変換の整合性を保証します。",
        "SHIFTJIS_NEEDLE 検証完了。",
    ]
    shift_jis_text = "\n".join(ja_lines) + "\n"
    shift_jis_bytes = shift_jis_text.encode("shift_jis")
    assert shift_jis_bytes.decode("shift_jis") == shift_jis_text
    _write_bytes(enc_dir / "shift_jis.txt", shift_jis_bytes)

    euc_jp_text = shift_jis_text.replace("SHIFTJIS_NEEDLE", "EUCJP_NEEDLE")
    euc_jp_bytes = euc_jp_text.encode("euc_jp")
    assert euc_jp_bytes.decode("euc_jp") == euc_jp_text
    _write_bytes(enc_dir / "euc_jp.txt", euc_jp_bytes)

    big5_lines = [
        "BIG5_NEEDLE 繁體中文高效能檢索引擎測試樣本資料。",
        "分散式日誌掃描系統支援多編碼串流轉換與偏移映射。",
        "BIG5_NEEDLE 檢索引擎在分塊讀取模式下維持完全一致的結果。",
        "繁體中文與英數字元混排時仍正確計算詞邊界與行號。",
        "壓縮歸檔解壓縮與安全限額防護皆已啟用，檢索引擎運作正常。",
        "BIG5_NEEDLE 測試結束。",
    ]
    big5_text = "\n".join(big5_lines) + "\n"
    big5_bytes = big5_text.encode("big5")
    assert big5_bytes.decode("big5") == big5_text
    _write_bytes(enc_dir / "big5.txt", big5_bytes)

    euc_kr_lines = [
        "EUCKR_NEEDLE 고성능 한국어 텍스트 검색엔진 검증 데이터입니다.",
        "유니코드 단어 경계와 스트리밍 인코딩 변환을 정확히 처리합니다.",
        "EUCKR_NEEDLE 검색엔진은 정규표현식과 다중 패턴을 선형 시간에 실행합니다.",
        "서울과 부산 서버 로그에서 유니코드 오프셋 매핑을 검증합니다.",
        "압축 해제와 보안 한도 검사를 통과한 검색엔진 상태가 정상입니다.",
        "EUCKR_NEEDLE 검증 완료.",
    ]
    euc_kr_text = "\n".join(euc_kr_lines) + "\n"
    euc_kr_bytes = euc_kr_text.encode("euc_kr")
    assert euc_kr_bytes.decode("euc_kr") == euc_kr_text
    _write_bytes(enc_dir / "euc_kr.txt", euc_kr_bytes)

    win1252_lines = [
        "WIN1252_NEEDLE Price: €42.50 at the “Grand Café” — trademark™ verified.",
        "Smart quotes ‘single’ and “double” plus ellipsis… sit in CP1252 0x80–0x9F.",
        "WIN1252_NEEDLE Le café coûte €12,90 — résumé naïve très précis.",
        "Em-dash—en-dash–dagger† and permille‰ require Windows-1252 mapping.",
        "Another café order for €7.25 confirmed by the naïve clerk.",
        "WIN1252_NEEDLE End of CP1252 fixture (€, ™, —).",
    ]
    win1252_text = "\n".join(win1252_lines) + "\n"
    win1252_bytes = win1252_text.encode("cp1252")
    assert win1252_bytes.decode("cp1252") == win1252_text
    try:
        win1252_text.encode("iso-8859-1")
        raise AssertionError("windows1252.txt unexpectedly encoded cleanly as ISO-8859-1")
    except UnicodeEncodeError:
        pass
    _write_bytes(enc_dir / "windows1252.txt", win1252_bytes)

    win1251_lines = [
        "WIN1251_NEEDLE Привет мир! Быстрый алгоритм поиска текста в больших файлах.",
        "Потоковая перекодировка Windows-1251 сохраняет точные смещения строк.",
        "WIN1251_NEEDLE Линейный алгоритм регулярных выражений защищает от ReDoS.",
        "Журнал сервера в Москве подтвердил высокую скорость поиска по архивам.",
        "Проверка кириллицы: алгоритм обработки многобайтовых границ работает стабильно.",
        "WIN1251_NEEDLE Завершение теста Windows-1251.",
    ]
    win1251_text = "\n".join(win1251_lines) + "\n"
    win1251_bytes = win1251_text.encode("cp1251")
    assert win1251_bytes.decode("cp1251") == win1251_text
    _write_bytes(enc_dir / "windows1251.txt", win1251_bytes)

    # >72 KiB UTF-8 file where 2/3/4-byte sequences straddle exact 4K/8K/16K/32K/64K offsets
    straddle_targets = [
        (4096, "é", 1),   # 2-byte UTF-8 straddling 4096
        (8192, "中", 1),   # 3-byte UTF-8 straddling 8192
        (16384, "🔍", 2),  # 4-byte UTF-8 straddling 16384
        (32768, "中", 2),  # 3-byte UTF-8 straddling 32768
        (65536, "🔍", 1),  # 4-byte UTF-8 straddling 65536
    ]
    cb_buf = bytearray()
    pool_mask = len(vocab_pool) - 1
    for boundary_off, ch, pre_bytes in straddle_targets:
        ch_bytes = ch.encode("utf-8")
        assert len(ch_bytes) > pre_bytes
        target_start = boundary_off - pre_bytes
        # Fill lines until close to target_start
        while len(cb_buf) + 96 < target_start:
            words = [vocab_pool[rng_ext.getrandbits(16) & pool_mask] for _ in range(9)]
            cb_buf += (" ".join(words) + ".\n").encode("ascii")
        # Pad the line so `ch_bytes` begins at exact `target_start`
        rem = target_start - len(cb_buf)
        assert rem >= 0
        if rem > 0:
            cb_buf += b"x" * rem
        assert len(cb_buf) == target_start
        cb_buf += ch_bytes
        assert len(cb_buf) > boundary_off
        cb_buf += f" CHUNK_BOUNDARY_NEEDLE boundary={boundary_off} 中文边界 🔍\n".encode("utf-8")
    # Tail lines to exceed 72 KiB cleanly
    while len(cb_buf) < 72 * 1024:
        words = [vocab_pool[rng_ext.getrandbits(16) & pool_mask] for _ in range(10)]
        cb_buf += (" ".join(words) + ".\n").encode("ascii")
    cb_bytes = bytes(cb_buf)
    cb_text = cb_bytes.decode("utf-8")
    _write_bytes(enc_dir / "utf8_chunk_boundary.txt", cb_bytes)

    expected["encodings"].update({
        "transcoded_extended_files": [
            "utf8_bom.txt", "utf16le_nobom.txt", "utf16be_nobom.txt",
            "utf32le_bom.txt", "utf32be_bom.txt",
        ],
        "gb18030_4byte.txt": {
            "line_count": len(gb18030_lines),
            "counts": {
                "GB18030_NEEDLE": gb18030_text.count("GB18030_NEEDLE"),
                "检索引擎": gb18030_text.count("检索引擎"),
                "𠀀": gb18030_text.count("𠀀"),
                "🔍": gb18030_text.count("🔍"),
                "€": gb18030_text.count("€"),
            },
        },
        "shift_jis.txt": {
            "line_count": len(ja_lines),
            "counts": {
                "SHIFTJIS_NEEDLE": shift_jis_text.count("SHIFTJIS_NEEDLE"),
                "高速検索": shift_jis_text.count("高速検索"),
                "正規表現": shift_jis_text.count("正規表現"),
            },
        },
        "euc_jp.txt": {
            "line_count": len(ja_lines),
            "counts": {
                "EUCJP_NEEDLE": euc_jp_text.count("EUCJP_NEEDLE"),
                "高速検索": euc_jp_text.count("高速検索"),
                "正規表現": euc_jp_text.count("正規表現"),
            },
        },
        "big5.txt": {
            "line_count": len(big5_lines),
            "counts": {
                "BIG5_NEEDLE": big5_text.count("BIG5_NEEDLE"),
                "檢索引擎": big5_text.count("檢索引擎"),
                "繁體中文": big5_text.count("繁體中文"),
            },
        },
        "euc_kr.txt": {
            "line_count": len(euc_kr_lines),
            "counts": {
                "EUCKR_NEEDLE": euc_kr_text.count("EUCKR_NEEDLE"),
                "검색엔진": euc_kr_text.count("검색엔진"),
                "유니코드": euc_kr_text.count("유니코드"),
            },
        },
        "windows1252.txt": {
            "line_count": len(win1252_lines),
            "counts": {
                "WIN1252_NEEDLE": win1252_text.count("WIN1252_NEEDLE"),
                "café": win1252_text.count("café"),
                "€": win1252_text.count("€"),
            },
        },
        "windows1251.txt": {
            "line_count": len(win1251_lines),
            "counts": {
                "WIN1251_NEEDLE": win1251_text.count("WIN1251_NEEDLE"),
                "алгоритм": win1251_text.count("алгоритм"),
                "поиска": win1251_text.count("поиска"),
            },
        },
        "utf8_chunk_boundary.txt": {
            "size_bytes": len(cb_bytes),
            "line_count": cb_text.count("\n"),
            "straddle_offsets": [off for off, _, _ in straddle_targets],
            "counts": {
                "CHUNK_BOUNDARY_NEEDLE": cb_text.count("CHUNK_BOUNDARY_NEEDLE"),
                "中文边界": cb_text.count("中文边界"),
                "🔍": cb_text.count("🔍"),
            },
        },
    })

    # ------------------------------------------------------------------
    # 2. Extended Boundaries
    # ------------------------------------------------------------------
    null_records = [
        b"rec01 NULLREC_HIT simple null-terminated record",
        b"rec02 plain record without needle",
        b"rec03 NULLREC_HIT record with\nEMBEDDED_NL_HIT across newline inside null record",
        b"rec04 another plain record\nwith embedded newline",
        b"rec05 NULLREC_HIT third hit before empty record",
        b"",
        b"rec07 NULLREC_HIT final record with\nEMBEDDED_NL_HIT second embedded hit",
    ]
    null_data = b"\x00".join(null_records) + b"\x00"
    _write_bytes(bnd_dir / "null_data_records.bin", null_data)

    cr_mixed = (
        b"CR_MARKER line 1 lone CR\r"
        b"CR_MARKER line 2 CRLF\r\n"
        b"plain line 3 LF\n"
        b"CR_MARKER line 4 lone CR\r"
        b"CR_MARKER line 5 trailing LF\n"
    )
    _write_bytes(bnd_dir / "cr_only_mixed.txt", cr_mixed)

    def make_edge_line(exact_len: int, tag: str) -> bytes:
        p = f"EDGE_START {tag} ".encode("ascii")
        s = f" EDGE_END {tag}".encode("ascii")
        mid_len = exact_len - len(p) - len(s)
        parts: List[str] = []
        cur = 0
        while cur < mid_len:
            w = vocab_pool[rng_ext.getrandbits(16) & pool_mask]
            parts.append(w)
            cur += len(w) + 1
        mid = " ".join(parts).encode("ascii")
        mid = mid[:mid_len] if len(mid) >= mid_len else mid + b" " * (mid_len - len(mid))
        ln = p + mid + s
        assert len(ln) == exact_len
        return ln

    edge_lengths = [4095, 4096, 4097, 65535, 65536, 65537]
    edge_lines = [make_edge_line(sz, f"E{sz}") for sz in edge_lengths]
    _write_bytes(bnd_dir / "buffer_edge_lines.txt", b"\n".join(edge_lines) + b"\n")

    nul64_offset = 64 * 1024
    prose_64 = _make_realistic_prose_lines(rng_ext, vocab_pool, 1100, "EDGE64")
    prose_64[5] = "BEFORE_64K_NUL " + prose_64[5]
    prose_64[350] = "BEFORE_64K_NUL " + prose_64[350]
    joined_64 = ("\n".join(prose_64) + "\n").encode("ascii")
    assert len(joined_64) > nul64_offset
    pre_64 = joined_64[: nul64_offset - 1] + b"\n"
    assert len(pre_64) == nul64_offset and b"\x00" not in pre_64
    suf_64 = b"\x00BINARY_AT_EXACT_64K\nAFTER_64K_NUL trailing line after 65536 offset.\n"
    nul64_data = pre_64 + suf_64
    assert nul64_data.index(b"\x00") == nul64_offset
    _write_bytes(bnd_dir / "binary_nul_64k_edge.bin", nul64_data)

    dense_line_1 = " ".join("DENSE_TOK" for _ in range(256))
    dense_line_2 = "ab" * 100 + "a"  # 50 non-overlapping leftmost-first 'aba' matches
    dense_text = dense_line_1 + "\n" + dense_line_2 + "\n"
    _write_bytes(bnd_dir / "dense_matches_line.txt", dense_text.encode("ascii"))

    blank_data = b"\n\r\n\n\r\n\n\r\n\n\r\n\n\r\n"
    _write_bytes(bnd_dir / "blank_lines.txt", blank_data)

    expected["boundaries"].update({
        "null_data_records.bin": {
            "record_count": len(null_records),
            "counts": {
                "NULLREC_HIT": null_data.count(b"NULLREC_HIT"),
                "EMBEDDED_NL_HIT": null_data.count(b"EMBEDDED_NL_HIT"),
            },
        },
        "cr_only_mixed.txt": {
            "counts": {"CR_MARKER": cr_mixed.count(b"CR_MARKER")},
        },
        "buffer_edge_lines.txt": {
            "line_count": len(edge_lines),
            "line_lengths": edge_lengths,
            "counts": {"EDGE_START": len(edge_lines), "EDGE_END": len(edge_lines)},
        },
        "binary_nul_64k_edge.bin": {
            "first_nul_offset": nul64_offset,
            "counts": {
                "BEFORE_64K_NUL": pre_64.count(b"BEFORE_64K_NUL"),
                "AFTER_64K_NUL": suf_64.count(b"AFTER_64K_NUL"),
            },
        },
        "dense_matches_line.txt": {
            "line_count": 2,
            "counts": {
                "DENSE_TOK": 256,
                "aba_non_overlapping": 50,
            },
        },
        "blank_lines.txt": {
            "line_count": 10,
            "crlf_lines": 5,
            "lf_lines": 5,
        },
    })

    # ------------------------------------------------------------------
    # 3. Extended Adversarial ReDoS
    # ------------------------------------------------------------------
    redos_ext_lines = [
        "# Extended ReDoS & polynomial backtracking traps",
        "a" * 40 + "!",
        "a" * 80 + "!",
        "a" * 2048 + "!",
        "a" * 32 + "b",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" * 20 + "!",
        "αβγδεζηθικλμνξοπρστυφχψω" * 40 + "!",
        "中文字符连续重复测试序列" * 40 + "!",
        "0" * 512 + "1" * 512 + "!",
        "REDOS_EXT_SENTINEL verified linear completion.",
    ]
    redos_ext_text = "\n".join(redos_ext_lines) + "\n"
    _write_bytes(adv_dir / "redos_extended.txt", redos_ext_text.encode("utf-8"))
    expected["adversarial"]["redos_extended.txt"] = {
        "line_count": len(redos_ext_lines),
        "counts": {"REDOS_EXT_SENTINEL": 1},
        "regex_matches": _compute_redos_ground_truth(redos_ext_lines),
    }

    # ------------------------------------------------------------------
    # 4. Extended Compressed & Archive Formats
    # ------------------------------------------------------------------
    sample_bytes = (cmp_dir / "sample.txt").read_bytes()
    tar_bytes = (cmp_dir / "archive.tar").read_bytes()

    zlib_bytes = zlib.compress(sample_bytes, level=6)
    _write_bytes(cmp_dir / "sample.txt.zlib", zlib_bytes)

    def_comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    deflate_bytes = def_comp.compress(sample_bytes) + def_comp.flush()
    _write_bytes(cmp_dir / "sample.txt.deflate", deflate_bytes)

    br_bytes = _run_cli(["brotli", "-q", "6", "-c"], sample_bytes)
    _write_bytes(cmp_dir / "sample.txt.br", br_bytes)

    seekable_zst = _build_seekable_zstd(sample_bytes, n_frames=4)
    _write_bytes(cmp_dir / "sample_seekable.txt.zst", seekable_zst)

    # PAX-format tar with identical 3 entries as archive.tar
    pax_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as src_tf, tarfile.open(
        fileobj=pax_buf, mode="w", format=tarfile.PAX_FORMAT
    ) as dst_tf:
        for member in src_tf.getmembers():
            extracted = src_tf.extractfile(member)
            if extracted is not None:
                _add_tar_bytes(dst_tf, member.name, extracted.read())
    _write_bytes(cmp_dir / "archive_pax.tar", pax_buf.getvalue())

    _write_bytes(cmp_dir / "archive.tar.bz2", _run_cli(["bzip2", "-6", "-c"], tar_bytes))
    _write_bytes(cmp_dir / "archive.tar.lz4", _run_cli(["lz4", "-q", "-1", "-c"], tar_bytes))

    # Depth-3 nested archive: nested_depth3.zip -> level1.zip -> level2.tar.gz -> deep/leaf.txt
    inner_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=inner_tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        _add_tar_bytes(tf, "deep/leaf.txt", b"DEPTH3_NEEDLE innermost leaf inside tar.gz\n")
    inner_tgz = _run_cli(["gzip", "-n", "-6", "-c"], inner_tar_buf.getvalue())

    lvl1_zip_buf = io.BytesIO()
    with zipfile.ZipFile(lvl1_zip_buf, mode="w") as zf:
        _add_zip_bytes(zf, "mid.txt", b"DEPTH2_NEEDLE middle zip entry\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, "level2.tar.gz", inner_tgz, zipfile.ZIP_STORED)

    lvl0_zip_buf = io.BytesIO()
    with zipfile.ZipFile(lvl0_zip_buf, mode="w") as zf:
        _add_zip_bytes(zf, "top.txt", b"DEPTH1_NEEDLE top zip entry\n", zipfile.ZIP_DEFLATED)
        _add_zip_bytes(zf, "level1.zip", lvl1_zip_buf.getvalue(), zipfile.ZIP_STORED)
    _write_bytes(cmp_dir / "nested_depth3.zip", lvl0_zip_buf.getvalue())

    pax_word_matches = 0
    pax_word_lines = 0
    pax_needle_hits = 0
    pax_alpha_hits = 0
    with tarfile.open(fileobj=io.BytesIO(pax_buf.getvalue()), mode="r") as ptf:
        for member in ptf.getmembers():
            if member.isfile():
                extracted = ptf.extractfile(member)
                assert extracted is not None
                txt = extracted.read().decode("utf-8")
                rc = _compute_line_regex_counts(txt, r"[A-Za-z]{5,}")
                pax_word_matches += rc["matches"]
                pax_word_lines += rc["matched_lines"]
                pax_needle_hits += txt.count("ARCHIVE_NEEDLE_HIT")
                pax_alpha_hits += txt.count("COMPRESS_NEEDLE_ALPHA")

    expected["compressed"].update({
        "sample.txt.zlib": {"size_bytes": len(zlib_bytes), "decompressed_bytes": len(sample_bytes)},
        "sample.txt.deflate": {"size_bytes": len(deflate_bytes), "decompressed_bytes": len(sample_bytes)},
        "sample.txt.br": {"size_bytes": len(br_bytes), "decompressed_bytes": len(sample_bytes)},
        "sample_seekable.txt.zst": {
            "size_bytes": len(seekable_zst),
            "frames": 4,
            "decompressed_bytes": len(sample_bytes),
        },
        "archive_pax.tar": {
            "entries": 3,
            "archive_needle_count": pax_needle_hits,
            "counts": {
                "ARCHIVE_NEEDLE_HIT": pax_needle_hits,
                "COMPRESS_NEEDLE_ALPHA": pax_alpha_hits,
            },
            "regex_matches": {
                r"[A-Za-z]{5,}": {
                    "matches": pax_word_matches,
                    "matched_lines": pax_word_lines,
                },
            },
        },
        "nested_depth3.zip": {
            "depth": 3,
            "counts": {"DEPTH1_NEEDLE": 1, "DEPTH2_NEEDLE": 1, "DEPTH3_NEEDLE": 1},
        },
    })

    # ------------------------------------------------------------------
    # 5. Extended Security Fixtures
    # ------------------------------------------------------------------
    bomb_plain = b"A" * (10 * 1024 * 1024)
    bomb_zst = _run_cli(["zstd", "-q", "-19", "-c"], bomb_plain)
    _write_bytes(sec_dir / "zip_bomb.zst", bomb_zst)

    bomb_zip_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_zip_buf, mode="w") as zf:
        _add_zip_bytes(zf, "bomb.txt", bomb_plain, zipfile.ZIP_DEFLATED)
    bomb_zip = bomb_zip_buf.getvalue()
    _write_bytes(sec_dir / "zip_bomb.zip", bomb_zip)

    # Hardlink + Windows drive-letter + deep traversal tar
    hl_buf = io.BytesIO()
    with tarfile.open(fileobj=hl_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        _add_tar_bytes(tf, "safe/ok.txt", b"SAFE_ENTRY benign hardlink test file\n")
        _add_tar_bytes(tf, r"C:\Windows\evil.txt", b"EVIL_TRAVERSAL drive letter payload\n")
        _add_tar_bytes(tf, "dir/../../../escape3.txt", b"EVIL_TRAVERSAL deep parent escape\n")
        hl = tarfile.TarInfo(name="hardlink_escape")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "/etc/passwd"
        hl.mtime = FIXED_MTIME
        hl.mode = 0o644
        hl.uid = 0
        hl.gid = 0
        hl.uname = "root"
        hl.gname = "root"
        tf.addfile(hl)
    _write_bytes(sec_dir / "zip_slip_hardlink.tar", hl_buf.getvalue())

    # Corrupt/truncated codecs & archives (v1.1 + additive v1.2 .br and .zlib)
    for src_name, dst_name in [
        ("sample.txt.xz", "corrupt_truncated.xz"),
        ("sample.txt.bz2", "corrupt_truncated.bz2"),
        ("sample.txt.lz4", "corrupt_truncated.lz4"),
        ("sample.txt.br", "corrupt_truncated.br"),
        ("sample.txt.zlib", "corrupt_truncated.zlib"),
    ]:
        src_b = (cmp_dir / src_name).read_bytes()
        cut = bytearray(src_b[: max(64, int(len(src_b) * 0.45))])
        cut[-5] ^= 0xFF
        _write_bytes(sec_dir / dst_name, bytes(cut))

    # Additive v1.2 encrypted ZIP entry (flags=0x0001 + WinZip AES method 99 -> UnsupportedFormat)
    enc_zip = _build_encrypted_entry_zip()
    _write_bytes(sec_dir / "encrypted_entry.zip", enc_zip)

    # Corrupt truncated tar (invalid header checksum + truncated mid-entry) and zip (missing EOCD)
    cut_tar = bytearray(tar_bytes[:700])
    cut_tar[148:156] = b"99999999"  # corrupt tar header checksum
    _write_bytes(sec_dir / "corrupt_truncated.tar", bytes(cut_tar))

    zip_raw = (cmp_dir / "archive.zip").read_bytes()
    cut_zip = bytearray(zip_raw[: max(64, int(len(zip_raw) * 0.40))])
    cut_zip[-3] ^= 0xFF
    _write_bytes(sec_dir / "corrupt_truncated.zip", bytes(cut_zip))

    # High-entry-count tar (250 entries) for ArchiveOptions.max_entries testing
    many_buf = io.BytesIO()
    n_many = 250
    with tarfile.open(fileobj=many_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for i in range(n_many):
            _add_tar_bytes(tf, f"entries/entry_{i:03d}.txt", f"MANY_ENTRY_NEEDLE item={i:03d}\n".encode("ascii"))
    _write_bytes(sec_dir / "many_entries.tar", many_buf.getvalue())

    expected["security"].update({
        "zip_bomb.zst": {
            "compressed_bytes": len(bomb_zst),
            "decompressed_bytes": len(bomb_plain),
            "compression_ratio": round(len(bomb_plain) / len(bomb_zst), 2),
        },
        "zip_bomb.zip": {
            "compressed_bytes": len(bomb_zip),
            "decompressed_bytes": len(bomb_plain),
            "compression_ratio": round(len(bomb_plain) / len(bomb_zip), 2),
        },
        "zip_slip_hardlink.tar": {"malicious_entries": 2, "hardlink_entries": 1, "safe_entries": 1},
        "corrupt_truncated.xz": {"size_bytes": (sec_dir / "corrupt_truncated.xz").stat().st_size},
        "corrupt_truncated.bz2": {"size_bytes": (sec_dir / "corrupt_truncated.bz2").stat().st_size},
        "corrupt_truncated.lz4": {"size_bytes": (sec_dir / "corrupt_truncated.lz4").stat().st_size},
        "corrupt_truncated.br": {"size_bytes": (sec_dir / "corrupt_truncated.br").stat().st_size},
        "corrupt_truncated.zlib": {"size_bytes": (sec_dir / "corrupt_truncated.zlib").stat().st_size},
        "corrupt_truncated.tar": {"size_bytes": len(cut_tar)},
        "corrupt_truncated.zip": {"size_bytes": len(cut_zip)},
        "encrypted_entry.zip": {
            "size_bytes": len(enc_zip),
            "entries": 1,
            "flag_bits": 1,
            "compress_type": 99,
        },
        "many_entries.tar": {"entry_count": n_many, "counts": {"MANY_ENTRY_NEEDLE": n_many}},
    })

    # ------------------------------------------------------------------
    # 6. Extended Walk Tree (sibling directory, keeping walk_tree/ untouched!)
    # ------------------------------------------------------------------
    if wte_dir.exists():
        shutil.rmtree(wte_dir)
    wte_dir.mkdir(parents=True, exist_ok=True)

    big_lines = _make_realistic_prose_lines(rng_ext, vocab_pool, 160, "BIG")
    big_lines[0] = "WALK_EXT_NEEDLE " + big_lines[0]
    big_text = "\n".join(big_lines) + "\n"
    assert len(big_text.encode("utf-8")) > 8192

    wte_files: Dict[str, str] = {
        ".gitignore": "/root_only_ignored.txt\n*.ignored_ext\n*.override_test\n!negated_root.ignored_ext\nignored_subtree/\n",
        ".ignore": "!unignored_by_dotignore.override_test\n",
        ".rgignore": "rgignored_ext.txt\n",
        "root_only_ignored.txt": "Ignored at root only: WALK_EXT_NEEDLE\n",
        "nested/root_only_ignored.txt": "Visible in nested subdir despite /root_only_ignored.txt: WALK_EXT_NEEDLE\n",
        "dropped.ignored_ext": "Ignored by *.ignored_ext: WALK_EXT_NEEDLE\n",
        "negated_root.ignored_ext": "Negated visible via !negated_root.ignored_ext: WALK_EXT_NEEDLE\n",
        "unignored_by_dotignore.override_test": "Unignored by .ignore overriding .gitignore: WALK_EXT_NEEDLE\n",
        "rgignored_ext.txt": "Ignored via .rgignore: WALK_EXT_NEEDLE\n",
        "ignored_subtree/hidden_below.txt": "Inside ignored_subtree/: WALK_EXT_NEEDLE\n",
        ".hidden_dir/inside_hidden.txt": "Inside hidden directory: WALK_EXT_NEEDLE\n",
        "deep/a/b/c/d/leaf.txt": "Depth-6 leaf file for max_depth testing: WALK_EXT_NEEDLE\n",
        "dir with spaces/file name.txt": "Path containing spaces: WALK_EXT_NEEDLE\n",
        "unicode_文件.txt": "Unicode filename fixture: WALK_EXT_NEEDLE\n",
        "empty_visible.txt": "",
        "big_visible.txt": big_text,
    }
    for rel, content in wte_files.items():
        _write_bytes(wte_dir / rel, content.encode("utf-8"))

    # Visible binary file with NUL at offset 16
    vis_bin = b"WALK_EXT_NEEDLE\n\x00\x01\x02BINARY_AFTER_NUL WALK_EXT_NEEDLE\n"
    _write_bytes(wte_dir / "visible_binary.bin", vis_bin)

    visible_text_default = [
        "big_visible.txt",
        "deep/a/b/c/d/leaf.txt",
        "dir with spaces/file name.txt",
        "empty_visible.txt",
        "negated_root.ignored_ext",
        "nested/root_only_ignored.txt",
        "unicode_文件.txt",
        "unignored_by_dotignore.override_test",
    ]
    visible_all_default = sorted(visible_text_default + ["visible_binary.bin"])
    expected["walk_tree_extended"] = {
        "visible_default_text_files": visible_text_default,
        "visible_default_all_files": visible_all_default,
        "visible_default_all_count": len(visible_all_default),
        "needle_in_visible_text_files": len(visible_text_default) - 1,  # excludes empty_visible.txt
        "ignored_files": [
            "dropped.ignored_ext",
            "ignored_subtree/hidden_below.txt",
            "rgignored_ext.txt",
            "root_only_ignored.txt",
        ],
        "hidden_files": [
            ".gitignore",
            ".hidden_dir/inside_hidden.txt",
            ".ignore",
            ".rgignore",
        ],
        "big_visible_size_bytes": len(big_text.encode("utf-8")),
    }


def generate_fixtures(corpus_root: Path) -> Dict:
    fixtures_root = corpus_root / "fixtures"
    if fixtures_root.exists():
        shutil.rmtree(fixtures_root)
    fixtures_root.mkdir(parents=True, exist_ok=True)

    rng = random.Random(FIXTURE_SEED)
    rng_ext = random.Random(FIXTURE_EXT_SEED)
    _, vocab_pool = lexicon.build_english_lexicon()
    expected: Dict = {
        "generator_version": lexicon.GENERATOR_VERSION,
        "seed": FIXTURE_SEED,
        "ext_seed": FIXTURE_EXT_SEED,
    }

    _build_encodings(fixtures_root, expected)
    _build_boundaries(fixtures_root, rng, vocab_pool, expected)
    _build_adversarial(fixtures_root, rng, vocab_pool, expected)
    _build_compressed_and_security(fixtures_root, rng, vocab_pool, expected)
    _build_walk_tree(fixtures_root, expected)
    _build_extended_fixtures(fixtures_root, rng_ext, vocab_pool, expected)

    _write_bytes(
        fixtures_root / "expected_counts.json",
        (json.dumps(expected, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"),
    )
    return expected


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    corpus_root = repo_root / "corpus"
    generate_fixtures(corpus_root)
    files = sorted(p for p in (corpus_root / "fixtures").rglob("*") if p.is_file())
    total_bytes = sum(p.stat().st_size for p in files)
    print(f"[fixtures_gen] Generated {len(files)} fixture files ({total_bytes / 1024:.1f} KiB) in {corpus_root / 'fixtures'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
