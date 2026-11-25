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
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lexicon  # noqa: E402

FIXTURE_SEED = 0x5745_4247_4649_5830  # "WEBGFIX0"
FIXED_MTIME = 1700000000
FIXED_ZIP_TIME = (2025, 1, 1, 0, 0, 0)


def _run_cli(cmd: List[str], inp: bytes) -> bytes:
    proc = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return proc.stdout


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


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

    expected["compressed"] = {
        "sample.txt": {
            "size_bytes": len(sample_bytes),
            "line_count": len(sample_lines),
            "counts": {
                "COMPRESS_NEEDLE_ALPHA": len(needle_positions),
                "Sherlock Holmes": sample_text.count("Sherlock Holmes"),
                "ERROR [http]": sample_text.count("ERROR [http]"),
            },
        },
        "sample_multimember.txt.gz": {
            "members": 3,
            "decompressed_bytes": len(sample_bytes),
        },
        "archive_entries": 3,
        "archive_long_path_len": len(long_path),
        "archive_needle_count": 3,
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


def generate_fixtures(corpus_root: Path) -> Dict:
    fixtures_root = corpus_root / "fixtures"
    if fixtures_root.exists():
        shutil.rmtree(fixtures_root)
    fixtures_root.mkdir(parents=True, exist_ok=True)

    rng = random.Random(FIXTURE_SEED)
    _, vocab_pool = lexicon.build_english_lexicon()
    expected: Dict = {
        "generator_version": lexicon.GENERATOR_VERSION,
        "seed": FIXTURE_SEED,
    }

    _build_encodings(fixtures_root, expected)
    _build_boundaries(fixtures_root, rng, vocab_pool, expected)
    _build_adversarial(fixtures_root, rng, vocab_pool, expected)
    _build_compressed_and_security(fixtures_root, rng, vocab_pool, expected)
    _build_walk_tree(fixtures_root, expected)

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
