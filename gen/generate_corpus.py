#!/usr/bin/env python3
"""Deterministic high-fidelity corpus generator for libwebgrep-corpus.

Supports:
  --tier fixtures   Tier 0 checked-in golden edge & security fixtures
  --tier smoke      ~4 MiB fast smoke corpus (corpus/generated/smoke/)
  --tier standard   ~72 MiB Tier 1 standard benchmark corpus (corpus/generated/standard/)
  --tier large      ~512 MiB Tier 2 scale benchmark corpus (corpus/generated/large/)
  --tier all        Generates both Tier 0 (fixtures) and Tier 1 (standard)
"""

from __future__ import annotations

import argparse
import io
import os
import random
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures_gen  # noqa: E402
import lexicon  # noqa: E402

FIXED_MTIME = 1700000000
FIXED_ZIP_TIME = (2025, 1, 1, 0, 0, 0)

TIER_SPECS: Dict[str, Dict[str, int]] = {
    "smoke": {
        "prose_bytes": 1 * 1024 * 1024,
        "code_bytes": 1 * 1024 * 1024,
        "code_files": 64,
        "ndjson_bytes": 768 * 1024,
        "syslog_bytes": 768 * 1024,
        "multi_bytes": 384 * 1024,
        "multi_full_bytes": 256 * 1024,
        "adv_bytes": 512 * 1024,
        "comp_prose_sub_bytes": 256 * 1024,
        "comp_code_bundle_limit": 20,
    },
    "standard": {
        "prose_bytes": 16 * 1024 * 1024,
        "code_bytes": 16 * 1024 * 1024,
        "code_files": 600,
        "ndjson_bytes": 12 * 1024 * 1024,
        "syslog_bytes": 12 * 1024 * 1024,
        "multi_bytes": 6 * 1024 * 1024,
        "multi_full_bytes": 2 * 1024 * 1024,
        "adv_bytes": 8 * 1024 * 1024,
        "comp_prose_sub_bytes": 4 * 1024 * 1024,
        "comp_code_bundle_limit": 160,
    },
    "large": {
        "prose_bytes": 128 * 1024 * 1024,
        "code_bytes": 128 * 1024 * 1024,
        "code_files": 2400,
        "ndjson_bytes": 96 * 1024 * 1024,
        "syslog_bytes": 96 * 1024 * 1024,
        "multi_bytes": 32 * 1024 * 1024,
        "multi_full_bytes": 16 * 1024 * 1024,
        "adv_bytes": 32 * 1024 * 1024,
        "comp_prose_sub_bytes": 16 * 1024 * 1024,
        "comp_code_bundle_limit": 400,
    },
}


def _run_cli(cmd: List[str], inp: bytes) -> bytes:
    proc = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return proc.stdout


def _gen_prose_en(out_path: Path, target_bytes: int, seed: int, vocab: List[str], pool: List[str]) -> bytes:
    """Generate authentic natural English narrative & dialogue prose (~16 MiB in <2s)."""
    rng = random.Random(seed)
    getbits = rng.getrandbits
    randrange = rng.randrange
    p_nouns = lexicon.PROPER_NOUNS
    n_pn = len(p_nouns)
    accents = lexicon.UNICODE_ACCENT_WORDS
    n_acc = len(accents)
    n_vocab = len(vocab)
    # Precompute pure-integer lognormal line-length table (4096 samples) for O(1) lookup.
    # Zero floating-point / libm calls -> 100% bit-identical across OSes & Python builds.
    len_table = [lexicon.lognormal_prose_len_pure(rng, 14, 230) for _ in range(4096)]
    punct_end = (".", ".", ".", ".", ".", "?", "!", ";", " —", ".”")
    punct_mid = (",", ",", ",", ";", " —", ":")

    lines: List[str] = []
    cur_bytes = 0
    line_idx = 0
    # Scene topic pool gives natural burstiness & lowers bigram H2 realistically
    topic_pool = [vocab[randrange(n_vocab)] for _ in range(32)]
    scene_bytes = 0

    while cur_bytes < target_bytes:
        if scene_bytes >= 6144:
            topic_pool = [vocab[randrange(n_vocab)] for _ in range(32)]
            scene_bytes = 0
            # Occasional blank paragraph break
            if (line_idx & 3) == 0:
                lines.append("")
                cur_bytes += 1

        target_len = len_table[getbits(12)]
        words: List[str] = []
        wlen = 0

        # Dialogue prefix on ~16% of lines
        is_dialogue = (getbits(6) < 10)
        if is_dialogue:
            words.append("“" + pool[getbits(16)].capitalize())
            wlen += len(words[0]) + 1

        # Calibrated sparse needle (~2 per MiB -> ~1 every 7800 lines)
        if line_idx > 0 and (line_idx % 7800) == 137:
            words.append("SHERLOCK_SPARSE_NEEDLE")
            wlen += 23

        while wlen < target_len:
            r = getbits(8)
            if r < 48:  # ~19% scene topic burstiness
                w = topic_pool[getbits(5)]
            elif r < 54:  # ~2.3% proper nouns (Sherlock Holmes, Watson, London, ...)
                w = p_nouns[randrange(n_pn)]
            elif r == 55:  # ~0.4% Unicode diacritic English loanwords (café, naïve, ...)
                w = accents[randrange(n_acc)]
            else:
                w = pool[getbits(16)]

            if not words:
                w = w[0].upper() + w[1:]
            elif (r & 31) == 0 and len(words) > 2:
                words[-1] = words[-1] + punct_mid[r % len(punct_mid)]

            words.append(w)
            wlen += len(w) + 1

        tail = "”" if is_dialogue else punct_end[getbits(4) % len(punct_end)]
        if is_dialogue and (getbits(3) == 0):
            tail = ",” said " + p_nouns[randrange(6)] + "."
        elif tail == " —":
            tail = " — " + pool[getbits(16)] + "."
        elif tail == ".”":
            tail = "."
        line = " ".join(words) + tail
        lines.append(line)
        b_len = len(line.encode("utf-8")) + 1
        cur_bytes += b_len
        scene_bytes += b_len
        line_idx += 1

    data = ("\n".join(lines) + "\n").encode("utf-8")
    out_path.write_bytes(data)
    return data


def _gen_code_file_content(
    rng: random.Random,
    ext: str,
    mod_name: str,
    target_bytes: int,
    vocab: List[str],
) -> str:
    """Synthesize realistic, varied, low-redundancy source code for a given language."""
    prefixes = lexicon.CODE_PREFIXES
    nouns = lexicon.CODE_NOUNS
    verbs = lexicon.CODE_VERBS
    n_p, n_n, n_v, n_e = len(prefixes), len(nouns), len(verbs), len(vocab)
    rr = rng.randrange

    def ident() -> str:
        return f"{prefixes[rr(n_p)]}_{nouns[rr(n_n)]}"

    def fn_name() -> str:
        return f"{verbs[rr(n_v)]}_{nouns[rr(n_n)]}"

    def comment_words(k: int) -> str:
        return " ".join(vocab[rr(n_e)] for _ in range(k))

    lines: List[str] = []
    cur = 0
    fn_idx = 0

    if ext == ".zig":
        lines.append(f'//! Module {mod_name}: {comment_words(rr(5, 11))}.')
        lines.append('const std = @import("std");')
        lines.append(f"pub const DEFAULT_LIMIT_{mod_name.upper()}: usize = {rr(64, 65536)};")
        lines.append("")
        cur = sum(len(l) + 1 for l in lines)
        while cur < target_bytes:
            st = f"{prefixes[rr(n_p)].capitalize()}{nouns[rr(n_n)].capitalize()}{fn_idx}"
            f1, f2, f3 = ident(), ident(), ident()
            fn = f"{fn_name()}_{fn_idx}"
            c1 = comment_words(rr(4, 12))
            lines.extend([
                f"/// {st}: {c1}.",
                f"pub const {st} = struct {{",
                f"    {f1}: u64 = {rr(1, 999999)},",
                f"    {f2}: usize = {rr(16, 4096)},",
                f"    {f3}: bool = {'true' if (fn_idx & 1) == 0 else 'false'},",
                f"    label: []const u8 = \"{mod_name}:{ident()}\",",
                "",
                f"    pub fn {fn}(self: *const {st}, input: []const u8, seed: u64) u64 {{",
                f"        var acc: u64 = self.{f1} ^ seed;",
                f"        var idx: usize = 0;",
                f"        while (idx < input.len) : (idx += 1) {{",
                f"            const byte_val: u64 = @as(u64, input[idx]);",
                f"            acc = (acc *% {rr(31, 997)}) ^ (byte_val +% @as(u64, idx));",
                f"            if (self.{f3} and (acc & 0x{rr(15, 255):x}) == 0) {{",
                f"                acc +%= @as(u64, self.{f2});",
                "            }",
                "        }",
                "        return acc;",
                "    }",
                "};",
                "",
            ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    elif ext == ".rs":
        lines.append(f"//! Crate module `{mod_name}` — {comment_words(rr(5, 11))}.")
        lines.append("use std::collections::HashMap;")
        lines.append("")
        while cur < target_bytes:
            st = f"{prefixes[rr(n_p)].capitalize()}{nouns[rr(n_n)].capitalize()}{fn_idx}"
            f1, f2 = ident(), ident()
            fn = f"{fn_name()}_{fn_idx}"
            lines.extend([
                f"/// Handles {comment_words(rr(4, 10))}.",
                "#[derive(Debug, Clone)]",
                f"pub struct {st} {{",
                f"    pub {f1}: u64,",
                f"    pub {f2}: Vec<String>,",
                f"    pub tag: &'static str,",
                "}",
                f"impl {st} {{",
                f"    pub fn {fn}(&mut self, payload: &[u8], table: &mut HashMap<String, u64>) -> u64 {{",
                f"        let mut score = self.{f1}.wrapping_add({rr(7, 4093)});",
                "        for (pos, &b) in payload.iter().enumerate() {",
                f"            score = score.wrapping_mul({rr(17, 251)}).wrapping_add((b as u64) ^ (pos as u64));",
                "        }",
                f'        table.insert(format!("{mod_name}_{fn}_{{}}", score & 0xff), score);',
                "        score",
                "    }",
                "}",
                "",
            ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    elif ext in (".c", ".h"):
        guard = f"WG_{mod_name.upper()}_{rr(100, 999)}_H"
        if ext == ".h":
            lines.extend([f"#ifndef {guard}", f"#define {guard}", "#include <stddef.h>", "#include <stdint.h>", ""])
        else:
            lines.extend(["#include <stddef.h>", "#include <stdint.h>", f"/* {mod_name}: {comment_words(rr(6, 12))} */", ""])
        while cur < target_bytes:
            st = f"wg_{ident()}_{fn_idx}_t"
            fn = f"wg_{fn_name()}_{fn_idx}"
            f1, f2 = ident(), ident()
            if ext == ".h":
                lines.extend([
                    f"/* {comment_words(rr(5, 11))} */",
                    f"typedef struct {{",
                    f"    uint64_t {f1};",
                    f"    size_t {f2};",
                    f"    uint32_t flags;",
                    f"}} {st};",
                    f"uint64_t {fn}(const {st} *ctx, const uint8_t *buf, size_t len);",
                    "",
                ])
            else:
                lines.extend([
                    f"/* {comment_words(rr(5, 11))} */",
                    f"uint64_t {fn}(const uint8_t *buf, size_t len, uint64_t seed) {{",
                    f"    uint64_t {f1} = seed ^ 0x{rr(0x1000, 0xFFFF):04x}ULL;",
                    f"    for (size_t i = 0; i < len; ++i) {{",
                    f"        {f1} = ({f1} * {rr(31, 131)}ULL) + (uint64_t)buf[i] + i;",
                    f"        if (({f1} & {rr(7, 63)}U) == 0U) {{",
                    f"            {f1} ^= ({f1} >> {rr(3, 13)});",
                    "        }",
                    "    }",
                    f"    return {f1};",
                    "}",
                    "",
                ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)
        if ext == ".h":
            lines.append(f"#endif /* {guard} */")

    elif ext == ".py":
        lines.extend([
            f'"""Module {mod_name}: {comment_words(rr(6, 12))}."""',
            "from __future__ import annotations",
            "from dataclasses import dataclass",
            "",
        ])
        while cur < target_bytes:
            cls = f"{prefixes[rr(n_p)].capitalize()}{nouns[rr(n_n)].capitalize()}{fn_idx}"
            fn = f"{fn_name()}_{fn_idx}"
            f1, f2 = ident(), ident()
            lines.extend([
                "@dataclass",
                f"class {cls}:",
                f'    """{comment_words(rr(5, 11))}."""',
                f"    {f1}: int = {rr(1, 50000)}",
                f'    {f2}: str = "{mod_name}:{ident()}"',
                "",
                f"    def {fn}(self, records: list[bytes], limit: int = {rr(16, 512)}) -> dict[str, int]:",
                f"        # {comment_words(rr(4, 10))}",
                "        totals: dict[str, int] = {}",
                "        for idx, chunk in enumerate(records[:limit]):",
                f"            key = f'{{self.{f2}}}:{{idx}}'",
                f"            totals[key] = (len(chunk) * {rr(3, 97)} + self.{f1}) & 0xFFFFFFFF",
                "        return totals",
                "",
            ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    elif ext in (".ts", ".js"):
        is_ts = (ext == ".ts")
        lines.append(f"// Module {mod_name}: {comment_words(rr(5, 11))}")
        while cur < target_bytes:
            fn = f"{verbs[rr(n_v)]}{nouns[rr(n_n)].capitalize()}{fn_idx}"
            f1, f2 = ident(), ident()
            if is_ts:
                lines.extend([
                    f"export interface {fn}Config {{",
                    f"  {f1}: number;",
                    f"  {f2}: string;",
                    "  strictMode: boolean;",
                    "}",
                    f"export function {fn}(items: readonly string[], cfg: {fn}Config): number {{",
                    f"  // {comment_words(rr(4, 10))}",
                    f"  let total = cfg.{f1} ^ {rr(11, 9999)};",
                    "  for (let i = 0; i < items.length; i++) {",
                    f"    total = (total * {rr(7, 61)} + items[i].length + i) >>> 0;",
                    "  }",
                    "  return total;",
                    "}",
                    "",
                ])
            else:
                lines.extend([
                    f"export function {fn}(items, opts = {{}}) {{",
                    f"  // {comment_words(rr(4, 10))}",
                    f"  let {f1} = (opts.seed ?? {rr(17, 4096)}) >>> 0;",
                    "  for (const item of items) {",
                    f"    {f1} = ({f1} * {rr(13, 89)} + String(item).length) >>> 0;",
                    "  }",
                    f'  return {{ tag: "{mod_name}:{f2}", digest: {f1} }};',
                    "}",
                    "",
                ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    elif ext == ".go":
        lines.extend([f"// Package {mod_name} implements {comment_words(rr(5, 10))}.", f"package {mod_name.replace('-', '_')}", ""])
        while cur < target_bytes:
            st = f"{prefixes[rr(n_p)].capitalize()}{nouns[rr(n_n)].capitalize()}{fn_idx}"
            fn = f"{verbs[rr(n_v)].capitalize()}{nouns[rr(n_n)].capitalize()}{fn_idx}"
            f1, f2 = ident(), ident()
            lines.extend([
                f"// {st} manages {comment_words(rr(4, 9))}.",
                f"type {st} struct {{",
                f"\t{f1} uint64",
                f"\t{f2} string",
                "}",
                f"func (s *{st}) {fn}(buf []byte) uint64 {{",
                f"\th := s.{f1} ^ {rr(101, 65521)}",
                "\tfor idx, b := range buf {",
                f"\t\th = h*{rr(31, 137)} + uint64(b) + uint64(idx)",
                "\t}",
                "\treturn h",
                "}",
                "",
            ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    elif ext == ".md":
        lines.extend([f"# {mod_name.replace('_', ' ').title()}", ""])
        while cur < target_bytes:
            sec = f"{prefixes[rr(n_p)].title()} {nouns[rr(n_n)].title()} {fn_idx}"
            lines.append(f"## {sec}")
            lines.append("")
            for _ in range(rr(3, 6)):
                lines.append(f"{comment_words(rr(8, 18)).capitalize()}.")
            lines.append("")
            lines.append(f"- `{ident()}`: {comment_words(rr(5, 11))}.")
            lines.append(f"- `{fn_name()}`: {comment_words(rr(5, 11))}.")
            lines.append("")
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    elif ext == ".json":
        lines.append("{")
        lines.append(f'  "module": "{mod_name}",')
        lines.append(f'  "revision": {rr(1, 9999)},')
        lines.append('  "entries": [')
        entries: List[str] = []
        while cur < target_bytes - 64:
            e = (
                f'    {{"id": "{ident()}_{fn_idx}", "owner": "{nouns[rr(n_n)]}", '
                f'"budget": {rr(128, 65536)}, "note": "{comment_words(rr(4, 9))}"}}'
            )
            entries.append(e)
            fn_idx += 1
            cur += len(e) + 2
        lines.append(",\n".join(entries))
        lines.append("  ]")
        lines.append("}")

    else:  # .toml
        lines.append(f'# Configuration for {mod_name}: {comment_words(rr(5, 10))}')
        lines.append(f'module = "{mod_name}"')
        lines.append("")
        while cur < target_bytes:
            sec = f"{ident()}_{fn_idx}"
            lines.extend([
                f"[profiles.{sec}]",
                f'description = "{comment_words(rr(5, 10))}"',
                f"max_bytes = {rr(4096, 1048576)}",
                f"workers = {rr(1, 16)}",
                f'endpoint = "https://{nouns[rr(n_n)]}.example.org/{verbs[rr(n_v)]}/{fn_idx}"',
                "",
            ])
            fn_idx += 1
            cur = sum(len(l) + 1 for l in lines)

    return "\n".join(lines) + "\n"


def _gen_code_tree(tree_dir: Path, target_bytes: int, n_files: int, seed: int, vocab: List[str]) -> List[Path]:
    """Generate realistic multi-language source tree with .gitignore and ignored build/*.o artifacts."""
    if tree_dir.exists():
        shutil.rmtree(tree_dir)
    tree_dir.mkdir(parents=True, exist_ok=True)

    rng = random.Random(seed)
    subdirs = [
        "src/core", "src/net", "src/parser", "src/storage",
        "src/crypto", "src/search", "src/metrics", "src/runtime",
        "tests/unit", "tests/integration", "docs", "config", "scripts", "pkg/api",
        "src/core/sub/deep",
    ]
    exts_weighted = [
        ".zig", ".zig", ".zig",
        ".rs", ".rs",
        ".c", ".c", ".h",
        ".py", ".py",
        ".ts", ".js",
        ".go",
        ".md", ".json", ".toml",
    ]

    # Write realistic .gitignore, .ignore, .rgignore, and hidden dotfile
    ignore_rules = "build/\n*.o\n*.tmp\ntarget/debug/\n__pycache__/\n"
    (tree_dir / ".gitignore").write_text(ignore_rules, encoding="utf-8")
    (tree_dir / ".ignore").write_text(ignore_rules, encoding="utf-8")
    (tree_dir / ".rgignore").write_text("*.rgskip\n", encoding="utf-8")
    (tree_dir / ".env.sample").write_text("CODE_TREE_HIDDEN_ENV=1\nreturn_mode=fast\n", encoding="utf-8")
    # Nested .gitignore + .ignore with !negation under tests/unit (matching root .gitignore + .ignore pair)
    (tree_dir / "tests" / "unit").mkdir(parents=True, exist_ok=True)
    unit_ignore = "*.tmp\n!keep_unit.tmp\n"
    (tree_dir / "tests" / "unit" / ".gitignore").write_text(unit_ignore, encoding="utf-8")
    (tree_dir / "tests" / "unit" / ".ignore").write_text(unit_ignore, encoding="utf-8")
    (tree_dir / "tests" / "unit" / "drop_unit.tmp").write_text("ignored tmp file\n", encoding="utf-8")
    (tree_dir / "tests" / "unit" / "keep_unit.tmp").write_text("negated visible tmp file\n", encoding="utf-8")

    # Create ignored binary build/*.o artifacts (~20 files)
    build_dir = tree_dir / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    n_obj = min(20, max(4, n_files // 30))
    for i in range(n_obj):
        obj_payload = b"\x7fELF\x02\x01\x01\x00" + rng.randbytes(4096) + b"\x00IGNORED_BUILD_SYMBOL\x00"
        (build_dir / f"obj_{i:03d}.o").write_bytes(obj_payload)

    per_file_avg = max(1024, target_bytes // max(1, n_files))
    created: List[Path] = []
    prefixes = lexicon.CODE_PREFIXES
    nouns = lexicon.CODE_NOUNS
    used_paths = set()

    for i in range(n_files):
        sub = subdirs[i % len(subdirs)]
        if sub == "docs":
            ext = ".md"
        elif sub == "config":
            # Use quotient so config/ genuinely alternates .json and .toml even if len(subdirs) is even
            ext = ".json" if ((i // len(subdirs)) & 1) == 0 else ".toml"
        elif sub == "scripts":
            ext = ".py"
        else:
            ext = exts_weighted[i % len(exts_weighted)]

        mod_name = f"{prefixes[(i * 7 + rng.randrange(5)) % len(prefixes)]}_{nouns[(i * 11 + rng.randrange(7)) % len(nouns)]}_{i:03d}"
        rel = f"{sub}/{mod_name}{ext}"
        while rel in used_paths:
            mod_name += "x"
            rel = f"{sub}/{mod_name}{ext}"
        used_paths.add(rel)

        # Pure-integer file size variance around per_file_avg (0.45x .. 1.60x)
        file_target = max(900, (per_file_avg * (450 + rng.randrange(1150))) // 1000)
        content = _gen_code_file_content(rng, ext, mod_name, file_target, vocab)
        p = tree_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content.encode("utf-8"))
        created.append(p)

    return created


def _gen_logs_ndjson(out_path: Path, target_bytes: int, seed: int, pool: List[str]) -> None:
    """Generate Loghub-style structured NDJSON logs with monotonic timestamps, UUIDs, and 0.5% long payloads."""
    rng = random.Random(seed)
    rr = rng.randrange
    getbits = rng.getrandbits
    services = lexicon.LOG_SERVICES
    hosts = lexicon.LOG_HOSTS
    endpoints = lexicon.LOG_ENDPOINTS
    uas = lexicon.LOG_USER_AGENTS
    levels = lexicon.LOG_LEVELS
    methods = lexicon.HTTP_METHODS
    statuses = lexicon.HTTP_STATUSES
    n_svc, n_hst, n_ep, n_ua = len(services), len(hosts), len(endpoints), len(uas)
    n_lvl, n_mth, n_st = len(levels), len(methods), len(statuses)

    lines: List[str] = []
    cur_bytes = 0
    ts_ms = 1747200000000  # 2025-05-14T05:20:00.000Z
    idx = 0

    triage_codes = (
        "PANIC", "DEADLOCK", "TIMEOUT", "OOMKilled", "ECONNRESET", "EPIPE",
        "CircuitOpen", "RateLimited", "ChecksumMismatch", "AuthDenied", "DiskFull",
        "QueueOverflow", "TLSHandshake", "ShardUnavailable", "CorruptFrame",
    )
    n_tc = len(triage_codes)

    while cur_bytes < target_bytes:
        ts_ms += rr(1, 35)
        sec = ts_ms // 1000
        ms = ts_ms % 1000
        hh = (sec // 3600) % 24
        mm = (sec // 60) % 60
        ss = sec % 60
        ts = f"2025-05-14T{hh:02d}:{mm:02d}:{ss:02d}.{ms:03d}Z"

        lvl = levels[rr(n_lvl)]
        svc = services[rr(n_svc)]
        host = hosts[rr(n_hst)]
        ep = endpoints[rr(n_ep)]
        mth = methods[rr(n_mth)]
        st = statuses[rr(n_st)]
        ip = lexicon.make_ipv6(rng) if (idx & 7) == 0 else lexicon.make_ipv4(rng)
        req_id = lexicon.make_uuid4(rng)
        trace_id = f"{getbits(64):016x}"
        lat_tenths = 4 + rr(1, 5000)
        lat_ms = f"{lat_tenths // 10}.{lat_tenths % 10}"
        msg = " ".join(pool[getbits(16)] for _ in range(rr(6, 15)))
        if (idx % 37) == 0:
            msg = f"{triage_codes[(idx // 37) % n_tc]}: {msg}"

        # ~0.5% long minified JSON payload lines (4 KiB - 48 KiB)
        if idx > 0 and (idx % 200) == 17:
            payload_target = rr(4096, 48 * 1024)
            items: List[str] = []
            plen = 0
            k = 0
            while plen < payload_target:
                item = f'{{"k{k}":"{pool[getbits(16)]}_{pool[getbits(16)]}","v":{rr(1, 999999)},"h":"{getbits(32):08x}"}}'
                items.append(item)
                plen += len(item) + 1
                k += 1
            extra = ',"payload":[' + ",".join(items) + "]"
        else:
            extra = f',"ua":"{uas[rr(n_ua)]}"' if (idx & 3) == 0 else ""

        line = (
            f'{{"ts":"{ts}","level":"{lvl}","service":"{svc}","host":"{host}",'
            f'"req_id":"{req_id}","trace_id":"{trace_id}","client_ip":"{ip}",'
            f'"method":"{mth}","path":"{ep}","status":{st},"latency_ms":{lat_ms},'
            f'"bytes":{rr(64, 131072)},"msg":"{msg}"{extra}}}'
        )
        lines.append(line)
        cur_bytes += len(line) + 1
        idx += 1

    out_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def _gen_logs_access_syslog(out_path: Path, target_bytes: int, seed: int, pool: List[str]) -> None:
    """Generate interleaved Apache/Nginx access logs, Linux syslog, and multi-line stack traces."""
    rng = random.Random(seed)
    rr = rng.randrange
    getbits = rng.getrandbits
    hosts = lexicon.LOG_HOSTS
    endpoints = lexicon.LOG_ENDPOINTS
    uas = (
        "curl/8.10.1",
        "webgrep-client/0.10.1",
        "envoy-proxy/1.31.2",
        "python-httpx/0.27.2",
        "mozilla/5.0 (x11; linux x86_64) chrome/131.0",
        "mozilla/5.0 (x11; linux x86_64) firefox/133.0",
    )
    methods = lexicon.HTTP_METHODS
    statuses = lexicon.HTTP_STATUSES
    daemons = ("sshd", "systemd", "kernel", "nginx", "webgrepd", "haproxy", "cron", "auditd")
    n_h, n_e, n_u, n_m, n_s, n_d = (
        len(hosts), len(endpoints), len(uas), len(methods), len(statuses), len(daemons)
    )

    lines: List[str] = []
    cur_bytes = 0
    sec = 0
    idx = 0
    syslog_sev_events = (
        ("WARN", "cache_miss"), ("WARN", "slow_query"), ("WARN", "backpressure"), ("WARN", "lock_wait"),
        ("ERROR", "ECONNRESET"), ("ERROR", "ECONNREFUSED"), ("ERROR", "ETIMEDOUT"), ("ERROR", "auth_fail"),
        ("ERROR", "token_expired"), ("ERROR", "tls_alert"), ("ERROR", "tx_rollback"), ("ERROR", "circuit_open"),
        ("FATAL", "OOM_KILLER"), ("FATAL", "SEGFAULT"), ("CRITICAL", "wal_corrupt"), ("CRITICAL", "raft_split"),
        ("TIMEOUT", "disk_stall"), ("TIMEOUT", "probe_failed"), ("WARN", "dropped_pkt"), ("ERROR", "pool_exhausted"),
    )
    n_sev = len(syslog_sev_events)

    while cur_bytes < target_bytes:
        sec += rr(0, 3)
        hh = (sec // 3600) % 24
        mm = (sec // 60) % 60
        ss = sec % 60
        ip = lexicon.make_ipv4(rng)
        kind = idx % 10

        if kind < 2:
            # Combined HTTP access log
            mth = methods[rr(n_m)]
            ep = endpoints[rr(n_e)] + (f"?q={pool[getbits(16)]}" if (idx & 1) == 0 else "")
            st = statuses[rr(n_s)]
            sz = rr(128, 98304)
            ua = uas[rr(n_u)]
            ref = f"https://portal.example.org/{pool[getbits(16)]}" if (idx & 3) == 0 else "-"
            line = f'{ip} - - [14/May/2025:{hh:02d}:{mm:02d}:{ss:02d} +0000] "{mth} {ep} HTTP/1.1" {st} {sz} "{ref}" "{ua}" req={getbits(48):012x}'
            lines.append(line)
            cur_bytes += len(line) + 1
        elif kind < 9:
            # Linux syslog line (mix of ISO-8601 and RFC-3164 timestamps + Zipfian English messages)
            d = daemons[rr(n_d)]
            pid = rr(100, 65000)
            host = hosts[rr(n_h)].split(".")[0]
            msg = " ".join(pool[getbits(16)] for _ in range(rr(20, 36)))
            ts_hdr = (
                f"2025-05-14T{hh:02d}:{mm:02d}:{ss:02d}Z"
                if (idx & 1) == 0
                else f"May 14 {hh:02d}:{mm:02d}:{ss:02d}"
            )
            if (idx % 19) == 0:
                line = f"{ts_hdr} {host} {d}[{pid}]: ERROR [http] req={getbits(48):012x} upstream timeout from {ip}: {msg}"
            elif (idx % 23) == 0:
                sev, ev_code = syslog_sev_events[(idx // 23) % n_sev]
                line = f"{ts_hdr} {host} {d}[{pid}]: {sev} [sys] code={ev_code} peer={ip}: {msg}"
            else:
                line = f"{ts_hdr} {host} {d}[{pid}]: info worker peer={ip} {msg}"
            lines.append(line)
            cur_bytes += len(line) + 1
        else:
            # Multi-line error stack trace (~10% of blocks -> excellent for -U queries)
            # Use quotient (idx // 10) because kind == 9 means idx is always odd.
            host = hosts[rr(n_h)].split(".")[0]
            req_hex = f"{getbits(48):012x}"
            if ((idx // 10) & 1) == 0:
                block = [
                    f"May 14 {hh:02d}:{mm:02d}:{ss:02d} {host} worker[{rr(200, 9999)}]: ERROR [http] req={req_hex} unhandled exception",
                    "Traceback (most recent call last):",
                    f'  File "/srv/app/{pool[getbits(16)]}/handler.py", line {rr(20, 420)}, in process_request',
                    f"    result = dispatcher.route({pool[getbits(16)]!r}, timeout={rr(5, 60)})",
                    f'  File "/srv/app/{pool[getbits(16)]}/codec.py", line {rr(15, 290)}, in decode_frame',
                    f'    raise RuntimeError("corrupt frame checksum={getbits(32):08x} peer={ip}")',
                    f"RuntimeError: corrupt frame checksum={getbits(32):08x} peer={ip}",
                ]
            else:
                block = [
                    f"May 14 {hh:02d}:{mm:02d}:{ss:02d} {host} jvm[{rr(1000, 40000)}]: ERROR [rpc] req={req_hex} pipeline failure",
                    f"java.io.IOException: stream reset while scanning segment {pool[getbits(16)]}_{rr(10, 999)}",
                    f"\tat org.example.search.{pool[getbits(16)].capitalize()}Reader.readChunk(Reader.java:{rr(40, 350)})",
                    f"\tat org.example.search.StreamEngine.execute(StreamEngine.java:{rr(60, 280)})",
                    f"\tat org.example.search.WorkerPool.run(WorkerPool.java:{rr(25, 190)})",
                ]
            for bl in block:
                lines.append(bl)
                cur_bytes += len(bl) + 1
        idx += 1

    out_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def _gen_multilingual_triplet(
    out_dir: Path,
    target_utf8_bytes: int,
    seed: int,
    vocab: List[str],
) -> None:
    """Generate GBK-clean multilingual UTF-8 prose + exact lossless GBK and UTF-16LE (+BOM) transcodings."""
    rng = random.Random(seed)
    rr = rng.randrange
    zh = lexicon.ZH_GBK_WORDS
    ja = lexicon.JA_GBK_WORDS
    ru = lexicon.RU_GBK_WORDS
    el = lexicon.EL_GBK_WORDS
    n_zh, n_ja, n_ru, n_el, n_en = len(zh), len(ja), len(ru), len(el), len(vocab)

    lines: List[str] = []
    cur_bytes = 0
    idx = 0

    while cur_bytes < target_utf8_bytes:
        mode = idx % 10
        if mode < 5:
            # Chinese technical prose + English terms
            k = rr(7, 22)
            parts = [zh[rr(n_zh)] for _ in range(k)]
            if (idx % 29) == 0:
                parts.insert(rr(len(parts)), "分布式检索引擎")
            if (idx % 37) == 0:
                parts.insert(rr(len(parts)), "性能优化")
            if (idx % 41) == 0:
                parts.insert(rr(len(parts)), "Sherlock")
            line = "，".join("".join(parts[j : j + rr(2, 5)]) for j in range(0, len(parts), 4))
            line = f"{line} ({vocab[rr(n_en)]}-{rr(100, 9999)})。"
        elif mode < 7:
            # Japanese technical prose
            k = rr(6, 18)
            parts = [ja[rr(n_ja)] for _ in range(k)]
            if (idx % 31) == 0:
                parts.insert(rr(len(parts)), "高速検索エンジン")
            line = "、".join(parts[:3]) + "：" + "".join(parts[3:]) + f" [{vocab[rr(n_en)]}]。"
        elif mode < 8:
            # Russian Cyrillic
            k = rr(6, 16)
            parts = [ru[rr(n_ru)] for _ in range(k)]
            line = " ".join(parts).capitalize() + f" ({vocab[rr(n_en)]}, id={rr(1000, 99999)})."
        elif mode < 9:
            # Greek + English
            k = rr(5, 14)
            parts = [el[rr(n_el)] for _ in range(k)]
            line = " ".join(parts) + " — " + " ".join(vocab[rr(n_en)] for _ in range(rr(4, 10))) + "."
        else:
            # Bilingual English + Chinese + calibrated needles ('system', 'café' GBK-encodable!)
            # Use quotient (idx // 10) because mode == 9 implies idx % 10 == 9.
            b_idx = idx // 10
            en_part = " ".join(vocab[rr(n_en)] for _ in range(rr(6, 16)))
            zh_part = "".join(zh[rr(n_zh)] for _ in range(rr(4, 10)))
            needle = " MULTILINGUAL_NEEDLE" if (b_idx % 5) == 0 else ""
            extra_tok = " system café" if (b_idx % 2) == 0 else " system"
            line = f"{en_part.capitalize()}{needle}{extra_tok}: {zh_part} ({rr(10, 9999)} ms)."

        lines.append(line)
        cur_bytes += len(line.encode("utf-8")) + 1
        idx += 1

    text = "\n".join(lines) + "\n"
    utf8_bytes = text.encode("utf-8")
    gbk_bytes = text.encode("gbk")
    utf16le_bytes = b"\xff\xfe" + text.encode("utf-16-le")

    # Assert 100% lossless round-trip across all three encodings
    assert gbk_bytes.decode("gbk") == text
    assert utf16le_bytes.decode("utf-16") == text

    (out_dir / "multilingual_utf8.txt").write_bytes(utf8_bytes)
    (out_dir / "multilingual_gbk.txt").write_bytes(gbk_bytes)
    (out_dir / "multilingual_utf16le.txt").write_bytes(utf16le_bytes)


def _gen_multilingual_full_utf8(out_path: Path, target_bytes: int, seed: int, vocab: List[str]) -> None:
    """Generate standalone full-Unicode UTF-8 prose (Korean Hangul, Arabic, Emoji/4-byte, combining marks, CJK, Cyrillic, Greek)."""
    rng = random.Random(seed)
    rr = rng.randrange
    ko = lexicon.KO_WORDS
    ar = lexicon.AR_WORDS
    zh = lexicon.ZH_WORDS
    ja = lexicon.JA_WORDS
    ru = lexicon.RU_WORDS
    el = lexicon.EL_WORDS
    emoji = lexicon.EMOJI_TOKENS
    n_ko, n_ar, n_zh, n_ja, n_ru, n_el, n_em, n_en = (
        len(ko), len(ar), len(zh), len(ja), len(ru), len(el), len(emoji), len(vocab)
    )
    fold_samples = ("Kelvin", "Kelvin", "ſearch", "straße", "STRAẞE", "İstanbul", "café", "cafe\u0301")

    lines: List[str] = []
    cur_bytes = 0
    idx = 0
    while cur_bytes < target_bytes:
        m = idx % 6
        if m == 0:
            parts = [ko[rr(n_ko)] for _ in range(rr(6, 15))]
            tag = " 검색엔진" if ((idx // 6) % 5) == 0 else ""
            line = f"{' '.join(parts)}{tag} {emoji[rr(n_em)]} [{vocab[rr(n_en)]}-{rr(100, 9999)}]."
        elif m == 1:
            parts = [ar[rr(n_ar)] for _ in range(rr(6, 14))]
            line = f"{' '.join(parts)} — {vocab[rr(n_en)]} {emoji[rr(n_em)]} ({rr(10, 999)})."
        elif m == 2:
            parts = [zh[rr(n_zh)] for _ in range(rr(6, 14))]
            line = f"{'，'.join(parts[:3])}：{''.join(parts[3:])} {emoji[rr(n_em)]} ({vocab[rr(n_en)]})."
        elif m == 3:
            parts = [ja[rr(n_ja)] for _ in range(rr(6, 14))]
            line = f"{'、'.join(parts[:3])}：{''.join(parts[3:])} {emoji[rr(n_em)]}."
        elif m == 4:
            parts = [ru[rr(n_ru)] for _ in range(rr(5, 12))] + [el[rr(n_el)] for _ in range(rr(3, 6))]
            line = f"{' '.join(parts)} ({fold_samples[rr(len(fold_samples))]}) {emoji[rr(n_em)]}."
        else:
            b = idx // 6
            en_part = " ".join(vocab[rr(n_en)] for _ in range(rr(5, 12)))
            needle = " FULL_UNICODE_NEEDLE" if (b % 7) == 0 else ""
            line = f"{en_part.capitalize()}{needle} {ko[rr(n_ko)]} {ar[rr(n_ar)]} {fold_samples[rr(len(fold_samples))]} {emoji[rr(n_em)]}."
        lines.append(line)
        cur_bytes += len(line.encode("utf-8")) + 1
        idx += 1

    out_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def _gen_adversarial_prefilter(out_path: Path, target_bytes: int, seed: int, vocab: List[str]) -> None:
    """Generate high-false-positive prefilter stress corpus + calibrated secret-scanning tokens."""
    rng = random.Random(seed)
    rr = rng.randrange
    getbits = rng.getrandbits
    n_v = len(vocab)

    alnum_up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    alnum_mix = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

    def rand_str(alphabet: str, n: int) -> str:
        na = len(alphabet)
        return "".join(alphabet[rr(na)] for _ in range(n))

    prefix_decoys = (
        "SHERLOCK_H0LMES", "SHERLOCK_HOLM3S", "SHERLOCK_FALCON", "SHERLOCK_HOUND",
        "QUARTZ_EXACT_NO", "QUARTZ_FALSE_01", "XYZZY_FAKE_99", "XYZZY_DECOY_42",
        "compile_alpha", "compile_beta", "compiler_fast", "compiled_unit",
    )
    ghosts = ("DEB", "DE8", "D6B", "FEB", "4EB", "DEA", "D6A", "F6B", "46B", "CEB", "D2B", "5EB")
    n_pd, n_gh = len(prefix_decoys), len(ghosts)

    lines: List[str] = []
    cur_bytes = 0
    idx = 0

    while cur_bytes < target_bytes:
        regime = (idx // 250) % 4  # alternating dense/ghost/hex/secret regimes
        words = [vocab[rr(n_v)] for _ in range(rr(5, 13))]

        if regime == 0:
            # High-frequency prefix false positives with sparse true hits
            d1 = prefix_decoys[rr(n_pd)]
            d2 = prefix_decoys[rr(n_pd)]
            if (idx % 67) == 0:
                true_hit = ("SHERLOCK_HOLMES", "QUARTZ_NEEDLE", "XYZZY_TARGET")[rr(3)]
                line = f"{d1} {' '.join(words)} {true_hit} {d2} id={getbits(24):06x}"
            else:
                line = f"{d1} {' '.join(words)} {d2} seq={idx:06d}"
        elif regime == 1:
            # Teddy ghost-byte collision storm + shared prefix words
            g_str = " ".join(ghosts[rr(n_gh)] for _ in range(rr(3, 7)))
            line = f"{g_str} {' '.join(words)} {prefix_decoys[rr(n_pd)]} chk={getbits(32):08x}"
        elif regime == 2:
            # Alternating hex / digits / numeric timestamps (tests Teddy digit-window penalty)
            line = (
                f"{rr(10000000, 99999999)} 0x{getbits(32):08x} {getbits(48):012x} "
                f"{' '.join(words)} {rr(1000, 9999)}-{rr(10, 99)}-{rr(10, 99)} {getbits(32):08x}"
            )
        else:
            # Synthetic secret-scanning / Snort-style token regime (100% synthetic, never real credentials!)
            r = idx % 100
            if r == 7:
                tok = "AKIA" + rand_str(alnum_up, 16)
            elif r == 19:
                tok = "glpat-" + rand_str(alnum_mix, 20)
            elif r == 23:
                tok = "ghp_" + rand_str(alnum_mix, 36)
            elif r == 41:
                tok = "sk_live_" + rand_str(alnum_mix, 24)
            elif r == 53:
                tok = "eyJhbGciOiJIUzI1NiJ9." + rand_str(alnum_mix, 28)
            elif r == 59:
                tok = f"xoxb-{rr(1000000000, 9999999999)}-{rand_str(alnum_mix, 20)}"
            elif r == 77:
                tok = "AIzaSy" + rand_str(alnum_mix, 33)
            elif r == 93:
                tok = "-----BEGIN FAKE TEST KEY-----"
            else:
                tok = f"token_decoy_{getbits(32):08x}"
            line = f"scan_event {tok} {' '.join(words)} host=node-{rr(1, 99):02d}.example.net"

        lines.append(line)
        cur_bytes += len(line) + 1
        idx += 1

    out_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def _gen_compressed_standard(
    out_dir: Path,
    prose_bytes: bytes,
    code_files: List[Path],
    code_tree_root: Path,
    prose_sub_size: int,
    bundle_limit: int,
) -> None:
    """Create real .gz/.zst/.xz/.bz2/.lz4 and .tar.gz/.zip bundles from standard corpus subsets."""
    cmp_dir = out_dir / "compressed_standard"
    if cmp_dir.exists():
        shutil.rmtree(cmp_dir)
    cmp_dir.mkdir(parents=True, exist_ok=True)

    # Exact line-aligned prefix of prose_en.txt
    cut = prose_bytes.rfind(b"\n", 0, min(len(prose_bytes), prose_sub_size))
    sub = prose_bytes[: cut + 1] if cut > 0 else prose_bytes[:prose_sub_size]

    (cmp_dir / "prose_en_sub.txt.gz").write_bytes(_run_cli(["gzip", "-n", "-6", "-c"], sub))
    # 3-member concatenated gzip for Tier 1 multi-member streaming/indexing
    s1 = len(sub) // 3
    s2 = (2 * len(sub)) // 3
    (cmp_dir / "prose_en_sub_multimember.txt.gz").write_bytes(
        _run_cli(["gzip", "-n", "-6", "-c"], sub[:s1])
        + _run_cli(["gzip", "-n", "-6", "-c"], sub[s1:s2])
        + _run_cli(["gzip", "-n", "-6", "-c"], sub[s2:])
    )
    (cmp_dir / "prose_en_sub.txt.zst").write_bytes(_run_cli(["zstd", "-q", "-3", "-c"], sub))
    (cmp_dir / "prose_en_sub.txt.xz").write_bytes(_run_cli(["xz", "-1", "-c"], sub))
    (cmp_dir / "prose_en_sub.txt.bz2").write_bytes(_run_cli(["bzip2", "-6", "-c"], sub))
    (cmp_dir / "prose_en_sub.txt.lz4").write_bytes(_run_cli(["lz4", "-q", "-1", "-c"], sub))

    # Deterministic code_bundle.tar.gz, code_bundle.tar.zst, and code_bundle.zip
    selected = sorted(code_files)[:bundle_limit]
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for p in selected:
            rel = p.relative_to(code_tree_root).as_posix()
            raw = p.read_bytes()
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            ti.mtime = FIXED_MTIME
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(raw))
    tar_raw = tar_buf.getvalue()
    (cmp_dir / "code_bundle.tar.gz").write_bytes(_run_cli(["gzip", "-n", "-6", "-c"], tar_raw))
    (cmp_dir / "code_bundle.tar.zst").write_bytes(_run_cli(["zstd", "-q", "-3", "-c"], tar_raw))

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w") as zf:
        for p in selected:
            rel = p.relative_to(code_tree_root).as_posix()
            raw = p.read_bytes()
            zi = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100644 << 16
            zf.writestr(zi, raw, compress_type=zipfile.ZIP_DEFLATED)
    (cmp_dir / "code_bundle.zip").write_bytes(zip_buf.getvalue())


def generate_tier(corpus_root: Path, tier: str, seed: int) -> None:
    if tier == "fixtures":
        t0 = time.perf_counter()
        fixtures_gen.generate_fixtures(corpus_root)
        dt = time.perf_counter() - t0
        files = [p for p in (corpus_root / "fixtures").rglob("*") if p.is_file()]
        sz = sum(p.stat().st_size for p in files)
        print(f"[generate_corpus] Tier 'fixtures': {len(files)} files, {sz / 1024:.1f} KiB in {dt:.2f}s")
        return

    if tier not in TIER_SPECS:
        raise ValueError(f"Unknown tier: {tier}")

    spec = TIER_SPECS[tier]
    out_dir = corpus_root / "generated" / tier
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    vocab, pool = lexicon.build_english_lexicon()
    tier_salt = {"smoke": 0x100, "standard": 0x200, "large": 0x300}[tier]

    prose_data = _gen_prose_en(out_dir / "prose_en.txt", spec["prose_bytes"], seed ^ tier_salt ^ 1, vocab, pool)
    code_files = _gen_code_tree(out_dir / "code_tree", spec["code_bytes"], spec["code_files"], seed ^ tier_salt ^ 2, vocab)
    _gen_logs_ndjson(out_dir / "logs_ndjson.jsonl", spec["ndjson_bytes"], seed ^ tier_salt ^ 3, pool)
    _gen_logs_access_syslog(out_dir / "logs_access_syslog.log", spec["syslog_bytes"], seed ^ tier_salt ^ 4, pool)
    _gen_multilingual_triplet(out_dir, spec["multi_bytes"], seed ^ tier_salt ^ 5, vocab)
    _gen_multilingual_full_utf8(out_dir / "multilingual_full_utf8.txt", spec["multi_full_bytes"], seed ^ tier_salt ^ 7, vocab)
    _gen_adversarial_prefilter(out_dir / "adversarial_prefilter.txt", spec["adv_bytes"], seed ^ tier_salt ^ 6, vocab)
    _gen_compressed_standard(
        out_dir,
        prose_data,
        code_files,
        out_dir / "code_tree",
        spec["comp_prose_sub_bytes"],
        spec["comp_code_bundle_limit"],
    )

    dt = time.perf_counter() - t0
    all_files = [p for p in out_dir.rglob("*") if p.is_file()]
    total_sz = sum(p.stat().st_size for p in all_files)
    print(f"[generate_corpus] Tier '{tier}': {len(all_files)} files, {total_sz / (1024 * 1024):.2f} MiB in {dt:.2f}s")


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic corpus generator for libwebgrep-corpus")
    parser.add_argument(
        "--tier",
        choices=["fixtures", "smoke", "standard", "large", "all"],
        default="standard",
        help="Corpus tier to generate ('all' generates both fixtures and standard)",
    )
    parser.add_argument("--seed", type=lambda s: int(s, 0), default=lexicon.DEFAULT_SEED, help="PRNG seed")
    parser.add_argument("--corpus-root", type=Path, default=None, help="Override corpus/ root directory")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    corpus_root = args.corpus_root or (repo_root / "corpus")

    tiers = ["fixtures", "standard"] if args.tier == "all" else [args.tier]
    for t in tiers:
        generate_tier(corpus_root, t, args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
