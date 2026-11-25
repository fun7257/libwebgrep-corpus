# 7-Domain Scenario Coverage Matrix (`libwebgrep v0.10.1`)

This matrix maps every engine subsystem, public Zig service API, 59-function C11 ABI surface, and CLI capability of **`libwebgrep v0.10.1`** to concrete corpora, query categories, and executable verification suites inside `libwebgrep-corpus`.

---

## 1. Interface Boundaries Tested

`libwebgrep` deliberately maintains a strict public/private module boundary (`src/root.zig` is exported as `"libwebgrep"`; `src/internal.zig` is private). `libwebgrep-corpus` honors this boundary across three clean integration layers:

| Layer | Target / Harness | Build Step | Scope |
| :--- | :--- | :--- | :--- |
| **Zig Public Service API** | `suites/zig_conformance/main.zig`, `suites/zig_micro/main.zig` | `zig build test`, `zig build bench-micro` | `@import("libwebgrep")`: matchers, streaming/slice/range/reverse/parallel search, `ArchiveTree`, `searchTarStream`, `walk_*`, `NgramBloom`, `ZstdSeekTable`/`GzipIndex`, `Scratch`, `AnyMatcher`, multi-tenant budgets. |
| **59-Function C11 ABI** | `suites/c_abi/cabi_suite.c` | `zig build test-cabi` | `-std=c11 -Wall -Wextra -Werror` linked against `wg.artifact("webgrep")` (`libwebgrep.a`) + `wg.path("include")` (`webgrep.h`). Validates all C ABI domains + FFI throughput overhead. |
| **CLI Parity & Warm/Cold Benchmarks** | `suites/queries/standard_queries.json`, `suites/cli_bench/run_bench.py`, `suites/cli_bench/cache_ctl.c` | `zig build bench-cli` | End-to-end filesystem CLI (`../libwebgrep/zig-out/bin/wg-cli` vs. `/usr/bin/rg` `16.0.0`) with hard output-parity oracle, `mincore`/`POSIX_FADV_DONTNEED` isolation, and ABBA timing. |

---

## 2. Complete 7-Domain Coverage Matrix

### Domain 1: Single Literal (`Finder`)

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| `empty` (`""`), `byte` (`memchr` 1B), `PackedPair` (2–32B & >32B) | Length & rarity sweep: 1B rare (`~`/`Q`), 1B frequent (`e`/` `), 2–3B short, 8–24B medium, 64–512B long. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`literal`) |
| `TwoWay` adaptive FP fallback (`prefilter_fp_threshold`) | Repetitive prefix/suffix trap (`aaaa...aaab`) and `prefilter_fp_trap.txt` / `adversarial_prefilter.txt`. | `zig_conformance`, `zig_micro`, CLI (`adversarial`) |
| Case modes (`sensitive`, `-i` ASCII, `-S` smart-case, `MaskedPair` Unicode folding) | All-lower vs. mixed-case smart-case; Unicode Simple Case Folding (`Kelvin K`↔`k`, `long s ſ`↔`s`, `ß`/`ẞ`, `İ`/`ı`, Greek `δ`/`Δ`, Cyrillic `привет`/`ПРИВЕТ`). | `zig_conformance`, `cabi_suite`, CLI (`literal`) |
| Match density & framing (`-w` Unicode vs. ASCII, `-x`, multiline literal, `earliest` vs. `leftmost_first`, fused NUL `findWatched`) | Densities: `0` (miss), `1e-6` (rare), `1e-4` (moderate), `1e-2`–`1e-1` (dense); explicit separation of `whole_word_unicode = true` (`-w`) vs. `false` (`-w --no-unicode`). | `zig_conformance`, `cabi_suite`, CLI (`literal`, `word_boundary`) |

---

### Domain 2: Multi-Literal OR (`Multi`)

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| 4-Tier dispatch (`ByteSet`, `RarePair`, 8-bucket Slim `Teddy`, 4-stream ILP `AhoCorasick`) | 2–16 single-byte (`ByteSet`), 2–8 rare-pair (`RarePair`), 2/8/16/32 patterns (`Teddy`), 33/64/128/500/1024+ patterns (`AhoCorasick`). Assert exact `pattern_id` attribution and tie-breaking (smaller ID wins on overlapping matches). | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`multi`) |
| ISA matrix (`-Dteddy=avx2\|ssse3\|neon\|runtime\|off`) | Verify `zig build test` under both default AVX2 LLVM and baseline `-Dteddy=off` self-hosted `x86_64`. | `zig build test` (`-Dteddy=avx2`, `-Dteddy=runtime`, `-Dteddy=off`) |
| Adversarial multi-pattern traps | Teddy intra-bucket nibble cross-product ghost-byte storm (`prefilter_fp_trap.txt`), shared-prefix/suffix collisions (`foo`, `foobar`, `foobaz`), secret-scanning rule sets (`AKIA...`, `ghp_...`, `sk_live_...`). | `zig_conformance`, `zig_micro`, CLI (`multi`, `adversarial`) |
| `Mixed` per-pattern smart-case & limits | Per-pattern smart-case disagreement (`Multi` in Zig/C ABI), Unicode case-expanded multi-literals, `initFromText`, pattern count & byte caps (`PatternCountExceeded` / `PatternBytesExceeded`). | `zig_conformance`, `cabi_suite` |

---

### Domain 3: Linear-Time Regex & `RegexSet`

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| Prefilter & DFA tiers (`UnanchoredDfa`, `BoundedDfa`, `PrefixAnyTail`, `SetUnanchoredDfa`, `LazySetDfa`, Thompson NFA/PikeVM) | Anchored (`^`, `$`, `\A`, `\z`, `\Z`), prefix-literal (`ERROR \[http\] req=[0-9a-f]{12}`), interior-literal, top-level alternation (`FATAL\|PANIC\|DEADLOCK`), `PrefixAnyTail` (`<lit>.{m,n}<lit>`), literal-less ASCII (`[a-z]{4,8}\s+[0-9]{4}`) & Unicode (`\p{L}{4,8}`), high-state-count DFA flush/bailout. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`regex`) |
| ReDoS worst-case $O(n)$ immunity | `(a+)+b`, `(a\|aa)+b`, `a?{30}a{30}`, Cloudflare-style nested quantifier/whitespace traps against `redos_traps.txt` — assert strict linear-time millisecond completion. | `zig_conformance`, `cabi_suite`, CLI (`regex`) |
| Unicode, POSIX & word boundaries | `\p{L/Lu/Ll/N/Nd/P/S/Sc/Z/ASCII/Han/Hiragana/Katakana/Greek/Cyrillic/Latin}` & `\P{...}`, 14 POSIX classes, inline flags `(?imsUux)`/`(?-u)`, `\Q...\E`, UTS #18 Unicode 16.0 vs. ASCII `\b`/`\B`/`-w` (`café`, `naïve`, `中文词边界`). | `zig_conformance`, `cabi_suite`, CLI (`regex`, `word_boundary`) |
| `RegexSet`, multiline, captures, context & filters | `RegexSet` simultaneous matching (`isMatch`, `find`, `matches` ascending IDs); `-U` cross-line + `--multiline-dotall` (`multiline_blocks.txt`, `logs_access_syslog.log`); captures `$0`..`$32` & named `(?P<k>...)`/`(?<k>...)` → `${k}` replacement (`-o`, `-r`); `-v`, `-c`, `-m`, `-A/-B/-C` + `context_break` + `passthru`; chained `contains`/`excludes`/`line_filter`; `CompileDiagnostic` line/col/offset accuracy. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`multiline`, `extract_replace`) |

---

### Domain 4: Encodings, Line Framing & Binary Policy

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| 17 `Encoding` modes & `OffsetMap` | UTF-8, SIMD GBK (Variant H), GB18030, SIMD UTF-16LE, UTF-16BE, UTF-32LE/BE, Latin-1, Windows-1252, Windows-1251, Shift-JIS, EUC-JP, Big5, EUC-KR, `auto` BOM, `detect`, `none`, WHATWG/HTTP `charset` hints. Assert **identical match counts** across `utf8`/`gbk`/`utf16le` fixtures and exact `raw_offset` + UTF-16 surrogate (`u16_column`/`u16_start`/`u16_end`) coordinates. | `zig_conformance`, `cabi_suite`, CLI (`encoding`) |
| Line framing & ultra-long lines (`long_line.zig`) | Mixed LF/CRLF (`crlf_mixed.txt`), missing trailing `\n`, `empty.txt`, `single_byte.txt`, `null_data` (`\0`-delimited records), ultra-long lines (`64 KiB`, `256 KiB`, `512 KiB` in `long_lines.txt`, plus `4–64 KiB` JSON lines in `logs_ndjson.jsonl`) verifying `truncated`/`window_start`/`line_len`. | `zig_conformance`, `cabi_suite`, CLI (`adversarial`) |
| Fused NUL `BinaryPolicy` & malformed UTF-8 | Early NUL (`offset 128`, `binary_early_nul.bin`) and late NUL (`offset 96 KiB`, past 64 KiB read buffer, `binary_late_nul.bin`) under `quit`, `report`/`suppress`, and `none` (`-a`); `malformed_utf8.bin` verifying `U+FFFD` replacement in `text` vs. raw byte preservation in `bytes`. | `zig_conformance`, `cabi_suite`, CLI (`adversarial`) |

---

### Domain 5: Compression, Archives & Security Guards

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| Streaming single-file decompression (10 `Compression` codecs) | `sample.txt.{gz,zst,xz,bz2,lz4}` + raw zlib/deflate/brotli + `auto` magic sniffing; standard compressed subsets (`compressed_standard/`). Exact match parity against uncompressed `sample.txt`. | `zig_conformance`, `cabi_suite`, CLI (`compressed`) |
| Multi-member & seekable random access (`GzipIndex`, `ZstdSeekTable`) | 3-member `sample_multimember.txt.gz` (`GzipIndex` build/serialize/deserialize/`IndexedGzipReader` $O(\log C)$ `probeLineAt`/`searchSourceRange`/`searchSourceReverseAt`); Seekable Zstd (`ZstdSeekTable` parse/`SeekableZstdReader` $O(\log F)$). | `zig_conformance`, `cabi_suite` |
| In-memory & streaming archives (8 `ArchiveFormat`s) | `archive.tar` (`>110`-byte GNU `@LongLink`/PAX path), `archive.tar.{gz,zst,xz}`, `archive.zip` (Store + Deflate), `nested.zip` (inner `.tar.gz`, `max_archive_depth`), constant-memory `searchTarStream`, `ArchiveOptions.entry_filter` pre-decompression skip. | `zig_conformance`, `cabi_suite` |
| Security & corruption hardening | **Zip-Bomb** (`zip_bomb.gz`, `>500:1` ratio → stopped immediately with `LimitHit.decompressed_bytes` / `ArchiveLimit`); **Zip-Slip** (`zip_slip.tar`, `zip_slip.zip` with `../`, `/abs`, `a\..\b`, symlinks → `PathTraversal` / safe skip); corrupt truncated `.gz`/`.zst` → `SoftError.read_failed` with zero panic or memory leak. | `zig_conformance`, `cabi_suite` |

---

### Domain 6: Directory Walk, Filtering & Parallel I/O

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| Ignore, glob & file-type building blocks (`walk_ignore`, `walk_glob`, `walk_types`, `walk_file_id`) | `walk_tree/` and `code_tree/` with layered `.gitignore`/`.ignore`/`.rgignore`, nested `!negation`, compound extensions (`*.gen.c`, `*.local.log`), dotfiles (`--hidden`), nested brace globs `{a,{b,c}}`, all **172 built-in file types** (`-t zig`, `-t py`, `--type-list`), runtime temp symlink cycles terminating safely via `dev/ino` guard. | `zig_conformance`, CLI (`tree_walk`) |
| Tree search, `Scheduler`, windowed `mmap` & intra-source parallelism | In-memory `searchTree` mirroring `walk_tree/`; intra-source `searchSliceParallel` & `countSliceParallel` parity + multi-core speedup vs. serial; CLI `code_tree/` & large single files across `1T` vs. `8T`, `--mmap` vs. `--no-mmap`, `--sort path`, `--files`, **warm (`mincore`) vs. cold (`POSIX_FADV_DONTNEED`)**. | `zig_conformance`, `zig_micro`, CLI (`tree_walk`) |

---

### Domain 7: Service / Embedded Engine APIs, Budgets & 59-Function C ABI

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| Streaming chunk-boundary invariance | Feed UTF-8, CRLF, GBK, UTF-16LE, Gzip, and Zstd payloads through adversarial chunk sizes (`1 B`, `7 B`, `17 B`, `64 B`, `4 KiB`, `64 KiB`) — assert byte-identical events vs. slice search. | `zig_conformance`, `cabi_suite` |
| Flow control, pagination, ranges, reverse & probe | `Flow.pause` + `resumeSourceSlice`/`resumeSource` (`webgrep_search_slice_flow` + `webgrep_resume_state_*`); `Flow.skipTo(offset)`; `ByteRange` + `range_align_lines` + `LineNumberMode`; `searchReverseSlice`/`searchReverseAt` newest-first parity; `probeLineSlice`/`probeLineAt` partition invariant (`start <= off < raw_end`) + `truncated_left/right`; `SourcePull`/`ReaderPull`/`SliceIter`. | `zig_conformance`, `cabi_suite` |
| `NgramBloom`, `Scratch` pool & runtime polymorphism | `NgramBloom` chunk-bridging indexing, `merge`, CRC32 `serialize`/`deserialize`, and **zero-false-negative invariant** across `Finder`/`Multi`/`Regex`/`RegexSet` + Unicode folding; `Scratch` pool zero-alloc steady-state benchmark; `AnyMatcher` / `AnyEventSink` overhead benchmark. | `zig_conformance`, `zig_micro`, `cabi_suite` |
| Multi-tenant budgets, cancellation & soft errors | `max_source_bytes`, `max_request_bytes`, `max_results`, `max_output_bytes`, `max_decode_bytes`, deterministic `clock` hook for `time_budget_ns` (`LimitHit.deadline`), cross-thread atomic `CancelToken` (`LimitHit.cancelled`), injected reader failure (`SoftError.read_failed` with zero server-path leakage). | `zig_conformance`, `cabi_suite` |
| **59-Function C11 ABI (`include/webgrep.h`)** | Strict `-std=c11 -Wall -Wextra -Werror` harness exercising version/defaults (`#1–5`), matchers (`#6–10`), scratch (`#11–12`), find/set/slice/reader/archive (`#13–17, #34`), probe/reverse (`#18–20, #27–29`), cancel (`#21–24`), captures & named groups (`#25–26`), pull iterators (`#30–33`), Bloom (`#35–42`), seekable Zstd/Gzip (`#43–52`), and flow/resume (`#53–59`), plus `volatile`-guarded FFI throughput check. | `suites/c_abi/cabi_suite.c` (`zig build test-cabi`) |
