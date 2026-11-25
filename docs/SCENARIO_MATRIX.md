# 7-Domain Scenario Coverage Matrix (`libwebgrep v0.10.1`)

This matrix maps every engine subsystem, public Zig service API, **59-function** C11 ABI surface, and CLI capability of **`libwebgrep v0.10.1`** to concrete corpora, query categories, and executable verification suites inside `libwebgrep-corpus`.

---

## 1. Interface Boundaries Tested

`libwebgrep` deliberately maintains a strict public/private module boundary (`src/root.zig` is exported as `"libwebgrep"`; `src/internal.zig` is private). `libwebgrep-corpus` honors this boundary across three clean integration layers:

| Layer | Target / Harness | Build Step | Verified Coverage |
| :--- | :--- | :--- | :--- |
| **Zig Public Service API** | `suites/zig_conformance/` (`main.zig`, `helpers.zig`, 4 `domain_*.zig`), `suites/zig_micro/main.zig` | `zig build test`, `zig build bench-micro` | **`34` conformance tests** (`33` named + `1` decl-ref check) enforcing handle-free boundaries, `expected_counts.json` exact ground truth, all `17/17` encodings, `10/10` compression codecs, `8/8` archive formats, `22/24` reachable `DiagnosticCode`s, 8-way API equivalence, MT stress, live cancellation, and OOM fault injection; **`61` microbenchmarks** with adaptive `--min-round-ms` calibration. |
| **59-Function C11 ABI** | `suites/c_abi/cabi_suite.c` | `zig build test-cabi` | `-std=c11 -Wall -Wextra -Werror` linked against `wg.artifact("webgrep")` (`libwebgrep.a`) + `wg.path("include")` (`webgrep.h`). **`17` sections** covering **`59/59` `WEBGREP_API` functions**, all 17 encodings, all 10 compression codecs, all 8 archive formats, Seekable Zstd & Indexed Gzip (`#43`–`#52`), deep `webgrep_config_t`, negative/NULL-arg error codes, live cross-thread `pthread` cancellation, 4-thread stress, and FFI throughput. |
| **CLI Parity & Warm/Cold Benchmarks** | `suites/queries/standard_queries.json`, `suites/cli_bench/run_bench.py`, `suites/cli_bench/cache_ctl.c` | `zig build bench-cli`, `zig build test-cache-ctl` | **`83` CLI queries** (`47` benchmark + `36` parity-only `"benchmark": false`) comparing `../libwebgrep/zig-out/bin/wg-cli` vs. `/usr/bin/rg` `16.0.0` under a hard output-parity oracle, per-run exit-code verification, `mincore`/`POSIX_FADV_DONTNEED` isolation, ABBA timing, `utime_ms`/`stime_ms` rusage telemetry, and `.gitignore`/filter-aware byte accounting. |

All verification gates run together under `zig build test-all` (`verify-corpus`, `test`, `test-cabi`, `test-cache-ctl` on Linux, and `check`) and are verified under both default AVX2/LLVM and `-Dteddy=off` self-hosted `x86_64`.

---

## 2. Complete 7-Domain Coverage Matrix

### Domain 1: Single Literal (`Finder`, `memchr`, `two_way`)

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| `empty` (`""`), `byte` (`memchr` 1B), `PackedPair` (2–32B & >32B), `memchr` & `two_way` direct APIs | Length & rarity sweep (`1 B`..`512 B`); `memchr` (`find`, `findEither`, `findAny`, `findLast`, `count`, `findSepOrNul` at 16B/32B widths); `two_way.TwoWay`; custom `FindOptions.frequency`; `requiredLiteral`. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`literal`: 10 queries) |
| `TwoWay` adaptive FP fallback (`prefilter_fp_threshold`) | Repetitive prefix/suffix trap (`a^41 b`), `prefilter_fp_trap.txt`, and `adversarial_prefilter.txt` (`SHERLOCK_HOLMES` decoy trap). | `zig_conformance`, `zig_micro`, CLI (`adversarial`) |
| Case modes (`sensitive`, `-i` ASCII, `-S` smart-case, `MaskedPair` Unicode folding) | All-lower vs. mixed-case smart-case (`-S`, `-s`); Unicode Simple Case Folding (`Kelvin K`↔`k`, `long s ſ`↔`s`, `ß`/`ẞ`, 3-way Greek Sigma `Σ`/`σ`/`ς`, `ÿ`/`Ÿ`, `Œ`/`œ`, Turkish `İ`/`ı`, Cyrillic `привет`/`ПРИВЕТ`) with exact `expected_counts.json` assertions. | `zig_conformance`, `cabi_suite`, CLI (`literal`) |
| Match density, framing & span overflow (`-w` Unicode vs. ASCII, half-boundaries, `-x`, multiline, `findWatched`, `SliceIter`) | Densities `0`, `~1e-6` (`SHERLOCK_SPARSE_NEEDLE`), `~1e-4`, `~1e-2`, and `dense_matches_line.txt` (`256` spans > 32/64 inline cap); Unicode vs. ASCII `-w` + half-boundaries (`-2` vs `(-2)`); `whole_line` CRLF/empty; `Finder.findWatched` fused NUL-race check; `SliceIter` (empty/miss/multiline). | `zig_conformance`, `cabi_suite`, CLI (`literal`, `word_boundary`: 4 queries) |

---

### Domain 2: Multi-Literal OR (`Multi`)

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| 4-Tier dispatch (`ByteSet`, `RarePair`, 8-bucket Slim `Teddy`, 4-stream ILP `AhoCorasick`) | `ByteSet` (2–3 single-byte), `RarePair` (2 multi-byte), `Teddy` (16–17 patterns), `AhoCorasick` (`64`/`128`/`512`/`1024` patterns + `1025` `PatternCountExceeded`), `-i` across all 4 tiers, duplicate/overlapping/empty patterns. | `zig_conformance`, `zig_micro` (with `bytes`/`pairs`/`ac` runtime assertions), `cabi_suite`, CLI (`multi`: 5 queries) |
| Differential oracle & exact `pattern_id` tie-breaking | 4-tier brute-force differential oracle in `.earliest` and `.leftmost_first`; exact `expected_counts.json` parity on `prefilter_fp_trap.txt` + ghost-byte collision sets + 8 calibrated secret-scanning prefixes (`AKIA`..`eyJhbGci`). | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`multi`, `adversarial`) |
| ISA matrix (`-Dteddy=avx2\|ssse3\|neon\|runtime\|off`) | Verified via `zig build test`, `zig build test-cabi`, and `zig build check` under both default AVX2 LLVM and `-Dteddy=off` self-hosted `x86_64`. | `zig build test*` / `check` |
| `Mixed` smart-case, `initFromText`, Unicode folding, `multiline` & caps | Per-pattern smart-case (`Mixed`), `Multi.initFromText` (LF/CRLF/limits), Unicode case-expanded multi-literals (normal & forced-fallback `max_unicode_variants`), `multiline = true`, `PatternCountExceeded` / `PatternBytesExceeded`, CLI `-f` pattern file. | `zig_conformance`, `cabi_suite`, CLI (`multi`) |

---

### Domain 3: Linear-Time Regex & `RegexSet`

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| Prefilter, DFA & NFA tiers (`UnanchoredDfa`, `BoundedDfa`, `PrefixAnyTail`, `SetUnanchoredDfa`, `LazySetDfa`, Thompson NFA/PikeVM) | Anchors (`^`, `$`, `\A`, `\z`, `\Z`), prefixed/interior/alternation/literal-less/`PrefixAnyTail`, lazy quantifiers (`*?`/`+?`/`??`/`{1,4}?`), `max_dfa_states = 4` flush/bailout parity. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`regex`: 16 queries) |
| ReDoS worst-case $O(n)$ immunity | Classic & extended exponential-backtracking traps (`(a+)+b`, `(a\|aa)+b`, `a?^n a^n`, Cloudflare-style nested quantifier/whitespace traps) against `redos_traps.txt` & `redos_extended.txt` with exact `expected_counts.json` assertions. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`regex`) |
| Syntax, Unicode, POSIX & word boundaries | Inline flags `(?i)`/`(?-i)`/`(?m)`/`(?s)`/`(?U)`/`(?x)`/`(?-u)`, `\Q...\E`, `\xHH`/`\uHHHH`/`\u{...}`/`\a`/`\f`/`\v`, all **14 POSIX classes**, `\p{...}` & `\P{...}` (incl. Hangul/Arabic on `multilingual_full_utf8.txt`), `unicode_classes = true` vs `false`, UTS #18 Unicode 16.0 vs ASCII `\b`/`\B`. | `zig_conformance`, `cabi_suite`, CLI (`regex`, `word_boundary`) |
| `RegexSet`, multiline, captures, filters & diagnostics | `RegexSet` (`isMatch`, `find`, `matches`, 40-pattern `>32` `LazySetDfa` differential oracle vs individual `Regex`es); `-U` & `dot_all` (`multiline_blocks.txt`, Python `Traceback` & Java `IOException` in `logs_access_syslog.log`); captures `$0`..`$32` & named `(?P<k>...)`/`(?<k>...)` → `${k}` (`-o`, `-r`, `-o -r`); `-v`, `-c`, `-m`, `-A`/`-B`/`-C` (`-A` match promotion vs `max_count`, `max_context_lines` hard cap); `contains`/`excludes` (literal & regex, `filter_case_insensitive`, `filter_smart_case`), `line_filter`, `passthru`, `exists`, `files_without_match`, `stop_on_nonmatch`; **`22/24` reachable `DiagnosticCode`s** across `Regex` & `RegexSet`. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`multiline`: 4, `extract_replace`: 10) |

---

### Domain 4: Encodings, Line Framing & Binary Policy

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| All **17/17 `Encoding` modes** & `OffsetMap` (`raw_offset`) | Explicit + BOM + no-BOM + HTTP `charset` hints across all 17 modes: `auto`, `none`, `utf8` (`utf8_bom.txt`, `utf8_chunk_boundary.txt`), `gbk`, `gb18030` (`gb18030_4byte.txt`), `utf16le`/`utf16be` (BOM & no-BOM), `utf32le`/`utf32be` (BOM), `latin1`, `windows1252` (`0x80` `€` contrast vs Latin-1), `windows1251`, `shift_jis`, `euc_jp`, `big5`, `euc_kr`, `detect`. Exact `expected_counts.json` parity, `OffsetMap` `raw_offset` accuracy (slice & streaming on transcoded + compressed streams), and UTF-16 surrogate (`u16_column`/`u16_start`/`u16_end`) coordinates. | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`encoding`: 12 queries) |
| Line framing, buffer edges, `null_data` & ultra-long lines | Mixed LF/CRLF (`crlf_mixed.txt`), bare CR (`cr_only_mixed.txt`), `empty.txt`, `single_byte.txt`, `blank_lines.txt`, `buffer_edge_lines.txt` (4K/64K `±1 B`), `dense_matches_line.txt`, `null_data_records.bin` (`null_data = true` with embedded `\n`), `long_lines.txt` (`64`/`256`/`512 KiB`) verifying exact `truncated`/`window_start`/`line_len` invariants. | `zig_conformance`, `cabi_suite`, CLI (`adversarial`: 5 queries) |
| Fused NUL `BinaryPolicy` & malformed UTF-8 | Early NUL (`128 B`), `64 KiB` boundary NUL (`binary_nul_64k_edge.bin`), and late NUL (`96 KiB`) under `quit` (`Outcome.binary_quit`), `report` (`Outcome.binary_matched` + content withholding `bytes.len == 0 && spans.len == 0`), and `none` (`-a`); `malformed_utf8.bin` verifying `U+FFFD` replacement in `text` vs raw preservation in `bytes`. | `zig_conformance`, `cabi_suite`, CLI (`adversarial`) |

---

### Domain 5: Compression, Archives & Security Guards

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| All **10/10 `Compression` codecs** | Exact `decompressSlice`, `searchSourceSlice`, and streaming `searchSource` parity across `.none`, `.auto`, `.gzip`, `.zstd`, `.xz`, `.bzip2`, `.lz4`, `.zlib`, `.deflate`, `.brotli` (`sample.txt.{gz,zst,xz,bz2,lz4,zlib,deflate,br}` & `compressed_standard/`). | `zig_conformance`, `zig_micro`, `cabi_suite`, CLI (`compressed`: 5 queries) |
| Multi-member & seekable random access (`GzipIndex`, `ZstdSeekTable`) | 3-member `sample_multimember.txt.gz` (`GzipIndex` `buildFromSlice`/`buildFromReader`, serialize/deserialize round-trip, corrupt `CorruptIndex` rejection, `IndexedGzipReader` `probeLineAt`/`searchSourceRange`/`searchSourceReverseAt`); 4-frame `sample_seekable.txt.zst` (`ZstdSeekTable` parse/serde/corrupt `CorruptSeekTable`, `SeekableZstdReader` range/reverse/probe); C ABI `#43`–`#52`. | `zig_conformance`, `zig_micro`, `cabi_suite` (`[08/17]`) |
| All **8/8 `ArchiveFormat`s**, `ArchiveTree`, `searchArchive` & `searchTarStream` | `.auto`, `.tar` (`131 B` GNU `@LongLink`), `archive_pax.tar` (PAX), `.tar.{gz,zst,xz,bz2,lz4}`, `.zip` (Store+Deflate), `nested.zip` & `nested_depth3.zip` (`max_archive_depth` 0/1/3), `searchArchiveSlice`, `searchArchive` (reader), constant-memory `searchTarStream`, direct `ArchiveTree.initFrom{Slice,Reader}`, `entry_filter` pre-decompression skip. | `zig_conformance`, `zig_micro`, `cabi_suite` (`[06/17]`) |
| Security & corruption hardening | **Zip-Bombs** (`zip_bomb.{gz,zst,zip}` → `LimitHit.decompressed_bytes` / `ArchiveLimit`); **Zip-Slips** (`zip_slip.{tar,zip}`, `zip_slip_hardlink.tar` → `PathTraversal`); **Archive limits** (`many_entries.tar` `max_entries`, `max_entry_bytes`, `max_total_bytes` → `ArchiveLimit`); **corrupt/truncated** `.gz`/`.zst`/`.xz`/`.bz2`/`.lz4`/`.tar`/`.zip` → `SoftError.read_failed` / `CorruptStream` / `CorruptArchive` with zero panic or leak. | `zig_conformance`, `cabi_suite` (`[07/17]`) |

---

### Domain 6: Directory Walk, Filtering & Parallel I/O

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| Ignore, glob, file-type & walk primitives (`walk_types`, `walk_glob`, `walk_ignore`, `walk_file_id`, `walk_deque`, `Scheduler`) | All **172 built-in file types** (`-t`, `-T`, `--type-list`, custom types), nested brace globs `{a,{b,c}}` & caps, layered `.gitignore`/`.ignore`/`.rgignore` + `!negation`; dynamic temp-dir `walk_file_id` symlink-cycle guard; `walk_deque.Deque`; `Scheduler` (1T vs 4T work-stealing + cancel). | `zig_conformance`, CLI (`tree_walk`: 12 queries) |
| Virtual tree search (`searchTree`) & `TreeConfig` | Exact `expected_counts.json` assertions on `walk_tree/` (`13` visible / `7` ignored / `6` dotfiles) and `walk_tree_extended/` (`9` visible / `4` ignored / `4` hidden): `globs`, `iglobs`, `types`, `types_not`, `custom_types`, `ignore_texts`, `max_depth`, `max_entries`, `max_filesize`, `files = true`, `skip_git`, `hidden`, `max_concurrency = 4`. | `zig_conformance`, CLI (`tree_walk`) |
| Intra-source parallelism & CLI I/O matrix | Exact serial parity for `searchSourceSliceParallel`, `searchSourceParallelAt`, `countSliceParallel`, `countParallelAt`, `searchSliceParallel`, and `searchParallelAt` across `Finder`/`Multi`/`Regex` (+ `max_count`/`max_results`/`cancel`/`max_inflight`/`max_buffered_bytes`); CLI `code_tree/` & single-file `1T` vs `8T`, `--mmap` vs `--no-mmap`, `--sort`/`--sortr path`, `--files`, `-l`, `-T`, `-g`/`-g !`, `--no-ignore`, **warm (`mincore`) vs cold (`POSIX_FADV_DONTNEED`)**. | `zig_conformance`, `zig_micro`, CLI (`tree_walk`) |

---

### Domain 7: Service / Embedded Engine APIs, Budgets & 59-Function C11 ABI

| Engine Path / Feature | Corpus & Query Scenarios | Verification Suites |
| :--- | :--- | :--- |
| 8-way API equivalence & streaming chunk-boundary invariance | `assertEightWayEquivalence` (`searchSourceSlice`, `searchSource(ChunkedReader)`, `searchSourceRange`, `searchSourceReverseSlice`, `searchSourceSliceParallel`, `openSourcePull`, `openReaderPull`, `Flow.pause`+`resumeSourceSlice`) across `Finder`/`Multi`/`Regex`; 1B/7B/17B chunk invariance on `utf8_chunk_boundary.txt`, GBK, UTF-16LE, `.gz`, `.zst`, context (`-B 2 -A 2`), and multiline (`-U`). | `zig_conformance`, `cabi_suite` |
| Flow control, pagination, ranges, reverse, probe & pull | `Flow.pause` + `resumeSourceSlice`/`resumeSource`, `Flow.skipTo` + `seek_input`/`read_at`/`stream_offset`/`initial_line_number`, `Flow.stop` summary omission; `ByteRange` + `range_align_lines` + `LineNumberMode`; `searchReverse*` newest-first parity & pagination; `probeLineSlice`/`probeLineAt`/`probeLineAtBuf` zero-alloc partition invariant (`start <= off < raw_end`) + `truncated_left`/`truncated_right`; `SourcePull`/`ReaderPull`/`SliceIter`. | `zig_conformance`, `zig_micro`, `cabi_suite` (`[09/17]`–`[11/17]`) |
| `NgramBloom`, `Scratch`, polymorphism, MT stress & OOM audit | `NgramBloom` chunk-bridging, `merge`, `IncompatibleConfig`, `initBorrowed`, CRC32 serialize/deserialize & corruption rejection, **zero-false-negative invariant** across `Finder`/`Multi`/`Regex`/`RegexSet` + Unicode folding; `Scratch` 0-alloc steady state; `AnyMatcher`/`AnyEventSink`/`AnySink`/`anyVtable` + legacy entry points; 4-thread shared-matcher stress + live cross-thread `CancelToken`; exhaustive OOM fault injection (`std.testing.checkAllAllocationFailures` + `FailingAllocator`). | `zig_conformance`, `zig_micro`, `cabi_suite` (`[11/17]`, `[15/17]`–`[17/17]`) |
| Live streams, progress, multi-tenant budgets & soft errors | `live` stream + `LiveMockReader` + `StepClock` (`idle_timeout_ns` → `heartbeat`, `live_closed`), `progress_interval` monotonicity, `max_source_bytes`/`max_request_bytes`/`max_results`/`max_output_bytes`/`max_decode_bytes`/`time_budget_ns`/`cancel`/`close_input`, fatal `BudgetExceeded`/`BufferLimit`/`DecodeLimit`/`ContextLinesExceeded`, and `SoftError.read_failed` (zero server-path leakage). | `zig_conformance`, `cabi_suite` (`[13/17]`–`[15/17]`) |
| **59/59 C11 ABI Functions (`include/webgrep.h`)** | Strict `-std=c11 -Wall -Wextra -Werror` harness (`17` sections) verifying version/defaults (`#1`–`5`), matchers (`#6`–`10`), scratch (`#11`–`12`), find/set/slice/reader/archive (`#13`–`17`, `#34`), probe/reverse (`#18`–`20`, `#27`–`29`), cancel (`#21`–`24`), captures & named groups (`#25`–`26`), pull iterators (`#30`–`33`), Bloom (`#35`–`42`), **Seekable Zstd & Indexed Gzip (`#43`–`52`)**, flow/resume (`#53`–`59`), negative/NULL-arg error matrix, live `pthread` cancel, 4-thread stress, and `volatile`-guarded FFI throughput check. | `suites/c_abi/cabi_suite.c` (`zig build test-cabi`) |

---

## 3. Known Upstream Behavioral Notes (`libwebgrep v0.10.1`)

During read-only conformance and CLI parity expansion against `../libwebgrep` (`v0.10.1`), three verified upstream behaviors were observed and documented here without modifying `../libwebgrep`:

1. **`detectEncoding()` UTF-8 multi-byte boundary split (`src/codec/encoding.zig`)**:
   - `Decoder.pullUndecided` buffers a 1,024-byte probe (`tmp: [1024]u8`) and calls `detectEncoding(pending[0..1024])` (slice search probes 8,192 bytes). `detectEncoding` validates `validUtf8(head)` without trimming 1–3 trailing incomplete UTF-8 lead/continuation bytes at the truncated probe boundary.
   - **Observed effect**: Streaming `corpus/fixtures/encodings/utf8_multilingual.txt` (`1,969 B` valid UTF-8, where byte `1023` is `0xCF`, the lead byte of `'σ'` = `0xCF 0x83`) with `.encoding = .detect` misclassifies the stream as a legacy encoding (returning `0` matches for `"中文检索测试"`), whereas `searchSourceSlice` (`1,969 < 8,192`) returns all `3` matches. The same misclassification occurs on slice search for any valid UTF-8 input `> 8,192 B` split mid-codepoint at byte `8192`.
2. **Multi-member gzip truncation in `wg-cli -z`**:
   - Running `wg-cli -z` on concatenated multi-member `.gz` files decodes only member 1 (e.g., `COMPRESS_NEEDLE_ALPHA` on `corpus/fixtures/compressed/sample_multimember.txt.gz` returns `2` hits vs. `rg -z`'s `5`; `Sherlock` on `prose_en_sub_multimember.txt.gz` returns `222` vs. `626`), whereas `GzipIndex` + `IndexedGzipReader` decodes all concatenated members completely and matches uncompressed ground truth identically.
3. **`wg-cli -l` binary-quit timing vs. `rg -l` (and `-r` named-capture syntax)**:
   - On `corpus/fixtures/walk_tree_extended/visible_binary.bin` (which contains a match on line 1 followed by a NUL byte on line 2 at offset 16, within the same initial read buffer), `wg-cli -l` reports the file as matching immediately upon hitting line 1, whereas `rg -l` inspects the read buffer for NUL and skips reporting the file.
   - Additionally, `wg-cli -r` requires braced `${name}` syntax for named capture expansion (unlike `rg`, which also expands bare `$name`).
