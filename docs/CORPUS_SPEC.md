# Corpus Specification & Automated Data-Quality Gates

This document specifies the 4-tier corpus architecture (`GENERATOR_VERSION = 1.1.0`), statistical realism requirements, deterministic generation contracts, and automated quality gates enforced by `gen/verify_corpus.py`.

---

## 1. Why Naive Synthetic Corpora Fail

Many ad-hoc grep and regex benchmarks rely on naively generated inputs that produce misleading throughput numbers and fail to exercise critical engine paths:

1. **Uniform Line Lengths**: Fixed-width generated lines train `memchr('\n')` loop branch predictors artificially and never exercise long-line sliding-window compaction (`src/search/long_line.zig`). Natural text and logs follow skewed, heavy-tailed (log-normal + outlier) line-length distributions.
2. **Degenerate Shannon Entropy**:
   - *Too high ($H_1 \approx 8.0$ bits/byte, uniform random)*: Flattens byte frequencies to $1/256$, breaking rare-byte frequency tables (`PackedPair`, `RarePair`, `Teddy`), inducing ~50% vector-mask branch misprediction, and constantly faulting UTF-8 validation.
   - *Too low ($H_1 < 2.5$ bits/byte, copy-pasted templates)*: Inflates `zstd`/`gzip` compression ratios to an unrealistic 15x–100x, lets hardware stride prefetchers lock onto fixed offsets, and turns decompression benchmarks into `memset`-like workloads.
3. **Uniform Match Spacing (No Burstiness)**: Real documents cluster identifiers, errors, and keywords by section or request burst. Uniform spacing hides `@ctz` bitmask extraction stalls and cache-line contention during bursty match verification.
4. **Missing Zipfian Skew**: Natural language and source code obey Zipf's law ($f(r) \propto r^{-\alpha}$, $\alpha \approx 1.0$) and Heaps' law vocabulary growth. Without realistic character and token frequency skew, prefilter selectivity and dynamic prefilter deactivation behave unrealistically.
5. **ASCII-Only Bias**: Omitting multi-byte UTF-8 (2/3/4-byte sequences, CJK, Korean Hangul, Arabic, Cyrillic, Greek, Emoji, combining marks) and legacy encodings (GBK, GB18030, UTF-16LE/BE, UTF-32LE/BE, Shift-JIS, EUC-JP, Big5, EUC-KR, Latin-1, Windows-1252, Windows-1251) leaves Unicode UTS #18 word boundaries, `\p{...}` property tables, surrogate UTF-16 span offsets, and SIMD transcoders untested.

### Hybrid Real + High-Fidelity Deterministic Strategy
`libwebgrep-corpus` combines:
- **Deterministic seeded generators** (`gen/lexicon.py`, `gen/fixtures_gen.py`, `gen/generate_corpus.py`, `GENERATOR_VERSION = "1.1.0"`) using fixed PRNG seeds, large Zipfian lexicons (~4,000+ words), Markov/clause grammars, log-normal line lengths with heavy-tail outliers, calibrated match densities, and controlled prefilter false-positive overlays—guaranteeing **100% offline reproducibility** and **zero copyright/PII exposure**.
- **Optional real-world public corpora** (`scripts/fetch_real_corpora.py`, with `--pin-status` offline inspection) from open-licensed sources (Project Gutenberg, IETF RFCs, Unicode 16.0 UCD, plus recipes for OPUS OpenSubtitles, Pizza&Chili, Linux kernel, and Loghub-2.0) for Tier 3 ecological validation.

---

## 2. Four-Tier Corpus Taxonomy

| Tier | Footprint | Storage / Build | Location | Primary Role |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0: Golden Edge & Security Fixtures** | **`114` files, `1.81 MiB`** | Git-tracked, deterministic (`gen/fixtures_gen.py`, `v1.1.0`) | `corpus/fixtures/` | Unit conformance, all 17 encodings, all 10 compression codecs & 8 archive formats, boundary/long-line/`null_data` edge cases, ReDoS/Zip-Bomb/Zip-Slip/corrupt security guards, exact ground-truth parity (`expected_counts.json`). |
| **Tier 1: Fast CI / Dev Standard** (`standard`, plus `smoke` ~4 MiB) | **`645` files, `97.84 MiB`** (`standard`) | Deterministic local generator (`<15s`, `zig build gen-corpus`) | `corpus/generated/standard/` | Primary PR regression gate, full 83-query CLI parity vs. `rg 16.0.0`, 61 in-process microbenchmarks, SIMD/multi-pattern profiling. |
| **Tier 2: Large Benchmark** (`large`) | `~512 MiB – 1 GiB` | Deterministic local generator (`zig build gen-corpus -Dtier=large`) | `corpus/generated/large/` | Exceeds L3 cache (`16 MiB`) by >30x; measures DRAM bandwidth, 8 MiB windowed `--mmap` vs. `preadv`, multi-thread scaling, and large-tree traversal. |
| **Tier 3: Scale / Cold-Cache (Optional)** | `2–13+ GiB` | Opt-in external fetcher / manual recipe (`scripts/fetch_real_corpora.py`, never committed) | `corpus/external/` | Publication-grade ecological validity and cold-NVMe I/O scaling (Gutenberg, IETF RFCs, UCD, OpenSubtitles, Pizza&Chili, Linux kernel, Loghub). |

---

## 3. Tier 0 Inventory (`corpus/fixtures/` — 114 files, 1.81 MiB)

All Tier 0 fixtures are deterministic, small, checked into git, and accompanied by `corpus/fixtures/expected_counts.json` (actively validated by both `gen/verify_corpus.py` and the Zig/C conformance suites). The 59 original `v1.0.0` fixtures are preserved bit-for-bit alongside 54 additive `v1.1.0` fixtures generated from an isolated `FIXTURE_EXT_SEED` (plus `expected_counts.json` = `114` files total):

| Directory | Files (Count) | Purpose & Invariants |
| :--- | :--- | :--- |
| `encodings/` | **(19)** `utf8_multilingual.txt`, `utf8_bom.txt`, `utf8_chunk_boundary.txt`, `gbk_sample.txt`, `gb18030_4byte.txt`, `utf16le_bom.txt`, `utf16le_nobom.txt`, `utf16be_bom.txt`, `utf16be_nobom.txt`, `utf32le_bom.txt`, `utf32be_bom.txt`, `latin1_sample.txt`, `windows1252.txt`, `windows1251.txt`, `shift_jis.txt`, `euc_jp.txt`, `big5.txt`, `euc_kr.txt`, `malformed_utf8.bin` | Complete **17-encoding** coverage: UTF-8 BOM & >72 KiB chunk-boundary UTF-8 (`utf8_chunk_boundary.txt`); Unicode simple case-folding traps (`K`, `ſ`, `ß`/`ẞ`, `Σ`/`σ`/`ς`, `İ`/`ı`); UTS #18 word-boundary traps (`café`, `naïve`, `中文词边界`, `foo_bar`); exact matched-line parity across GBK, UTF-16LE/BE (BOM & no-BOM), and UTF-32LE/BE (BOM); 4-byte GB18030 (`𠀀`/`🔍`); Windows-1252 (`0x80` `€` vs Latin-1); Cyrillic CP1251; Shift-JIS, EUC-JP, Big5, EUC-KR; malformed UTF-8 (`injected_invalid_sequences: 12`, `invalid_byte_positions: 25`). |
| `boundaries/` | **(12)** `crlf_mixed.txt`, `cr_only_mixed.txt`, `empty.txt`, `single_byte.txt`, `blank_lines.txt`, `long_lines.txt`, `buffer_edge_lines.txt`, `dense_matches_line.txt`, `null_data_records.bin`, `binary_early_nul.bin`, `binary_late_nul.bin`, `binary_nul_64k_edge.bin` | Mixed `\r\n`/`\n` without trailing newline; bare `\r` mixed lines; 0B, 1B, and blank-only files; ultra-long lines (`64 KiB`, `256 KiB`, `512 KiB`) with start/mid/end needles; 4 KiB / 64 KiB `±1 B` buffer-edge lines; single line with `256` dense spans (`>32`/`>64` inline span cap); `\0`-delimited `null_data` records with embedded `\n`; NUL bytes at offset `128`, `64 KiB` edge, and `96 KiB`. |
| `adversarial/` | **(4)** `redos_traps.txt`, `redos_extended.txt`, `prefilter_fp_trap.txt`, `multiline_blocks.txt` | Classic and extended exponential-backtracking ReDoS traps (`a?^n a^n`, `(a+)+b`, nested quantifiers, Cloudflare-style whitespace/tag traps); high-frequency prefix & Teddy ghost-byte collision lines; cross-line C/Zig/Rust structs, Python tracebacks, and Java stack traces for `-U`. |
| `compressed/` | **(21)** `sample.txt`, `sample.txt.{gz,zst,xz,bz2,lz4,zlib,deflate,br}`, `sample_multimember.txt.gz`, `sample_seekable.txt.zst`, `archive.tar`, `archive_pax.tar`, `archive.tar.{gz,zst,xz,bz2,lz4}`, `archive.zip`, `nested.zip`, `nested_depth3.zip` | All **10 compression codecs** & **8 archive formats** derived from high-entropy realistic `sample.txt` (`14,865 B`); 3-member concatenated `.gz` for `GzipIndex`; 4-frame Seekable Zstd (`sample_seekable.txt.zst`, skippable seek-table footer); `>110 B` GNU `@LongLink` & POSIX PAX (`archive_pax.tar`) paths; Store+Deflate ZIP; nested `.zip` (`depth 1` and `depth 3`). |
| `security/` | **(14)** `zip_bomb.{gz,zst,zip}`, `zip_slip.{tar,zip}`, `zip_slip_hardlink.tar`, `many_entries.tar`, `corrupt_truncated.{gz,zst,xz,bz2,lz4,tar,zip}` | Zip-Bombs across `.gz`, `.zst`, and `.zip` triggering `LimitHit.decompressed_bytes` / `ArchiveLimit`; Zip-Slip traversal (`../`, `/abs`, `a\..\b`, symlink, and hardlink targets) triggering `PathTraversal`; `many_entries.tar` (250 files) enforcing `max_entries` (`ArchiveLimit`); corrupt/truncated streams and containers across all 7 formats verifying clean soft/archive errors with zero panic or leak. |
| `walk_tree/` | **(26)** Original multi-language mini repo (`13` visible default, `7` ignored, `6` dotfiles) | Preserved untouched from `v1.0.0`: layered `.gitignore`/`.ignore`/`.rgignore`, `sub/.gitignore` `!negation`, compound extensions (`foo.gen.c`, `app.local.log`), dotfiles (`.env.example`, `.hidden_note`), representative built-in `walk_types` files. |
| `walk_tree_extended/` | **(17)** Sibling walk edge-case tree (`9` visible default, `4` ignored, `4` hidden) | Deep nesting (`deep/a/b/c/d/leaf.txt`), hidden directory (`.hidden_dir/inside_hidden.txt`), anchored `/root_only_ignored.txt` vs `nested/root_only_ignored.txt`, `.ignore` override (`unignored_by_dotignore.override_test`), spaces (`dir with spaces/file name.txt`), Unicode filename (`unicode_文件.txt`), `empty_visible.txt`, `big_visible.txt`, and `visible_binary.bin`. Dynamic symlink cycles are created only in temp directories during tests. |
| *(root)* | **(1)** `expected_counts.json` | Machine-readable ground-truth counts, line lengths, NUL offsets, and visible/ignored tree inventories verified by `verify_corpus.py`, `zig_conformance`, and `cabi_suite`. |

---

## 4. Tier 1 & Tier 2 Composition (`corpus/generated/<tier>/`)

For `--tier standard` (**`645` files, `97.84 MiB`**; `--tier smoke` scales down to ~4 MiB; `--tier large` scales up to ~512 MiB):

| Artifact | Size (`standard`) | Structure & Content | Realism Targets |
| :--- | ---: | :--- | :--- |
| `prose_en.txt` | `16.00 MiB` | Natural English dialogue + narrative (~4,000+ word Zipfian lexicon, Markov/clause grammar, Sherlock/London proper nouns, calibrated rare `SHERLOCK_SPARSE_NEEDLE`, Unicode punctuation/diacritics). | $H_1 \in [4.2, 4.85]$, $H_2 \in [2.5, 4.0]$, `zstd -3` $\in [1.8, 6.0]$, `p50` 45–80 B, `p95` 110–200 B, `stddev > 15`. |
| `code_tree/` | `16.68 MiB` (`628` files) | Nested multi-language repository (`.zig`, `.rs`, `.c`, `.h`, `.py`, `.ts`, `.js`, `.go`, `.md`, `config/*.{json,toml}`), deeper `src/core/sub/deep/`, `.gitignore`, `.rgignore`, nested `tests/unit/{.gitignore,.ignore}` with `!keep_unit.tmp`, hidden `.env.sample`, and ignored `build/*.o` binary artifacts. | $H_1 \in [4.5, 5.4]$, `zstd -3` $< 7.0$, realistic identifier/function/comment density. |
| `logs_ndjson.jsonl` | `12.00 MiB` | Loghub-style structured JSON logs with monotonic timestamps, UUIDv4/hex trace IDs, RFC-5737/3849 IPs, HTTP status/latency fields, all 16 calibrated log-triage tokens (`FATAL`..`CorruptFrame`), and ~0.5% long minified lines (`4–64 KiB`). | $H_1 \in [4.1, 5.2]$, `zstd -3` $< 7.5$, valid UTF-8 100%. |
| `logs_access_syslog.log` | `12.00 MiB` | Apache/Nginx access logs + Linux syslog with calibrated `WARN`/`FATAL`/`CRITICAL`/`TIMEOUT` & errno triage codes, interleaved 50/50 with multi-line Python `Traceback` and Java `IOException` stack traces (`-U`). | $H_1 \in [4.1, 5.2]$, `zstd -3` $< 7.5$, valid UTF-8 100%. |
| `multilingual_utf8.txt` (+ `_gbk.txt`, `_utf16le.txt`) | `6.00 MiB` (`+4.94 MiB` GBK, `+6.45 MiB` UTF-16LE) | GBK-clean bilingual technical prose (Chinese, Japanese, Cyrillic, Greek, English) with calibrated `MULTILINGUAL_NEEDLE` and `system café` yielding **identical match counts** across UTF-8, GBK, and UTF-16LE (BOM). | UTF-8 $H_1 \in [4.7, 6.4]$, `zstd -3` $< 7.0$, 100% lossless round-trip parity across encodings. |
| `multilingual_full_utf8.txt` | `2.00 MiB` | Standalone full-Unicode UTF-8 corpus decoupled from GBK round-trip limits: Korean Hangul, Arabic, 4-byte Emoji/surrogates, combining marks, and Unicode case-folding edge characters. | UTF-8 $H_1 \in [4.7, 6.4]$, `zstd -3` $< 7.0$, 100% valid UTF-8. |
| `adversarial_prefilter.txt` | `8.00 MiB` | High-false-positive prefilter stress lines: decoyed prefixes (`SHERLOCK_HOLMES`, `QUARTZ_NEEDLE`, `XYZZY_TARGET`), rare-byte traps, Teddy ghost-byte collisions, hex/digit bursts, and all 8 synthetic secret-scanning prefixes (`AKIA`, `ghp_`, `sk_live_`, `AIza`, `xoxb-`, `glpat-`, `-----BEGIN`, `eyJhbGci`). | $H_1 \in [4.3, 5.6]$, `zstd -3` $< 7.5$. |
| `compressed_standard/` | `13.76 MiB` (`9` files) | `prose_en_sub.txt.{gz,zst,xz,bz2,lz4}`, 3-member `prose_en_sub_multimember.txt.gz`, `code_bundle.tar.gz`, `code_bundle.tar.zst`, and `code_bundle.zip` derived from standard corpus slices. | Compressed streams $H_1 \ge 7.0$, verified decompressor & archive entry round-trip. |

---

## 5. Automated Statistical Quality Gates (`gen/verify_corpus.py`)

`zig build verify-corpus` computes and validates every metric below and records/verifies cryptographic provenance in `corpus/manifests/<tier>.manifest.json`. Any gate violation exits non-zero. On Python `3.14+`, `zstd -3` uses stdlib `compression.zstd`; on Python `3.11`–`3.13`, it falls back cleanly to the `zstd` CLI.

### 5.1 Entropy & Compressibility
- **Unigram Shannon Entropy ($H_1$, bits/byte)**:
  $$H_1 = -\sum_{b=0}^{255} p(b)\,\log_2 p(b)$$
- **Bigram Conditional Entropy ($H_2$, bits/byte)**:
  $$H_2 = H(X_t \mid X_{t-1}) = -\sum_{a,b} p(a,b)\,\log_2 p(b \mid a)$$
- **`zstd -3` Compression Ratio**:
  $$\text{ratio}_{\text{zstd3}} = \frac{\text{size}_{\text{raw}}}{\text{size}_{\text{zstd -3}}}$$
  Hard gate: natural prose/code/log corpora with $\text{ratio}_{\text{zstd3}} > 8.0$ are **rejected** as overly repetitive synthetic junk.

| Domain Category | $H_1$ Target Band | $H_2$ Guidance | Max `zstd -3` Ratio |
| :--- | :---: | :---: | :---: |
| English prose | `[4.20, 4.85]` | `[2.50, 4.00]` | `<= 6.0` (hard reject `> 8.0`) |
| Source code | `[4.50, 5.40]` | `[2.20, 4.10]` | `<= 7.0` (hard reject `> 8.0`) |
| Structured JSON / logs | `[4.00, 5.20]` | `[2.00, 4.00]` | `<= 7.5` (hard reject `> 8.0`) |
| Multilingual / CJK UTF-8 | `[4.70, 6.40]` | `[2.50, 4.80]` | `<= 7.0` (hard reject `> 8.0`) |
| Adversarial prefilter text | `[4.30, 5.60]` | `[2.20, 4.50]` | `<= 7.5` (hard reject `> 8.0`) |
| Compressed / binary payloads | `[7.00, 8.00]` | — | `~1.0` |

### 5.2 Line-Length Distribution
Computed across all logical lines (with UTF-16 and UTF-32 code-unit decoding so `\n` is not miscounted on raw multi-byte units): `min`, `p50`, `p95`, `p99`, `max`, `mean`, `stddev`, skewness, `crlf_lines`, `lf_lines`, and `trailing_newline`.
- Natural text corpora must exhibit genuine variance (`stddev >= 5.0` bytes; prose `stddev > 15.0`) to guarantee branch-predictor and buffer-management realism.

### 5.3 Symbol, Zipf, Encoding, Ground-Truth & Archive Fidelity
- **Zipfian Vocabulary & Byte Share**: Records `zipf_unique_tokens` and `top10_byte_share` to detect artificially flat or collapsed alphabets.
- **UTF-8 Validity (`utf8_valid_pct`, `utf8_invalid_seqs`)**: Must be `100.0%` on all UTF-8 text corpora; malformed fixtures assert exact injected invalid sequence and byte-position counts.
- **Transcoding Round-Trip Check**: All transcoded fixtures (`gbk`, `gb18030`, `utf16le/be`, `utf32le/be`, `latin1`, `windows1252`, `windows1251`, `shift_jis`, `euc_jp`, `big5`, `euc_kr`) and Tier 1 `multilingual_{gbk,utf16le}.txt` are verified for BOM correctness and lossless decoding/match-count parity.
- **Active `expected_counts.json` & Archive Validation**: `verify_corpus.py` actively cross-checks `expected_counts.json` counts/line lengths/NUL offsets and performs decompression & archive-entry integrity checks across `corpus/fixtures/compressed/` and `compressed_standard/`.
- **Query Catalog & Reproducibility Gates**:
  - `--check-queries`: Validates `suites/queries/standard_queries.json` schema, target existence, and non-empty / calibrated hit sanity.
  - `--check-repro`: Regenerates tiers into a temporary directory and verifies 100% bit-for-bit SHA-256 identity across all `114` fixture files and `645` standard files.
- **NUL-Byte Density (`nul_bytes`)**: Must be `0` on text corpora (excluding UTF-16/UTF-32, `null_data_records.bin`, and dedicated `binary_*` fixtures).

### 5.4 Calibrated Match Densities & Prefilter Telemetry
Query sets pair haystacks against explicit density bands:
- **`0`** (zero-match scan floor — pure SIMD throughput)
- **`~1e-6`** (needle-in-haystack rare hits, e.g., `SHERLOCK_SPARSE_NEEDLE`)
- **`~1e-4`** (typical interactive grep)
- **`~1e-2`** (dense log/code filtering)
- **`~1e-1`** (high-match line emission & replacement stress)
- **Prefilter false-positive ratio**: $\text{FP ratio} = \frac{\text{prefilter\_candidates}}{\max(1, \text{true\_matches})}$ exercised via `adversarial_prefilter.txt` (`SHERLOCK_HOLMES`, `QUARTZ_NEEDLE`, `XYZZY_TARGET`) and `prefilter_fp_trap.txt`.

### 5.5 Cryptographic Provenance (`corpus/manifests/<tier>.manifest.json`, Schema `1.1`)
Top-level manifest metadata records:
- `schema_version` (`"1.1"`), `tier`, `license` (`"MIT-0 / Synthetic-Zero-PII"`), `generator_version` (`"1.1.0"`), `seed`, `tool_versions` (host Python + compressor CLI versions), `file_count`, `total_bytes`, and `code_tree_summary` (for Tier 1/2).

Every file entry records:
- `path` (POSIX relative path), `category`, `license`, `size_bytes`, `sha256`
- `line_count`, `shannon_h1`, `bigram_h2`, `zstd3_ratio`
- `line_len` (`min`, `p50`, `p95`, `p99`, `max`, `mean`, `stddev`, `skew`)
- `crlf_lines`, `lf_lines`, `trailing_newline`, `utf8_valid_pct`, `utf8_invalid_seqs`, `nul_bytes`, `top10_byte_share`, `zipf_unique_tokens`

Running `python3 gen/verify_corpus.py --tier all --check-manifest --check-queries --check-repro` verifies statistical gates, bit-for-bit SHA-256 manifests, query catalog health, and clean-room regeneration determinism in one pass.

---

## 6. Privacy, Licensing & Zero-PII Policy

- All generated corpora are 100% synthetic and free of personal data or real credentials.
- Hostnames use reserved **RFC 2606** domains (`*.example.com`, `*.example.org`, `*.invalid`).
- IP addresses use reserved **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and **RFC 3849** (`2001:db8::/32`) documentation blocks.
- Secret-scanning benchmark needles (`AKIA...`, `ghp_...`, `sk_live_...`, `AIza...`, `xoxb-...`, `glpat-...`, `-----BEGIN...`, `eyJhbGci...`) are purely synthetic checksum-safe dummy tokens generated by the seeded PRNG.
- Optional Tier 3 external corpora (`scripts/fetch_real_corpora.py`) carry explicit SPDX license metadata, expose offline `--pin-status` auditing, require `--accept-licenses`, and reside strictly under gitignored `corpus/external/`.
