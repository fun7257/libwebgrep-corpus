# Corpus Specification & Automated Data-Quality Gates

This document specifies the 4-tier corpus architecture, statistical realism requirements, deterministic generation contracts, and automated quality gates enforced by `gen/verify_corpus.py`.

---

## 1. Why Naive Synthetic Corpora Fail

Many ad-hoc grep and regex benchmarks rely on naively generated inputs that produce misleading throughput numbers and fail to exercise critical engine paths:

1. **Uniform Line Lengths**: Fixed-width generated lines train `memchr('\n')` loop branch predictors artificially and never exercise long-line sliding-window compaction (`src/search/long_line.zig`). Natural text and logs follow skewed, heavy-tailed (log-normal + outlier) line-length distributions.
2. **Degenerate Shannon Entropy**:
   - *Too high ($H_1 \approx 8.0$ bits/byte, uniform random)*: Flattens byte frequencies to $1/256$, breaking rare-byte frequency tables (`PackedPair`, `RarePair`, `Teddy`), inducing ~50% vector-mask branch misprediction, and constantly faulting UTF-8 validation.
   - *Too low ($H_1 < 2.5$ bits/byte, copy-pasted templates)*: Inflates `zstd`/`gzip` compression ratios to an unrealistic 15x–100x, lets hardware stride prefetchers lock onto fixed offsets, and turns decompression benchmarks into `memset`-like workloads.
3. **Uniform Match Spacing (No Burstiness)**: Real documents cluster identifiers, errors, and keywords by section or request burst. Uniform spacing hides `@ctz` bitmask extraction stalls and cache-line contention during bursty match verification.
4. **Missing Zipfian Skew**: Natural language and source code obey Zipf's law ($f(r) \propto r^{-\alpha}$, $\alpha \approx 1.0$) and Heaps' law vocabulary growth. Without realistic character and token frequency skew, prefilter selectivity and dynamic prefilter deactivation behave unrealistically.
5. **ASCII-Only Bias**: Omitting multi-byte UTF-8 (2/3/4-byte sequences, CJK, Cyrillic, Greek, Emoji, combining marks) and legacy encodings (GBK, UTF-16LE/BE, Latin-1) leaves Unicode UTS #18 word boundaries, `\p{...}` property tables, surrogate UTF-16 span offsets, and SIMD transcoders untested.

### Hybrid Real + High-Fidelity Deterministic Strategy
`libwebgrep-corpus` combines:
- **Deterministic seeded generators** (`gen/fixtures_gen.py`, `gen/generate_corpus.py`) using fixed PRNG seeds, large Zipfian lexicons (~4,000+ words), Markov/clause grammars, log-normal line lengths with heavy-tail outliers, calibrated match densities, and controlled prefilter false-positive overlays—guaranteeing **100% offline reproducibility** and **zero copyright/PII exposure**.
- **Optional real-world public corpora** (`scripts/fetch_real_corpora.py`) from open-licensed sources (Project Gutenberg, IETF RFCs, Unicode 16.0 UCD, plus recipes for OPUS OpenSubtitles, Pizza&Chili, Linux kernel, and Loghub-2.0) for Tier 3 ecological validation.

---

## 2. Four-Tier Corpus Taxonomy

| Tier | Footprint | Storage / Build | Location | Primary Role |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0: Golden Edge & Security Fixtures** | `~200–800 KiB` | Git-tracked, deterministic (`gen/fixtures_gen.py`) | `corpus/fixtures/` | Unit conformance, encoding/boundary edge cases, compression/archive formats, ReDoS/Zip-Bomb/Zip-Slip security guards, exact ground-truth parity (`expected_counts.json`). |
| **Tier 1: Fast CI / Dev Standard** (`standard`, plus `smoke` ~4 MiB) | `~64–80 MiB` | Deterministic local generator (`<15s`, `zig build gen-corpus`) | `corpus/generated/standard/` | Primary PR regression gate, full CLI parity vs. `rg 16.0.0`, microbenchmarks, SIMD/multi-pattern profiling. |
| **Tier 2: Large Benchmark** (`large`) | `~512 MiB – 1 GiB` | Deterministic local generator (`zig build gen-corpus -Dtier=large`) | `corpus/generated/large/` | Exceeds L3 cache (`16 MiB`) by >30x; measures DRAM bandwidth, 8 MiB windowed `--mmap` vs. `preadv`, multi-thread scaling, and large-tree traversal. |
| **Tier 3: Scale / Cold-Cache (Optional)** | `2–13+ GiB` | Opt-in external fetcher / manual recipe (`scripts/fetch_real_corpora.py`, never committed) | `corpus/external/` | Publication-grade ecological validity and cold-NVMe I/O scaling (Gutenberg, IETF RFCs, UCD, OpenSubtitles, Pizza&Chili, Linux kernel, Loghub). |

---

## 3. Tier 0 Inventory (`corpus/fixtures/`)

All Tier 0 fixtures are deterministic, small, checked into git, and accompanied by `corpus/fixtures/expected_counts.json` (ground-truth match counts & structural invariants):

| Directory | Files | Purpose & Invariants |
| :--- | :--- | :--- |
| `encodings/` | `utf8_multilingual.txt`, `gbk_sample.txt`, `utf16le_bom.txt`, `utf16be_bom.txt`, `latin1_sample.txt`, `malformed_utf8.bin` | English + CJK (ZH/JA/KO) + Cyrillic + Greek + Emoji; Unicode simple case-folding traps (`Kelvin K`, `long s ſ`, `ß`/`ẞ`, `İ`/`ı`); UTS #18 word-boundary traps (`café`, `naïve`, `中文词边界`, `foo_bar`); exact matched-line parity across UTF-8, GBK, UTF-16LE/BE; exact injected invalid UTF-8 sequences (overlong, truncated, lone continuation, surrogates). |
| `boundaries/` | `crlf_mixed.txt`, `empty.txt`, `single_byte.txt`, `long_lines.txt`, `binary_early_nul.bin`, `binary_late_nul.bin` | Mixed `\r\n` and `\n` + missing trailing newline; 0-byte and 1-byte files; ultra-long lines (`64 KiB`, `256 KiB`, `512 KiB`) with needles at start/middle/end; NUL byte at offset `128` (early) and offset `96 KiB` (past 64 KiB read buffer). |
| `adversarial/` | `redos_traps.txt`, `prefilter_fp_trap.txt`, `multiline_blocks.txt` | `a^n` lines for `a?^n a^n`, nested quantifiers `(a+)+b`, Cloudflare-style tag/whitespace traps; high-frequency prefix & Teddy ghost-byte collision lines; cross-line C/Zig/Rust structs, Python tracebacks, and Java stack traces for `-U`. |
| `compressed/` | `sample.txt`, `sample.txt.{gz,zst,xz,bz2,lz4}`, `sample_multimember.txt.gz`, `archive.tar`, `archive.tar.{gz,zst,xz}`, `archive.zip`, `nested.zip` | Generated via real system `gzip`/`zstd`/`xz`/`bzip2`/`lz4` + `tarfile`/`zipfile` from high-entropy realistic text; 3-member concatenated `.gz` for `GzipIndex`; `>110`-byte GNU `@LongLink`/PAX path in `archive.tar`; Store+Deflate ZIP; inner `.tar.gz` inside `nested.zip`. |
| `security/` | `zip_bomb.gz`, `zip_slip.tar`, `zip_slip.zip`, `corrupt_truncated.gz`, `corrupt_truncated.zst` | `zip_bomb.gz` (`~8–15 KiB` expanding to `>8 MiB`, ratio `>500:1`) triggers `LimitHit.decompressed_bytes` / `max_compression_ratio`; `zip_slip.*` contain `../escape.txt`, `/etc/shadow_fake`, `sub/../../escape2.txt`, `a\..\win_escape.txt`, and symlink entries triggering `PathTraversal` / safe skip; truncated/corrupt streams verify soft error handling without panics or leaks. |
| `walk_tree/` | Multi-language mini repo + `.gitignore`, `.ignore`, `.rgignore`, nested `!negation`, compound extensions (`foo.gen.c`, `app.local.log`), dotfiles (`.env.example`, `.hidden_note`) | Representative files across built-in `walk_types` (`main.zig`, `lib.rs`, `core.c`, `core.h`, `app.py`, `index.ts`, `util.js`, `config.json`, `README.md`, `Makefile`, `Dockerfile`, `script.sh`). Symlink cycles are created dynamically in temporary directories by tests—never committed to git. |

---

## 4. Tier 1 & Tier 2 Composition (`corpus/generated/<tier>/`)

For `--tier standard` (~64–80 MiB; `--tier smoke` scales down to ~4 MiB; `--tier large` scales up to ~512 MiB):

| Artifact | Target Size (`standard`) | Structure & Content | Realism Targets |
| :--- | ---: | :--- | :--- |
| `prose_en.txt` | ~16 MiB | Natural English dialogue + narrative (~4,000+ word Zipfian lexicon, Markov/clause grammar, Sherlock/London proper nouns, punctuation, Unicode quotes/em-dash/diacritics). | $H_1 \in [4.2, 4.85]$, $H_2 \in [2.5, 4.0]$, `zstd -3` $\in [1.8, 6.0]$, `p50` 45–80 B, `p95` 110–200 B, `stddev > 15`. |
| `code_tree/` | ~16 MiB (~600 files) | Nested multi-language repository (`.zig`, `.rs`, `.c`, `.h`, `.py`, `.ts`, `.js`, `.go`, `.md`, `.json`, `.toml`) with `.gitignore` and ignored `build/*.o` binary-like artifacts. | $H_1 \in [4.5, 5.4]$, `zstd -3` $< 7.0$, realistic identifier/function/comment density. |
| `logs_ndjson.jsonl` | ~12 MiB | Loghub-style structured JSON logs with monotonic timestamps, UUIDv4/hex trace IDs, RFC-5737/3849 IPs, HTTP status/latency fields, and ~0.5% long minified lines (`4–64 KiB`). | $H_1 \in [4.1, 5.2]$, `zstd -3` $< 7.5$, valid UTF-8 100%. |
| `logs_access_syslog.log` | ~12 MiB | Apache/Nginx access logs + Linux syslog interleaved with realistic multi-line error stack traces (`-U`). | $H_1 \in [4.1, 5.2]$, `zstd -3` $< 7.5$, valid UTF-8 100%. |
| `multilingual_utf8.txt` (+ `_gbk.txt`, `_utf16le.txt`) | ~6 MiB (+ transcoded twins) | Realistic Chinese, Japanese, Korean, Cyrillic, and English technical prose with calibrated bilingual needles yielding **identical match counts** across UTF-8, GBK, and UTF-16LE (BOM). | UTF-8 $H_1 \in [4.7, 6.4]$, `zstd -3` $< 7.0$, 100% lossless round-trip parity across encodings. |
| `adversarial_prefilter.txt` | ~8 MiB | High-false-positive prefilter stress lines (shared prefixes, rare-byte traps, Teddy ghost-byte collisions, hex/digit bursts, synthetic secret tokens `AKIA...`/`ghp_...`/`sk_live_...` at calibrated densities). | $H_1 \in [4.3, 5.6]$, `zstd -3` $< 7.5$. |
| `compressed_standard/` | ~6–10 MiB | Real `.gz`, `.zst`, `.xz`, `.bz2`, `.lz4` single-file streams plus `code_bundle.tar.gz` and `code_bundle.zip` derived from standard corpus slices. | Compressed streams $H_1 \ge 7.0$, valid decompressor round-trip. |

---

## 5. Automated Statistical Quality Gates (`gen/verify_corpus.py`)

`zig build verify-corpus` computes and validates every metric below and records/verifies cryptographic provenance in `corpus/manifests/<tier>.manifest.json`. Any gate violation exits non-zero.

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
Computed across all logical lines: `min`, `p50`, `p95`, `p99`, `max`, `mean`, `stddev`, skewness, `crlf_lines`, `lf_lines`, and `trailing_newline`.
- Natural text corpora must exhibit genuine variance (`stddev >= 5.0` bytes; prose `stddev > 15.0`) to guarantee branch-predictor and buffer-management realism.

### 5.3 Symbol, Zipf & Encoding Fidelity
- **Zipfian Vocabulary & Byte Share**: Records `zipf_unique_tokens` and `top10_byte_share` to detect artificially flat or collapsed alphabets.
- **UTF-8 Validity (`utf8_valid_pct`)**: Must be `100.0%` on all UTF-8 text corpora; malformed fixtures assert an exact non-zero injected error count.
- **Transcoding Round-Trip Check**: `multilingual_gbk.txt`, `multilingual_utf16le.txt`, `gbk_sample.txt`, `utf16le_bom.txt`, `utf16be_bom.txt`, and `latin1_sample.txt` are verified for BOM correctness and lossless decoding/match-count parity.
- **NUL-Byte Density (`nul_bytes`)**: Must be `0` on text corpora (excluding UTF-16LE/BE and dedicated `binary_*` fixtures).

### 5.4 Calibrated Match Densities & Prefilter Telemetry
Query sets pair haystacks against explicit density bands:
- **`0`** (zero-match scan floor — pure SIMD throughput)
- **`~1e-6`** (needle-in-haystack rare hits)
- **`~1e-4`** (typical interactive grep)
- **`~1e-2`** (dense log/code filtering)
- **`~1e-1`** (high-match line emission & replacement stress)
- **Prefilter false-positive ratio**: $\text{FP ratio} = \frac{\text{prefilter\_candidates}}{\max(1, \text{true\_matches})}$ exercised via `adversarial_prefilter.txt` and `prefilter_fp_trap.txt`.

### 5.5 Cryptographic Provenance (`corpus/manifests/<tier>.manifest.json`)
Every manifest entry records:
- `path` (POSIX relative path), `size_bytes`, `sha256`
- `tier`, `generator_version`, `seed`, `license`
- `line_count`, `shannon_h1`, `bigram_h2`, `zstd3_ratio`
- `line_len` (`min`, `p50`, `p95`, `p99`, `max`, `mean`, `stddev`, `skew`)
- `crlf_lines`, `lf_lines`, `trailing_newline`, `utf8_valid_pct`, `nul_bytes`, `top10_byte_share`, `zipf_unique_tokens`

Running `python3 gen/verify_corpus.py --tier all --check-manifest` verifies bit-for-bit SHA-256 reproducibility against the checked-in manifests.

---

## 6. Privacy, Licensing & Zero-PII Policy

- All generated corpora are 100% synthetic and free of personal data or real credentials.
- Hostnames use reserved **RFC 2606** domains (`*.example.com`, `*.example.org`, `*.invalid`).
- IP addresses use reserved **RFC 5737** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and **RFC 3849** (`2001:db8::/32`) documentation blocks.
- Secret-scanning benchmark needles (`AKIA...`, `ghp_...`, `sk_live_...`) are purely synthetic checksum-safe dummy tokens generated by the seeded PRNG.
- Optional Tier 3 external corpora (`scripts/fetch_real_corpora.py`) carry explicit SPDX license metadata, require `--accept-licenses`, and reside strictly under gitignored `corpus/external/`.
