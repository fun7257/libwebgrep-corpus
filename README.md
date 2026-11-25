# libwebgrep-corpus

**Standalone, scientifically rigorous test corpus, conformance suite, C11 ABI verifier, and warm/cold benchmark harness for [`libwebgrep v0.10.1`](../libwebgrep).**

`libwebgrep-corpus` is intentionally decoupled from the `libwebgrep` library repository as a sibling Zig package (`.path = "../libwebgrep"`). It verifies `libwebgrep` strictly across its three external integration contracts—**public Zig Service API (`@import("libwebgrep")`)**, **59-function zero-`libc` C11 ABI (`libwebgrep.a` + `include/webgrep.h`)**, and **end-to-end CLI parity & performance (`wg-cli` vs. `ripgrep 16.0.0`)**—without ever reaching into internal library modules.

---

## Core Design Principles

1. **Zero Low-Entropy Synthetic Junk**: Every generated text corpus passes hard statistical quality gates (`gen/verify_corpus.py`): unigram Shannon entropy $H_1$, bigram conditional entropy $H_2$, `zstd -3` compressibility bounds, log-normal heavy-tailed line lengths, Zipfian vocabulary skew, strict UTF-8 / legacy encoding round-trip verification, calibrated match densities, and cryptographic SHA-256 manifests.
2. **Hard Output-Parity Oracle**: Every CLI benchmark query (`suites/cli_bench/run_bench.py`) must achieve bit-for-bit parity (exit code, line count, byte count, and canonicalized SHA-256) between `wg-cli` and `ripgrep 16.0.0` before a single timed iteration executes.
3. **Explicit Page-Cache Isolation & ABBA Interleaving**: Native Linux helper `zig-out/bin/cache-ctl` provides `mincore(2)`-verified **warm** runs, rootless `POSIX_FADV_DONTNEED`-evicted **cold** runs, direct `execve` (zero `/bin/sh` overhead), CPU pinning (`sched_setaffinity`), `CLOCK_MONOTONIC_RAW` timing, and `wait4` `rusage` RSS/CPU accounting under ABBA interleaved scheduling.
4. **Complete 7-Domain Coverage**: Exercises single-literal SIMD (`Finder`), 4-tier multi-literal OR (`Multi`: `ByteSet`/`RarePair`/`Teddy`/`AhoCorasick`), linear-time `Regex`/`RegexSet` + ReDoS immunity, 17 encodings & binary/long-line boundaries, 10 compression codecs + 8 archive formats + Zip-Bomb/Zip-Slip security guards, directory walk & parallel I/O, and streaming/service APIs + all 59 C ABI functions.
5. **100% Offline Reproducible by Default**: Tier 0 golden fixtures are checked into git; Tier 1/2 corpora are generated deterministically from seeded PRNGs in seconds; Tier 3 external real-world corpora (`scripts/fetch_real_corpora.py`) are strictly opt-in and never touch the network during normal builds.

---

## Repository Layout

```text
libwebgrep-corpus/
├── build.zig                      # Zig 0.17.1 orchestration (test, test-cabi, bench-micro, cache-ctl, gen/verify, bench-cli)
├── build.zig.zon                  # Package .libwebgrep_corpus depending on ../libwebgrep
├── .gitignore                     # Tracks fixtures/manifests/code; ignores generated/external corpora & reports
├── README.md                      # Project overview & quickstart
├── docs/
│   ├── METHODOLOGY.md             # Benchmark methodology, literature citations, cache isolation & statistical rigor
│   ├── CORPUS_SPEC.md             # 4-tier corpus taxonomy, data-quality gates & manifest schema
│   └── SCENARIO_MATRIX.md         # Full 7-domain libwebgrep v0.10.1 verification & benchmark matrix
├── gen/
│   ├── fixtures_gen.py            # Deterministic Tier 0 golden edge, encoding, archive & security fixtures
│   ├── generate_corpus.py         # Seeded high-fidelity Tier 1/2 corpus generator (smoke / standard / large)
│   └── verify_corpus.py           # Statistical quality auditor & SHA-256 manifest verifier
├── scripts/
│   └── fetch_real_corpora.py      # Optional opt-in Tier 3 real-world corpus fetcher & SHA-256 verifier
├── corpus/
│   ├── fixtures/                  # [Tracked] Tier 0 deterministic edge/security/encoding/archive fixtures
│   ├── manifests/                 # [Tracked] Deterministic SHA-256 & quality-metric manifests per tier
│   ├── generated/                 # [Ignored] Locally generated Tier 1/2 corpora (smoke / standard / large)
│   └── external/                  # [Ignored] Opt-in Tier 3 real-world corpora (Gutenberg, RFCs, UCD, etc.)
└── suites/
    ├── zig_conformance/           # @import("libwebgrep") 7-domain conformance & security tests
    ├── zig_micro/                 # ReleaseFast in-process microbenchmarks (rebar execution models)
    ├── c_abi/                     # C11 (-Wall -Wextra -Werror) ABI verification & FFI benchmark harness
    ├── queries/                   # Standardized rebar-style CLI query catalog (standard_queries.json)
    └── cli_bench/                 # Native cache-ctl (C11) + ABBA warm/cold parity & benchmark runner (Python)
```

---

## Requirements

- **Zig `0.17.1`** (matches `libwebgrep`'s `minimum_zig_version = "0.17.0"`)
- **Python `3.11+`** (standard library only; zero external `pip` packages required)
- **Compression & Archive CLI Tools** (for generating Tier 0/1 compressed fixtures): `gzip`, `zstd`, `xz`, `bzip2`, `lz4`
- **CLI Benchmark Comparator**: `ripgrep` (`rg 16.0.0`, default `/usr/bin/rg`) and prebuilt `../libwebgrep/zig-out/bin/wg-cli` (built in `../libwebgrep` via `zig build bench-cli -Doptimize=ReleaseFast -Dteddy=avx2`)
- **Linux** for `cache-ctl` (`mincore`, `posix_fadvise`, `sched_setaffinity`, `CLOCK_MONOTONIC_RAW`)

---

## Quickstart

```sh
# 1. Generate Tier 1 standard benchmark corpus (~64-80 MiB, deterministic, <15s)
zig build gen-corpus

# 2. Audit all statistical quality gates (H1, H2, zstd-3 ratio, line lengths, UTF-8, SHA-256)
zig build verify-corpus

# 3. Run Zig 7-domain public-API conformance suite
zig build test --summary all
# Also verify baseline self-hosted x86_64 backend without Teddy SIMD:
zig build test -Dteddy=off --summary all

# 4. Build & run strict C11 ABI conformance + FFI overhead harness
zig build test-cabi

# 5. Build & run ReleaseFast in-process microbenchmarks
zig build bench-micro -Doptimize=ReleaseFast -Dteddy=avx2
# Quick smoke microbench pass:
zig build bench-micro -Doptimize=ReleaseFast -Dteddy=avx2 -- --quick

# 6. Build default tools (zig-out/bin/bench-micro and zig-out/bin/cache-ctl)
zig build -Doptimize=ReleaseFast -Dteddy=avx2

# 7. Run CLI output-parity oracle + ABBA warm/cold benchmarks (wg-cli vs rg 16.0.0)
zig build bench-cli -- --mode warm --rounds 5
# Parity-only sanity check (fast):
zig build bench-cli -- --parity-only
# Warm + cold disk comparison with JSON and Markdown reports:
zig build bench-cli -- --mode both --rounds 5 --out-json reports/cli_bench.json --out-md reports/cli_bench.md
```

---

## Build Steps & Options

| Step | Command | Description |
| :--- | :--- | :--- |
| `install` *(default)* | `zig build` | Installs `zig-out/bin/bench-micro` and `zig-out/bin/cache-ctl` (never triggers slow corpus generation). |
| `test` | `zig build test` | Compiles and runs `suites/zig_conformance/main.zig` against `@import("libwebgrep")`. |
| `test-cabi` | `zig build test-cabi` | Compiles `suites/c_abi/cabi_suite.c` (`-std=c11 -Wall -Wextra -Werror`) against `libwebgrep.a` + `webgrep.h` and executes it. |
| `bench-micro` | `zig build bench-micro -Doptimize=ReleaseFast` | Builds, installs, and runs `suites/zig_micro/main.zig` (forwards extra args after `--`). |
| `cache-ctl` | `zig build cache-ctl` | Builds and installs Linux page-cache/affinity helper `zig-out/bin/cache-ctl`. |
| `gen-corpus` | `zig build gen-corpus [-Dtier=standard]` | Runs `python3 gen/generate_corpus.py --tier <tier>` (`smoke`, `standard`, `large`, `all`). |
| `verify-corpus` | `zig build verify-corpus [-Dtier=all]` | Runs `python3 gen/verify_corpus.py --tier <tier>` to enforce statistical & SHA-256 gates. |
| `bench-cli` | `zig build bench-cli [-- <args>]` | Builds `cache-ctl` and runs `python3 suites/cli_bench/run_bench.py`. |
| `check` | `zig build check` | Compile-only verification of all Zig and C targets without executing tests or benchmarks. |

### Build Options

| Option | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `-Doptimize` | `Debug`, `ReleaseSafe`, `ReleaseFast`, `ReleaseSmall` | `Debug` | Always use `ReleaseFast` for `bench-micro` and `install` benchmark binaries. |
| `-Dteddy` | `off`, `neon`, `ssse3`, `avx2`, `runtime` | Auto-detected per target | Passed through to `libwebgrep`. Automatically sets `.use_llvm = true` on `x86_64` whenever `teddy != .off` because Zig's self-hosted Debug backend does not encode `pshufb`/`vpshufb`. |
| `-Dtier` | `fixtures`, `smoke`, `standard`, `large`, `all` | `standard` (`gen`), `all` (`verify`) | Selects corpus tier for `gen-corpus` / `verify-corpus`. |
| `-Dtest-filter` | `<substring>` | `null` | Filters Zig conformance tests in `zig build test`. |
| `-Dsanitize-thread` | `bool` | `false` | Enables ThreadSanitizer on Zig targets and `libwebgrep`. |

---

## Optional Tier 3 Real-World Corpora

No network requests are ever made by default. To opt into public-domain / open-licensed real-world corpora (Project Gutenberg Sherlock Holmes, IETF RFCs, Unicode 16.0 `UnicodeData.txt`) or view setup recipes for multi-GB scale corpora (OPUS OpenSubtitles, Pizza&Chili, Linux kernel, Loghub-2.0):

```sh
python3 scripts/fetch_real_corpora.py --list
python3 scripts/fetch_real_corpora.py --instructions
python3 scripts/fetch_real_corpora.py --fetch gutenberg-sherlock ietf-rfcs unicode-ucd --accept-licenses
python3 scripts/fetch_real_corpora.py --verify
```

---

## Documentation

- [**Benchmark Methodology & Statistical Rigor (`docs/METHODOLOGY.md`)**](docs/METHODOLOGY.md) — Academic & industry foundations (`ripgrep`, `rebar`, `ugrep`, Hyperscan/Vectorscan, RE2/ReDoS, Kalibera & Jones, Mytkowicz), warm/cold cache protocols, ABBA scheduling, and parity oracle specification.
- [**Corpus Specification & Data-Quality Gates (`docs/CORPUS_SPEC.md`)**](docs/CORPUS_SPEC.md) — 4-tier architecture, synthetic anti-patterns avoided, exact mathematical quality gates ($H_1$, $H_2$, `zstd -3`, line-length distributions, Zipf, encodings), and manifest schema.
- [**7-Domain Scenario Coverage Matrix (`docs/SCENARIO_MATRIX.md`)**](docs/SCENARIO_MATRIX.md) — Complete mapping of `libwebgrep v0.10.1` capabilities across Zig Service API, 59-function C ABI, and CLI benchmarks.
