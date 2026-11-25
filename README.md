# libwebgrep-corpus

**Standalone, scientifically rigorous test corpus, conformance suite, property/fuzzing harness, C11 ABI verifier, and warm/cold benchmark suite for [`libwebgrep v0.10.3`](../libwebgrep).**

`libwebgrep-corpus` is intentionally decoupled from the `libwebgrep` library repository as a sibling Zig package (`.path = "../libwebgrep"`). It verifies `libwebgrep` strictly across its three external integration contracts—**public Zig Service API (`@import("libwebgrep")`)**, **60-function zero-`libc` C11 ABI (`libwebgrep.a` / `libwebgrep.so` + `include/webgrep.h`)**, and **end-to-end CLI parity, edge conformance & performance (`wg-cli` vs. `ripgrep 16.0.0`)**—without ever reaching into internal library modules.

---

## Core Design Principles

1. **Zero Low-Entropy Synthetic Junk & Cross-Platform Determinism**: Every generated text corpus is built with a pure-integer Irwin-Hall PRNG (`GENERATOR_VERSION = "1.2.0"`, zero floating-point drift) and audited by hard statistical quality gates (`gen/verify_corpus.py`) using `16`-window stratified sampling: unigram Shannon entropy $H_1$, bigram conditional entropy $H_2$, `zstd -3` compressibility bounds, log-normal heavy-tailed line lengths (UTF-16/UTF-32-aware), Zipfian vocabulary skew, strict UTF-8 / legacy encoding round-trip checks, 100% `expected_counts.json` ground-truth & archive integrity reconciliation, query-catalog validation (`--check-queries`), bit-for-bit reproducibility checks (`--check-repro`), and Schema `1.2` manifests (`uncompressed_sha256` + optional `--strict-compressed-hash`).
2. **Hard Output-Parity Oracle & OS Edge Conformance**: Every CLI query in `suites/queries/standard_queries.json` (**`119` queries**: **`47`** benchmark + **`72`** parity-only `"benchmark": false`, including full-output `-n -b` queries) must achieve bit-for-bit parity (exit code, `stderr` presence, line count, byte count, and per-file block-sorted canonical SHA-256 validated by `--selftest-oracle` **`10/10`**) between DAG-built `wg-cli 0.10.3` and `ripgrep 16.0.0` before a single timed iteration executes. Standalone `suites/cli_conformance/run_cli_edge_tests.py` additionally verifies **`25`** OS/pipe/FIFO/`EACCES`/symlink/`window_map` CLI edge cases.
3. **Explicit Page-Cache Isolation & 4-Round Thue-Morse ABBA Interleaving**: Native Linux helper `zig-out/bin/cache-ctl` (validated by `zig build test-cache-ctl`, **`7/7`**) provides `mincore(2)`-verified **warm** runs, rootless `POSIX_FADV_DONTNEED`-evicted **cold** runs with `fstatfs(2)` `tmpfs`/`ramfs` rejection (`rc=3` unless `--allow-tmpfs`) and single-pass `--evict-only` timed loops, direct `execve` (zero `/bin/sh` overhead), physical-core CPU pinning (`sched_setaffinity`, `--cpu-mt auto`), `CLOCK_MONOTONIC_RAW` timing, and `wait4` `rusage` RSS + `utime_ms`/`stime_ms` accounting under 4-round Thue-Morse ABBA scheduling (`--rounds 8`, `--quick 4`).
4. **Complete 7-Domain, Hardware Guard-Page, Property, Fuzz & 60-Function C11 ABI Coverage**: Exercises single-literal SIMD (`Finder`, `memchr`, `two_way`), 4-tier multi-literal OR (`Multi`), linear-time `Regex`/`RegexSet` + ReDoS immunity + `22/24` reachable `DiagnosticCode`s, all **17/17** encodings & binary/long-line/`null_data` boundaries, all **10/10** compression codecs + all **8/8** archive formats + isolated Zip-Bomb ratio vs. byte caps / Zip-Slip / encrypted ZIP / corrupt guards, 3-page `PROT_NONE` SIMD guard-page & 64B alignment sweeps (`domain_simd_guard.zig`), zero-disk `>4 GiB` `Virtual5GiBSource` offsets, directory walk & intra-source parallel I/O, 8-way API equivalence, ordered `EventRecorder` & streaming OOM sweeps (**`49`** conformance + **`4`** randomized property/metamorphic = **`53`** Zig tests across all 4 `x86_64` Teddy modes + `-Dmmap-windows=true` + TSan), **`4`** coverage-guided fuzz targets (`suites/fuzz/main.zig`), and all **`60/60`** C11 ABI functions (**`17`** functional sections + `--bench`, `webgrep_set_allocator` `TrackingAllocator` `0`-leak check on every section + deterministic OOM rollback sweep, static + shared + ASan + TSan).
5. **100% Offline Reproducible by Default**: Tier 0 golden fixtures (**`117` files**, **`1.82 MiB`**: `116` fixture files + `expected_counts.json`) are checked into git; Tier 1/2 corpora (`standard`: **`645` files**, **`97.58 MiB`**; `smoke`: **`93` files**, **`6.36 MiB`**; `GENERATOR_VERSION = 1.2.0`) are generated deterministically from seeded pure-integer PRNGs in seconds; Tier 3 external real-world corpora (`scripts/fetch_real_corpora.py` with `--require-pinned` + `suites/queries/external_queries.json`, **`20`** queries) are strictly opt-in and never touch the network during normal builds.

---

## Repository Layout

```text
libwebgrep-corpus/
├── build.zig                      # Zig 0.17.1 orchestration (test, test-prop, fuzz-smoke, fuzz, test-cabi*, test-tsan, bench-*, test-cli-*, check-cross, test-all, test-full)
├── build.zig.zon                  # Package .libwebgrep_corpus depending on ../libwebgrep
├── .gitignore                     # Tracks fixtures/manifests/code; ignores generated/external corpora & reports
├── README.md                      # Project overview & quickstart
├── docs/
│   ├── METHODOLOGY.md             # Benchmark methodology, literature citations, cache isolation & statistical rigor
│   ├── CORPUS_SPEC.md             # 4-tier corpus taxonomy (v1.2.0), data-quality gates & Schema 1.2 manifest spec
│   └── SCENARIO_MATRIX.md         # Full 7-domain libwebgrep v0.10.3 verification matrix & regression guards
├── gen/
│   ├── lexicon.py                 # Seeded Zipfian vocabularies & pure-integer Irwin-Hall / fixed-point LUT helpers
│   ├── fixtures_gen.py            # Deterministic Tier 0 golden edge, encoding, archive & security fixtures (117 files)
│   ├── generate_corpus.py         # Seeded pure-integer Tier 1/2 corpus generator (v1.2.0: smoke / standard / large)
│   └── verify_corpus.py           # 16-window statistical auditor, Schema 1.2 manifest verifier, --check-queries & --check-repro
├── scripts/
│   └── fetch_real_corpora.py      # Optional opt-in Tier 3 real-world corpus fetcher, --pin-status, --require-pinned & SHA-256 verifier
├── corpus/
│   ├── fixtures/                  # [Tracked] Tier 0 deterministic fixtures (117 files, 1.82 MiB) + expected_counts.json
│   ├── manifests/                 # [Tracked] Schema 1.2 manifests (fixtures.manifest.json, standard.manifest.json)
│   ├── generated/                 # [Ignored] Locally generated Tier 1/2 corpora (smoke / standard / large)
│   └── external/                  # [Ignored] Opt-in Tier 3 real-world corpora (Gutenberg, RFCs, UCD, etc.)
└── suites/
    ├── zig_conformance/           # @import("libwebgrep") 7-domain conformance + PROT_NONE SIMD guard suite (49 tests)
    ├── property/                  # Randomized property & metamorphic equivalence suite (4 tests)
    ├── fuzz/                      # Coverage-guided & deterministic mutation fuzzing suite (4 targets)
    ├── zig_micro/                 # ReleaseFast in-process microbenchmarks (61 benches, provenance, uncomp/comp geomeans)
    ├── c_abi/                     # C11 (-Wall -Wextra -Werror) ABI verification (17 sections + --bench, 60/60 functions, 0-leak audit)
    ├── cli_conformance/           # Standalone OS/pipe/FIFO/EACCES/window_map CLI edge suite (25 tests)
    ├── queries/                   # Standardized rebar-style query catalogs (standard_queries.json: 119; external_queries.json: 20)
    └── cli_bench/                 # Native cache-ctl (C11) + 4-round Thue-Morse ABBA parity & benchmark runner (Python)
```

---

## Requirements

- **Zig `0.17.1`** (matches `libwebgrep`'s `minimum_zig_version = "0.17.0"`)
- **Python `3.11+`** (standard library only; zero external `pip` packages required; uses stdlib `compression.zstd` on Python `3.14+` with automatic `zstd` CLI fallback on `3.11`–`3.13`)
- **Compression & Archive CLI Tools** (for generating Tier 0/1 compressed fixtures): `gzip`, `zstd`, `xz`, `bzip2`, `lz4` (plus `brotli` if regenerating `sample.txt.br` / `corrupt_truncated.br`)
- **CLI Benchmark Comparator**: `ripgrep` (`rg 16.0.0`, default `/usr/bin/rg`); `wg-cli 0.10.3` (`ReleaseFast`) is built automatically through Zig's build DAG (`libwebgrep` `.cli = true`) with zero stale-binary drift
- **Linux** for `cache-ctl` (`mincore`, `posix_fadvise`, `fstatfs`, `sched_setaffinity`, `CLOCK_MONOTONIC_RAW`)

---

## Quickstart

```sh
# 1. Clean-clone Tier 0 verification gate (no corpus generation required; 68 build steps)
#    Runs fixtures verify, all 4 Teddy modes + mmap-windows, C ABI static/off/shared,
#    fuzz-smoke, cache-ctl (7/7), CLI edge (25/25), CLI fixture parity (62/62), check & check-cross
zig build test-all

# 2. Generate Tier 1 standard benchmark corpus (645 files, 97.58 MiB, pure-integer deterministic, <15s)
zig build gen-corpus

# 3. Audit all quality gates, Schema 1.2 manifests, query catalog (119 queries), and bit-for-bit reproducibility
zig build verify-corpus -- --check-manifest --check-queries --check-repro

# 4. Run full verification umbrella (test-all + verify-corpus all/manifest/queries/repro + 119 CLI parity + TSan)
zig build test-full

# 5. Run Zig conformance (49) + property (4) suites (= 53 tests) across ISA & mmap-windows modes
zig build test --summary all
zig build test -Dteddy=runtime --summary all
zig build test -Dteddy=ssse3 --summary all
zig build test -Dteddy=off --summary all
zig build test -Dmmap-windows=true --summary all

# 6. Run deterministic fuzz smoke (<2s) or coverage-guided fuzzing (4 targets)
zig build fuzz-smoke --summary all
zig build fuzz -- --fuzz

# 7. Run C11 ABI conformance (17 sections, 60/60 functions, 0-leak TrackingAllocator + OOM rollback)
zig build test-cabi
zig build test-cabi -Dteddy=off
zig build test-cabi-shared
zig build test-cabi-asan
zig build test-tsan
# Filter a single C ABI section:
zig build test-cabi -- --filter 17_oom_rollback

# 8. Run ReleaseFast in-process microbenchmarks (61 benchmarks) & C ABI FFI throughput (section 18)
zig build bench-micro -Doptimize=ReleaseFast -Dteddy=avx2
zig build bench-micro -Doptimize=ReleaseFast -Dteddy=avx2 -- --quick --min-round-ms 3.0
zig build bench-cabi -Doptimize=ReleaseFast -Dteddy=avx2

# 9. Run CLI edge suite (25/25), oracle & cache-ctl self-tests (10/10, 7/7), parity (119/119) & ABBA benchmarks
zig build test-cli-edge
zig build test-cache-ctl
python3 suites/cli_bench/run_bench.py --selftest-oracle
zig build test-cli-parity-fixtures
zig build test-cli-parity-full
zig build bench-cli -- --mode warm --rounds 8
zig build bench-cli -- --mode both --quick --out-json reports/cli_bench.json --out-md reports/cli_bench.md

# 10. Cross-compile check across 4 architectures (aarch64-linux, aarch64-macos, x86_64-windows, s390x-linux)
zig build check-cross
```

---

## Build Steps & Options

| Step | Command | Description |
| :--- | :--- | :--- |
| `install` *(default)* | `zig build` | Installs `zig-out/bin/cache-ctl` on Linux (never triggers slow corpus generation). |
| `test` | `zig build test` | Compiles and runs `suites/zig_conformance/main.zig` (**`49`** tests) and `suites/property/main.zig` (**`4`** tests) = **`53`** Zig tests against `@import("libwebgrep")`. |
| `test-prop` | `zig build test-prop` | Runs only the **`4`** randomized property & metamorphic conformance tests (`suites/property/main.zig`). |
| `fuzz-smoke` | `zig build fuzz-smoke` | Runs **`4`** deterministic seed-corpus + mutation smoke fuzz tests (`suites/fuzz/main.zig`, `<2s`). |
| `fuzz` | `zig build fuzz [-- --fuzz ...]` | Runs the **`4`** coverage-guided fuzz targets (`suites/fuzz/main.zig`), forwarding extra args after `--`. |
| `test-cabi` | `zig build test-cabi [-- --filter ...]` | Compiles `suites/c_abi/cabi_suite.c` (`-std=c11 -Wall -Wextra -Werror`) against static `libwebgrep.a` + `webgrep.h` and runs all **`17`** functional sections (**`60/60`** functions, `0`-leak check + OOM rollback). |
| `test-cabi-shared` | `zig build test-cabi-shared` | Compiles and runs `cabi_suite.c` with `-DWEBGREP_SHARED` linked against shared `webgrep-shared` (`libwebgrep.so`/`.dylib`/`.dll`). |
| `test-cabi-asan` | `zig build test-cabi-asan` | Compiles and runs `cabi_suite.c` with C sanitizer instrumentation (`-Dsanitize-c=true`, `-Dlink-libc=true`). |
| `test-tsan` | `zig build test-tsan` | Runs all **`53`** Zig tests (`49` conformance + `4` property) and the **`17`**-section C11 ABI suite under ThreadSanitizer. |
| `bench-cabi` | `zig build bench-cabi -Doptimize=ReleaseFast` | Runs `cabi-suite --bench` (**`18/18`** sections including FFI throughput); hard-guarded to require `-Doptimize=ReleaseFast`. |
| `bench-micro` | `zig build bench-micro -Doptimize=ReleaseFast` | Builds, installs, and runs `suites/zig_micro/main.zig` (**`61`** benchmarks; hard-guarded to require `-Doptimize=ReleaseFast`; forwards `--quick`, `--min-round-ms`, `--filter`, `--json`). |
| `cache-ctl` | `zig build cache-ctl` | Builds and installs Linux page-cache/affinity helper `zig-out/bin/cache-ctl`. |
| `test-cache-ctl` | `zig build test-cache-ctl` | Builds `cache-ctl` and runs `run_bench.py --selftest-cache-ctl` (**`7/7`** tests: warm/cold `mincore`, `--evict-only`, `tmpfs` rejection, `exec` JSON, invalid `--cpu`). |
| `test-cli-edge` | `zig build test-cli-edge` | Builds `wg-cli` (`ReleaseFast`) and runs `suites/cli_conformance/run_cli_edge_tests.py` (**`25/25`** OS/pipe/FIFO/`EACCES`/`window_map` edge tests). |
| `test-cli-parity-fixtures` | `zig build test-cli-parity-fixtures` | Runs Tier 0 fixture CLI output-parity oracle (`--parity-only --tier fixtures`, **`62/62`** queries). |
| `test-cli-parity-full` | `zig build test-cli-parity-full` | Runs full Tier 0 + Tier 1 CLI output-parity oracle (`--parity-only`, **`119/119`** queries). |
| `bench-cli` | `zig build bench-cli [-- <args>]` | Builds `cache-ctl` (Linux) and `wg-cli` (`ReleaseFast`) and runs `suites/cli_bench/run_bench.py` (`--tier`, `--parity-only`, `--mode`, `--rounds`, `--quick`, `--include-parity-only`, `--selftest-oracle`, `--selftest-cache-ctl`, `--out-json`, `--out-md`). |
| `gen-corpus` | `zig build gen-corpus [-Dtier=standard]` | Runs `python3 gen/generate_corpus.py --tier <tier>` (`smoke`, `standard`, `large`, `all`). |
| `verify-corpus` | `zig build verify-corpus [-Dtier=all]` | Runs `python3 gen/verify_corpus.py --tier <tier>` (forwards `--check-manifest`, `--strict-compressed-hash`, `--check-queries`, `--check-repro`). |
| `check` | `zig build check` | Compile-only verification of all native Zig and C targets (`zig-conformance`, `zig-property`, `zig-fuzz`, `cabi-suite`, `cabi-suite-shared`, `bench-micro`, `wg-cli`, `cache-ctl`). |
| `check-cross` | `zig build check-cross` | Cross-compiles `suites/zig_conformance/main.zig` across **`4`** targets: `aarch64-linux-gnu` (`neon`), `aarch64-macos` (`neon`), `x86_64-windows-gnu` (`avx2`), and `s390x-linux-gnu` (Big-Endian `off`). |
| `test-all` | `zig build test-all` | Clean-clone Tier 0 verification gate: `verify-corpus --tier fixtures --check-manifest`, all 4 `x86_64` Teddy modes (`avx2`/`runtime`/`ssse3`/`off`) + `-Dmmap-windows=true`, C ABI static (`avx2` + `off`) + shared, `fuzz-smoke`, `test-cache-ctl` (Linux), `test-cli-edge`, `test-cli-parity-fixtures`, `check`, and `check-cross`. |
| `test-full` | `zig build test-full` | Full verification umbrella (requires generated Tier 1 corpus): `test-all` + `verify-corpus --tier all --check-manifest --check-queries --check-repro` + `test-cli-parity-full` + `test-tsan`. |

### Build Options

| Option | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `-Doptimize` | `Debug`, `ReleaseSafe`, `ReleaseFast`, `ReleaseSmall` | `Debug` | Required to be `ReleaseFast` for `bench-micro` and `bench-cabi` (unless `-Dallow-debug-bench=true`). |
| `-Dteddy` | `off`, `neon`, `ssse3`, `avx2`, `runtime` | Auto-detected per target | Passed through to `libwebgrep`. Automatically sets `.use_llvm = true` on `x86_64` whenever `teddy != .off` because Zig's self-hosted Debug backend does not encode `pshufb`/`vpshufb`. |
| `-Dmmap-windows` | `bool` | `false` | Maps large files in 8 MiB rolling windows (`window_map.zig`), forwarded to `libwebgrep` and `wg-cli`. |
| `-Dallow-debug-bench` | `bool` | `false` | Overrides the `ReleaseFast` guard on `bench-micro` and `bench-cabi` for debugging. |
| `-Dtier` | `fixtures`, `smoke`, `standard`, `large`, `all` | `standard` (`gen`), `all` (`verify`) | Selects corpus tier for `gen-corpus` / `verify-corpus`. |
| `-Dtest-filter` | `<substring>` | `null` | Filters Zig conformance, property, and fuzz tests. |
| `-Dsanitize-thread` | `bool` | `false` | Enables ThreadSanitizer on Zig targets, `cabi-suite`, and `libwebgrep`. |

---

## Optional Tier 3 Real-World Corpora

No network requests are ever made by default. To inspect SHA-256 pinning status offline, enforce pinned hashes via `--require-pinned`, opt into public-domain / open-licensed real-world corpora (Project Gutenberg Sherlock Holmes, IETF RFCs, Unicode 16.0 `UnicodeData.txt`), run the **`20`**-query Tier 3 catalog (`suites/queries/external_queries.json`), or view setup recipes for multi-GB scale corpora (OPUS OpenSubtitles, Pizza&Chili, Linux kernel, Loghub-2.0):

```sh
python3 scripts/fetch_real_corpora.py --list
python3 scripts/fetch_real_corpora.py --pin-status
python3 scripts/fetch_real_corpora.py --instructions
python3 scripts/fetch_real_corpora.py --fetch gutenberg-sherlock ietf-rfcs unicode-ucd --accept-licenses
python3 scripts/fetch_real_corpora.py --verify --require-pinned
zig build bench-cli -- --queries suites/queries/external_queries.json --parity-only
```

---

## Documentation

- [**Benchmark Methodology & Statistical Rigor (`docs/METHODOLOGY.md`)**](docs/METHODOLOGY.md) — Academic & industry foundations (`ripgrep`, `rebar`, `ugrep`, Hyperscan/Vectorscan, RE2/ReDoS, Kalibera & Jones, Mytkowicz), warm/cold cache protocols (`tmpfs` rejection & `--evict-only`), 4-round Thue-Morse ABBA scheduling, block-sorted parity oracle (`--selftest-oracle`), and separate uncompressed/compressed geomeans.
- [**Corpus Specification & Data-Quality Gates (`docs/CORPUS_SPEC.md`)**](docs/CORPUS_SPEC.md) — 4-tier architecture (`v1.2.0` pure-integer Irwin-Hall PRNG), synthetic anti-patterns avoided, `16`-window stratified statistical quality gates ($H_1$, $H_2$, `zstd -3`, line-length distributions, Zipf, encodings, 100% `expected_counts.json` reconciliation), and Schema `1.2` cross-platform manifests.
- [**7-Domain Scenario Coverage Matrix (`docs/SCENARIO_MATRIX.md`)**](docs/SCENARIO_MATRIX.md) — Complete mapping of `libwebgrep v0.10.3` capabilities across Zig conformance (**`49`** tests incl. `PROT_NONE` SIMD guard & `Virtual5GiBSource`), property (**`4`**), fuzz (**`4`**), **`60/60`**-function C11 ABI (**`17`** sections + `--bench`, `0`-leak & OOM rollback), **`61`** microbenchmarks, **`119`** standard + **`20`** external CLI queries, **`25`** OS CLI edge tests, and permanent `v0.10.2`/`v0.10.3` regression guards.
