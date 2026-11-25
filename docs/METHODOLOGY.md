# Benchmark Methodology & Experimental Rigor

This document defines the scientific methodology governing all benchmarks, conformance checks, and performance claims produced by `libwebgrep-corpus`. Every design decision is grounded in peer-reviewed systems benchmarking literature and established text-search benchmark engineering practice.

---

## 1. Authoritative Foundations & Literature Citations

| Reference | Citation / Canonical Source | Methodological Principle Adopted Here |
| :--- | :--- | :--- |
| **BurntSushi `ripgrep` Benchmarks** | Andrew Gallant, [*ripgrep is faster than {grep, ag, git grep, ucg, pt, sift}*](https://blog.burntsushi.net/ripgrep/) & [github.com/BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep) | Dual-regime evaluation combining a **recursive multi-file source tree with `.gitignore` and build artifacts** (Linux kernel / `code_tree/`) and a **large single-file corpus** (OpenSubtitles / `prose_en.txt`). Tests literal, `-i` Unicode case-folding, word boundaries, pure non-literal regexes, and shifted-literal cliffs (`Sherlock [A-Z]\w+` vs. `[A-Z]\w+ Sherlock [A-Z]\w+`). Requires strict apples-to-apples flags (`--no-config`, binary skip, ignore rules, Unicode parity). |
| **BurntSushi `rebar`** | Andrew Gallant, [*rebar: Regex Barometer*](https://github.com/BurntSushi/rebar) (`METHODOLOGY.md`, `MODELS.md`, `FORMAT.md`, `benchmarks/definitions/curated/`) | Decouples query definitions (`suites/queries/standard_queries.json`, `external_queries.json`) from reusable haystacks (`corpus/`). Explicitly separates **execution models** (`compile`, `oneshot`, `prebuilt`, `grep`, `count-spans`, `count-captures`), aggregates via **per-benchmark median + geometric mean of speed ratios**, and checks semantic parity across engines. |
| **`ugrep` Benchmarks** | Robert van Engelen, [github.com/Genivia/ugrep-benchmarks](https://github.com/Genivia/ugrep-benchmarks) & [ugrep.com](https://ugrep.com) | Quiet host, pinned compiler flags, zero user config, normalized binary handling, and first-class compressed/archive (`-z`) benchmarks. **Crucial lesson adopted**: historical `ugrep` vs. `rg` disputes stemmed from silent ASCII vs. Unicode `-w` word-boundary mismatches—our suites therefore **explicitly separate** Unicode `-w` from ASCII `-w --no-unicode` (`WEBGREP_WHOLE_WORD_UNICODE` vs. `WEBGREP_WHOLE_WORD_ASCII`). |
| **Hyperscan / Vectorscan** | Xiang Wang et al., *Hyperscan: A Fast Multi-pattern Regex Matcher for Modern CPUs*, **USENIX NSDI 2019** ([paper](https://www.usenix.org/conference/nsdi19/presentation/wang-xiang)); [github.com/VectorCamp/vectorscan](https://github.com/VectorCamp/vectorscan) (`hsbench`) | Multi-pattern DPI/IDS and secret-scanning rule sets (`4`–`1024+` patterns), SIMD scaling across ISA tiers (`off`/`ssse3`/`avx2`/`runtime`/`neon`), and **streaming chunk-boundary invariance** (feeding identical inputs across arbitrary chunk sizes such as `1 B`, `7 B`, `17 B`, `64 B`, `4 KiB`, plus randomized `1..513 B` property tests). |
| **RE2 & ReDoS Empirical Studies** | Russ Cox, [*Regular Expression Matching Can Be Simple And Fast*](https://swtch.com/~rsc/regexp/regexp1.html) & [*Regular Expression Matching in the Wild*](https://swtch.com/~rsc/regexp/regexp3.html); James C. Davis et al., *The Impact of Regular Expression Denial of Service (ReDoS) in Practice: An Empirical Study at the Ecosystem Scale*, **ACM ESEC/FSE 2018** | Evaluates worst-case $O(n)$ automata guarantees against catastrophic exponential backtracking traps (`a?^n a^n`, `(a+)+b`, Cloudflare-style WAF whitespace/tag regexes) on adversarial non-matching payloads (`redos_traps.txt`, `redos_extended.txt`). |
| **`memchr` & `aho-corasick`** | [github.com/BurntSushi/memchr](https://github.com/BurntSushi/memchr), [github.com/BurntSushi/aho-corasick](https://github.com/BurntSushi/aho-corasick) | Separates **oneshot** (compile + search) from **prebuilt** (steady-state search). Explicitly tests rare-byte frequency heuristics, Slim Teddy SIMD multi-literal prefilters, and **prefilter false-positive storms** triggering adaptive fallback (`TwoWay`, ghost-byte avoidance). |
| **Pizza&Chili, Silesia & Loghub** | Ferragina & Navarro, [Pizza&Chili Corpus](https://pizzachili.dcc.uchile.cl/); Deorowicz, [Silesia Corpus](http://sun.aei.polsl.pl/~sdeor/index.php?page=silesia); Zhu et al., [Loghub / Loghub-2.0](https://github.com/logpai/loghub) | Multi-domain corpus coverage spanning natural prose, source code, semi-structured JSON/HTTP/syslog records, multilingual Unicode, and binary/compressed streams. |
| **Measurement Bias Mitigation** | Todd Mytkowicz et al., *Producing Wrong Data Without Doing Anything Obviously Wrong!*, **ACM ASPLOS 2009** | Environment variables, link order, and stack/code alignment can silently shift timings by 10–20%. Our harness sanitizes the execution environment, records exact compiler/ISA/governor/SMT/binary SHA-256 metadata, pins physical cores, and avoids shell wrappers. |
| **Rigorous Statistical Evaluation** | Tomas Kalibera & Richard Jones, *Rigorous Benchmarking in Reasonable Time*, **ACM ISMM 2013** | Avoids pseudo-replication and Gaussian normality assumptions. Reports **median**, **IQR**, **MAD**, **CV%**, and **geometric mean of speed ratios with 95% non-parametric bootstrap confidence intervals**, plus separate **uncompressed** vs. **compressed** geomeans so slow codecs never distort raw scan summaries. |
| **SIMD Entropy & Branch Realism** | Daniel Lemire ([lemire.me](https://lemire.me)) & Wojciech Muła ([0x80.pl](http://0x80.pl)) | Demonstrates that uniform random bytes (entropy ~8.0) and trivially repetitive buffers distort SIMD vector-mask branch prediction and early-exit costs. Motivates our strict 16-window stratified $H_1/H_2$/`zstd -3`/Zipf corpus quality gates. |
| **Low-Overhead Process Timing** | `hyperfine` ([github.com/sharkdp/hyperfine](https://github.com/sharkdp/hyperfine)) & Andrew Kelley's `poop` ([github.com/andrewrk/poop](https://github.com/andrewrk/poop)) | Direct `execve(2)` execution without `/bin/sh -c` spawning overhead, monotonic raw clocks (`CLOCK_MONOTONIC_RAW`), and per-process resource usage accounting (`wait4` `rusage`: `ru_maxrss`, `utime_ms`, `stime_ms`). |

---

## 2. Anti-Patterns Explicitly Rejected

Lessons from flawed micro-suites (e.g., `mariomka/regex-benchmark` and CLBG `regex-redux`) dictate strict prohibitions in `libwebgrep-corpus`:

1. **No 2–5 Pattern Toy Suites**: A handful of fixed patterns is trivially over-fitted. Our standardized query catalog (`suites/queries/standard_queries.json`) contains **`119` curated queries across `10` categories** (**`47`** benchmark queries + **`72`** parity-only queries marked `"benchmark": false`), plus **`20`** Tier 3 real-world queries (`suites/queries/external_queries.json`), **`25`** OS/pipe/FIFO/`EACCES`/`window_map` CLI edge tests, **`49`** Zig conformance tests + **`4`** property tests + **`4`** fuzz targets, **`17`** C11 ABI functional sections (`60/60` functions) + `--bench`, and **`61`** Zig in-process microbenchmarks.
2. **No Silent Semantic Mismatches**: Comparing ASCII-only `-w` against Unicode `-w`, ignoring `.gitignore` in one tool while honoring it in another, or comparing only `-c` counts while ignoring full-output `-n -b` formatting invalidates every speedup ratio. Every query declares explicit flags supported by both `wg-cli 0.10.3` and `rg 16.0.0`, and is verified by a hard block-sorted output-parity + `stderr` oracle before any timed run.
3. **No Uniform Synthetic Noise**: Copy-pasted templates (compressing >8x) or uniform random bytes (~8.0 bits/byte) are rejected automatically by `gen/verify_corpus.py`.
4. **No Shell Wrapper Noise**: Never time `sh -c "..."`. `cache-ctl exec` resolves paths, sets CPU affinity, and redirects file descriptors strictly *before* recording `t0` and calling `fork()`/`execve()`.
5. **No TTY / Pipe Stdout Bottlenecks**: High-match queries piped to a terminal measure terminal emulator rendering rather than search throughput. Pure search benchmarks redirect stdout to `/dev/null` (or use `-c` / in-memory counting sinks), separating search cost from formatted output serialization.
6. **No Accidental Debug Benchmarks or Uncalibrated Timer Noise**: `zig build bench-micro` and `zig build bench-cabi` hard-fail unless built with `-Doptimize=ReleaseFast` (overrideable only via `-Dallow-debug-bench=true`). Short in-process microbenchmarks automatically calibrate `inner_iters` to meet `--min-round-ms` (default `2.0 ms`, capped at `200,000` iterations) and report the effective `Iters` count in Markdown and JSON output.
7. **No Silent `tmpfs` Cold-Cache Lies**: `cache-ctl cold` inspects target filesystems via `fstatfs(2)` and hard-fails (`rc=3`) on `TMPFS_MAGIC`/`RAMFS_MAGIC` (unless `--allow-tmpfs` is explicitly passed) and hard-fails if post-eviction `mincore(2)` residency exceeds `1.0%`.

---

## 3. Page-Cache Isolation Protocol (Warm vs. Cold)

Storage I/O and memory-mapped page faults can dominate search runtimes by an order of magnitude. Every CLI benchmark explicitly labels and controls its cache regime via `zig-out/bin/cache-ctl` (`suites/cli_bench/cache_ctl.c`), which is itself verified by `zig build test-cache-ctl` (`python3 suites/cli_bench/run_bench.py --selftest-cache-ctl`, **`7/7`** tests):

### 3.1 Warm Page-Cache Regime (CPU & Memory-Bandwidth Bound)
1. Recursively sequential-read every target file (`cache-ctl warm <paths...>`) to populate the Linux kernel page cache.
2. Verify page residency via `mincore(2)` on a read-only `mmap` of each file (best-effort own-mapping residency report under Linux unprivileged `mincore` semantics; target `>= 99.9%` resident for corpora fitting comfortably in RAM).
3. Execute unmeasured warmup pass(es) before collecting timed iterations so branch predictors, instruction caches, and CPU frequency states stabilize.

### 3.2 Cold File-Data Cache Regime (NVMe / Disk I/O Bound)
1. **Binary pre-warming**: Before the cold loop begins, `run_bench.py` pre-warms both `wg-cli` and `rg` executable binaries so cold-cache timings isolate corpus I/O rather than cold binary page faults.
2. **Preflight filesystem & eviction verification**: Before the timed loop, `run_bench.py` executes `cache-ctl cold <paths...>`, which:
   - Checks `fstatfs(2)` and **rejects `TMPFS_MAGIC` / `RAMFS_MAGIC` with `rc=3`** (unless `--allow-tmpfs` is explicitly passed), preventing meaningless "cold" runs on RAM-backed filesystems.
   - Opens each regular file `O_RDONLY` (no bogus `fsync()` on read-only descriptors) and checks the return code of:
     ```c
     posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
     ```
   - Verifies eviction immediately via `mincore(2)` and **hard-fails if `residency_pct > 1.0%`** on non-empty regular files.
3. **Single-pass `--evict-only` timed loop**: Before **every** cold iteration of each candidate binary inside the timed loop, `run_bench.py` invokes `cache-ctl cold --evict-only <paths...>`, which evicts target file pages in one pass without performing a second `mmap`+`mincore` pass that could disturb VFS slabs.
4. **Scope transparency**: Rootless `POSIX_FADV_DONTNEED` surgically evicts **file data pages** for the target inodes globally without requiring `CAP_SYS_ADMIN`, but does **not** flush kernel dentry/inode slab caches. Reports explicitly record `cold_evict_only_loop` and distinguish **"cold file-data cache (`POSIX_FADV_DONTNEED`)"** from privileged **`/proc/sys/vm/drop_caches=3` ("cold dentry+inode+data")**.

### 3.3 Native Helper Self-Test (`zig build test-cache-ctl` — `7/7`)
`run_bench.py --selftest-cache-ctl` validates `cache-ctl` end-to-end against real disk-backed fixtures (`corpus/fixtures/boundaries/long_lines.txt`) and `/dev/shm` (when `tmpfs`):
1. `warm` achieves `>= 99.0%` `mincore(2)` residency with `0` errors.
2. `cold` evicts cleanly to `0.0%` resident pages via `POSIX_FADV_DONTNEED`.
3. `cold --evict-only` succeeds with single-pass eviction and verified `0.0%` residency.
4. `cold` rejects `tmpfs` targets with `rc=3` (and accepts `--allow-tmpfs`).
5. `exec --cpu 0` reports accurate JSON telemetry (`elapsed_ms`, `maxrss_kb`, `utime_ms`, `stime_ms`, `exit_code`) for both `exit 0` and `exit 1`.
6. Out-of-range / offline / invalid `--cpu` arguments are rejected loudly with exit code `2` (never silently falling back to CPU 0).

---

## 4. Execution Scheduling & Environmental Controls

### 4.1 4-Round Thue-Morse ABBA Balanced Interleaving
Thermal drift, background OS daemons, and dynamic boost-clock decay bias back-to-back runs (`AAAA` then `BBBB`). For every block comparing candidate **A** (`wg-cli`) and baseline **B** (`rg`), `run_bench.py` enforces **`rounds % 4 == 0`** (default `--rounds 8`, `--quick` selects `4`) and executes the 4-round Thue-Morse ABBA schedule:

```text
Round 1: A -> B
Round 2: B -> A
Round 3: B -> A
Round 4: A -> B
```

- ABBA cancels first-order linear drift, and the 4-round Thue-Morse cycle (`AB-BA-BA-AB`) cancels quadratic frequency or thermal drift between **A** and **B**.
- **Known limitation**: ABBA cannot cancel a sudden step-function thermal throttling cliff. On sustained multi-minute sweeps, monitor CPU clock/temperature or inspect per-query `CV%` / `MAD/median` flags.

### 4.2 Direct `execve`, Physical-Core CPU Affinity, Rusage Telemetry & Filter-Aware Byte Accounting
- `cache-ctl exec --cpu <core_list> --stdout <file_or_null> --stderr <file_or_null> -- <cmd...>`:
  - Resolves target binary path, pins affinity via `sched_setaffinity(2)` (checking its return code), and sets up redirected stdout/stderr descriptors strictly *before* taking `t0` and calling `fork()`/`execve(2)` (zero `/bin/sh` overhead).
  - For single-threaded queries (`threads == 1`), pins to `--cpu` (default core `2`). For multi-threaded queries (`threads > 1`), `--cpu-mt auto` reads Linux `/sys/devices/system/cpu` topology to select distinct physical cores (avoiding SMT sibling contention, e.g., `0,2,4,6,8,10,12,14`).
  - Measures wall-clock duration with `clock_gettime(CLOCK_MONOTONIC_RAW)` (immune to NTP slew adjustments).
  - Captures kernel `wait4(2)` `struct rusage` (`ru_maxrss` peak RSS in KiB, `utime_ms` user CPU ms, `stime_ms` system CPU ms) and reports medians in console output, JSON, and Markdown tables.
- **Filter-Aware `compute_target_bytes` & `--tier` Remapping**: For directory targets (such as `code_tree/`), `run_bench.py` resolves searched files via `rg --no-config --files -0` using the query's actual walk filters (`-t`, `-T`, `-g`, `--iglob`, `--hidden`, `--no-ignore`, `--max-depth`, `-u`/`-uu`/`-uuu`, `--max-filesize`) so reported `MiB/s` reflects the true searched bytes rather than ignored build artifacts. `--tier fixtures|smoke|standard|large` filters to Tier 0 fixtures or remaps `corpus/generated/standard/` to the selected generated tier.
- **Benchmark vs. Parity-Only Split**: Queries marked `"benchmark": false` (**`72`** of `119` standard queries; **`9`** of `20` external queries) are always verified by the output-parity oracle (`--parity-only` and pre-timing gate), and are skipped during default timed runs unless `--include-parity-only` is passed.
- Single-process Zig (**`61`** benchmarks) and C ABI FFI microbenchmarks (`zig build bench-cabi`) are gated to require `ReleaseFast` (`-Doptimize=ReleaseFast`) with explicit ISA selection (`-Dteddy=avx2|ssse3|neon|runtime|off`).

---

## 5. Workload Execution Models (`rebar` Taxonomy)

Following BurntSushi's `rebar`, `libwebgrep-corpus` separates distinct engine costs rather than conflating them into a single opaque number:

| Execution Model | What It Measures | Where Implemented |
| :--- | :--- | :--- |
| **`compile`** | Pattern parsing, AST/HIR lowering, literal/prefilter extraction, Teddy/AC/DFA construction | `suites/zig_micro/main.zig` |
| **`oneshot`** | End-to-end compile + single search over a haystack (amortization floor for short inputs) | `suites/zig_micro/main.zig`, CLI `wg-cli` / `rg` |
| **`prebuilt`** | Steady-state search throughput with pre-compiled immutable matcher (`*const Finder/Multi/Regex/RegexSet`) + reusable `Scratch` pool | `suites/zig_micro/main.zig`, `suites/c_abi/cabi_suite.c` |
| **`grep`** | Line-oriented search emitting matching lines (optionally with `-n`, `-b`, `-A/-B/-C`, `-v`, `-c`, `-U`, `--passthru`, encodings, compression, archives) | `suites/zig_micro/main.zig`, `suites/cli_bench/run_bench.py` |
| **`count-spans`** | Exhaustive non-overlapping match span enumeration (`-o` / `LineEvent.matches`) | `suites/zig_micro/main.zig`, `suites/cli_bench/run_bench.py` |
| **`count-captures`** | Submatch capture resolution (`$1`..`$32`, named `${name}` / `$name`, `-r` replacement preview) | `suites/zig_micro/main.zig`, `suites/c_abi/cabi_suite.c`, CLI `-r` |
| **`tree-walk`** | Multi-file recursive traversal, `.gitignore`/`.ignore` evaluation, file-type filtering, work-stealing parallelism (`1T` vs `8T`), `--mmap` vs `--no-mmap` | `suites/cli_bench/run_bench.py` |
| **`service-overhead`** | `Scratch` zero-alloc steady state, `AnyMatcher` / `AnyEventSink` vtable indirection, `NgramBloom` pre-screen acceleration, `GzipIndex`/`ZstdSeekTable` seekable probes, `searchReverseSlice`, `probeLineAtBuf`, pull iterators, intra-source parallel scaling (`countSliceParallel` / `searchSourceSliceParallel`), and C11 FFI boundary overhead (`zig build bench-cabi`) | `suites/zig_micro/main.zig`, `suites/c_abi/cabi_suite.c` |

---

## 6. Statistical Reporting & Stability Gates

For every benchmark scenario with $N$ measured samples $\{t_1, \dots, t_N\}$:

- **Location**: Sample **median** $\tilde{t}$ (robust against OS scheduler outliers), plus **min** and **p95** (and median `utime_ms`, `stime_ms`, `maxrss_kb` for CLI runs).
- **Dispersion**:
  - **IQR** ($Q_3 - Q_1$)
  - **MAD** ($\text{median}(|t_i - \tilde{t}|)$)
  - **Coefficient of Variation** ($\text{CV} = \sigma / \mu \times 100\%$)
  - **Noise warning gate**: Flag any benchmark with **`CV > 3.0%`** or **`MAD / median > 2.0%`** as noisy so unstable measurements are never silently published.
- **Throughput**: $\text{MiB/s} = \frac{\text{bytes\_scanned} / 2^{20}}{\tilde{t}_{\text{sec}}}$.
- **Relative Speedup**: $r_k = \tilde{t}_{\text{baseline},k} / \tilde{t}_{\text{candidate},k}$ (`> 1.0x` indicates `libwebgrep` is faster).
- **Suite Aggregation (Kalibera & Jones)**: **Geometric mean** across $M$ benchmarks:
  $$G = \left(\prod_{k=1}^{M} r_k\right)^{1/M}$$
  paired with a **95% non-parametric bootstrap confidence interval** (resampling per-query ratios over $B \ge 2,000$ bootstrap replicates). Both `suites/cli_bench/run_bench.py` and `suites/zig_micro/main.zig` report **separate uncompressed vs. compressed geomeans** alongside overall and per-category geomeans so codec-bound workloads never mask raw scan throughput.

---

## 7. Correctness & Distortion Guards

1. **Hard Block-Sorted Output-Parity Oracle, `stderr` Parity & `--selftest-oracle` (`10/10`)**:
   - Before timing any CLI query, `run_bench.py` executes both `wg-cli` and `rg` with stdout and stderr captured, and asserts **exact equality** of:
     - Process exit code (`0` = match, `1` = no match, `2` = error)
     - `stderr` presence parity (and `rc == 2` requires non-empty `stderr` + empty `stdout`)
     - Line count, byte count, and SHA-256 digest of canonicalized stdout
   - `canonicalize_output` splits strictly on `b"\n"` (never Python's `bytes.splitlines()`, which mangles `\r`, `\x0b`, `\x0c`, `\x1c`–`\x1e`) or `b"\x00"` for path-list `-0`/`--null` queries, raises `ValueError` if `sort_output=True` is combined with explicit `--sort`/`--sortr`, and sorts **per-file contiguous blocks** (preserving exact intra-file line order, `--\n` context separators, interleaved-block detection, and trailing-delimiter invariants). Its own invariants are verified by `python3 suites/cli_bench/run_bench.py --selftest-oracle` (**`10/10`** tests).
   - Any discrepancy **hard-fails** the query and excludes it from timing summaries. During warmup and timed iterations, every invocation's `exit_code` is also asserted against the parity-verified exit code.
2. **Dead-Code Elimination (DCE) Barriers & Match-Count Assertions**:
   - Zig microbenchmarks accumulate match counts and span-offset checksums into `std.mem.doNotOptimizeAway(&s.checksum)` and assert both non-zero/exact match counts and engine dispatch invariants (`bytes`/`pairs`/`ac`).
   - C11 FFI benchmarks accumulate results into a `volatile uint64_t` sink and assert exact expected match counts and `bytes_searched` with `0` leaks.
3. **Two-Tier Verification Umbrellas (`test-all` & `test-full`)**:
   - `zig build test-all`: Clean-clone Tier 0 gate (fixtures verify, all 4 `x86_64` Teddy modes + `-Dmmap-windows=true`, C ABI static `avx2`/`off` + shared, `fuzz-smoke`, `test-cache-ctl`, `test-cli-edge`, `test-cli-parity-fixtures`, `check`, `check-cross`).
   - `zig build test-full`: Full Tier 0 + Tier 1 gate (`test-all` + `verify-corpus --tier all --check-manifest --check-queries --check-repro` + `test-cli-parity-full` + `test-tsan`).
4. **Full Environment & Provenance Recording**: Both `suites/cli_bench/run_bench.py` and `suites/zig_micro/main.zig` emit full provenance metadata: OS kernel, CPU model & core count, CPU scaling governor & SMT status (CLI), Zig version, `wg-cli` version & SHA-256 (`wg_bin_sha256`), `rg` version, target ISA (`-Dteddy`), `-Dmmap-windows`, optimization mode, cache mode (`warm`/`cold`, `cold_evict_only_loop`), and corpus manifest SHA-256 checksums.
