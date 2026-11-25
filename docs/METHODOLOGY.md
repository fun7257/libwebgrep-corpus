# Benchmark Methodology & Experimental Rigor

This document defines the scientific methodology governing all benchmarks, conformance checks, and performance claims produced by `libwebgrep-corpus`. Every design decision is grounded in peer-reviewed systems benchmarking literature and established text-search benchmark engineering practice.

---

## 1. Authoritative Foundations & Literature Citations

| Reference | Citation / Canonical Source | Methodological Principle Adopted Here |
| :--- | :--- | :--- |
| **BurntSushi `ripgrep` Benchmarks** | Andrew Gallant, [*ripgrep is faster than {grep, ag, git grep, ucg, pt, sift}*](https://blog.burntsushi.net/ripgrep/) & [github.com/BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep) | Dual-regime evaluation combining a **recursive multi-file source tree with `.gitignore` and build artifacts** (Linux kernel / `code_tree/`) and a **large single-file corpus** (OpenSubtitles / `prose_en.txt`). Tests literal, `-i` Unicode case-folding, word boundaries, pure non-literal regexes, and shifted-literal cliffs (`Sherlock [A-Z]\w+` vs. `[A-Z]\w+ Sherlock [A-Z]\w+`). Requires strict apples-to-apples flags (`--no-config`, binary skip, ignore rules, Unicode parity). |
| **BurntSushi `rebar`** | Andrew Gallant, [*rebar: Regex Barometer*](https://github.com/BurntSushi/rebar) (`METHODOLOGY.md`, `MODELS.md`, `FORMAT.md`, `benchmarks/definitions/curated/`) | Decouples query definitions (`suites/queries/standard_queries.json`) from reusable haystacks (`corpus/`). Explicitly separates **execution models** (`compile`, `grep`, `count-spans`, `count-captures`), aggregates via **per-benchmark median + geometric mean of speed ratios**, and checks semantic parity across engines. |
| **`ugrep` Benchmarks** | Robert van Engelen, [github.com/Genivia/ugrep-benchmarks](https://github.com/Genivia/ugrep-benchmarks) & [ugrep.com](https://ugrep.com) | Quiet host, pinned compiler flags, zero user config, normalized binary handling, and first-class compressed/archive (`-z`) benchmarks. **Crucial lesson adopted**: historical `ugrep` vs. `rg` disputes stemmed from silent ASCII vs. Unicode `-w` word-boundary mismatches—our suites therefore **explicitly separate** Unicode `-w` from ASCII `-w --no-unicode` (`WEBGREP_WHOLE_WORD_UNICODE` vs. `WEBGREP_WHOLE_WORD_ASCII`). |
| **Hyperscan / Vectorscan** | Xiang Wang et al., *Hyperscan: A Fast Multi-pattern Regex Matcher for Modern CPUs*, **USENIX NSDI 2019** ([paper](https://www.usenix.org/conference/nsdi19/presentation/wang-xiang)); [github.com/VectorCamp/vectorscan](https://github.com/VectorCamp/vectorscan) (`hsbench`) | Multi-pattern DPI/IDS and secret-scanning rule sets (`4`–`1024+` patterns), SIMD scaling across ISA tiers (`off`/`ssse3`/`avx2`/`runtime`/`neon`), and **streaming chunk-boundary invariance** (feeding identical inputs across arbitrary chunk sizes such as `1 B`, `7 B`, `17 B`, `64 B`, `4 KiB`). |
| **RE2 & ReDoS Empirical Studies** | Russ Cox, [*Regular Expression Matching Can Be Simple And Fast*](https://swtch.com/~rsc/regexp/regexp1.html) & [*Regular Expression Matching in the Wild*](https://swtch.com/~rsc/regexp/regexp3.html); James C. Davis et al., *The Impact of Regular Expression Denial of Service (ReDoS) in Practice: An Empirical Study at the Ecosystem Scale*, **ACM ESEC/FSE 2018** | Evaluates worst-case $O(n)$ automata guarantees against catastrophic exponential backtracking traps (`a?^n a^n`, `(a+)+b`, Cloudflare-style WAF whitespace/tag regexes) on adversarial non-matching payloads. |
| **`memchr` & `aho-corasick`** | [github.com/BurntSushi/memchr](https://github.com/BurntSushi/memchr), [github.com/BurntSushi/aho-corasick](https://github.com/BurntSushi/aho-corasick) | Separates **oneshot** (compile + search) from **prebuilt** (steady-state search). Explicitly tests rare-byte frequency heuristics, Slim Teddy SIMD multi-literal prefilters, and **prefilter false-positive storms** triggering adaptive fallback (`TwoWay`, ghost-byte avoidance). |
| **Pizza&Chili, Silesia & Loghub** | Ferragina & Navarro, [Pizza&Chili Corpus](https://pizzachili.dcc.uchile.cl/); Deorowicz, [Silesia Corpus](http://sun.aei.polsl.pl/~sdeor/index.php?page=silesia); Zhu et al., [Loghub / Loghub-2.0](https://github.com/logpai/loghub) | Multi-domain corpus coverage spanning natural prose, source code, semi-structured JSON/HTTP/syslog records, multilingual Unicode, and binary/compressed streams. |
| **Measurement Bias Mitigation** | Todd Mytkowicz et al., *Producing Wrong Data Without Doing Anything Obviously Wrong!*, **ACM ASPLOS 2009** | Environment variables, link order, and stack/code alignment can silently shift timings by 10–20%. Our harness sanitizes the execution environment, records exact compiler/ISA/binary metadata, and avoids shell wrappers. |
| **Rigorous Statistical Evaluation** | Tomas Kalibera & Richard Jones, *Rigorous Benchmarking in Reasonable Time*, **ACM ISMM 2013** | Avoids pseudo-replication and Gaussian normality assumptions. Reports **median**, **IQR**, **MAD**, **CV%**, and **geometric mean of speed ratios with 95% non-parametric bootstrap confidence intervals**. |
| **SIMD Entropy & Branch Realism** | Daniel Lemire ([lemire.me](https://lemire.me)) & Wojciech Muła ([0x80.pl](http://0x80.pl)) | Demonstrates that uniform random bytes (entropy ~8.0) and trivially repetitive buffers distort SIMD vector-mask branch prediction and early-exit costs. Motivates our strict $H_1/H_2$/`zstd -3`/Zipf corpus quality gates. |
| **Low-Overhead Process Timing** | `hyperfine` ([github.com/sharkdp/hyperfine](https://github.com/sharkdp/hyperfine)) & Andrew Kelley's `poop` ([github.com/andrewrk/poop](https://github.com/andrewrk/poop)) | Direct `execve(2)` execution without `/bin/sh -c` spawning overhead, monotonic raw clocks (`CLOCK_MONOTONIC_RAW`), and per-process resource usage accounting (`wait4` `rusage`). |

---

## 2. Anti-Patterns Explicitly Rejected

Lessons from flawed micro-suites (e.g., `mariomka/regex-benchmark` and CLBG `regex-redux`) dictate strict prohibitions in `libwebgrep-corpus`:

1. **No 2–5 Pattern Toy Suites**: A handful of fixed patterns is trivially over-fitted. Our standardized query catalog covers ~40 curated queries across 10 categories, backed by 7-domain conformance and microbenchmark suites.
2. **No Silent Semantic Mismatches**: Comparing ASCII-only `-w` against Unicode `-w`, or ignoring `.gitignore` in one tool while honoring it in another, invalidates every speedup ratio. Every query declares explicit flags supported by both `wg-cli` and `rg 16.0.0`, and is verified by a hard output-parity oracle.
3. **No Uniform Synthetic Noise**: Copy-pasted templates (compressing >10x) or uniform random bytes (~8.0 bits/byte) are rejected automatically by `gen/verify_corpus.py`.
4. **No Shell Wrapper Noise**: Never time `sh -c "..."`. `cache-ctl exec` invokes `execve` directly after pinning CPU affinity and redirecting file descriptors.
5. **No TTY / Pipe Stdout Bottlenecks**: High-match queries piped to a terminal measure terminal emulator rendering rather than search throughput. Pure search benchmarks redirect stdout to `/dev/null` (or use `-c` / in-memory counting sinks), separating search cost from formatted output serialization.

---

## 3. Page-Cache Isolation Protocol (Warm vs. Cold)

Storage I/O and memory-mapped page faults can dominate search runtimes by an order of magnitude. Every CLI benchmark explicitly labels and controls its cache regime via `zig-out/bin/cache-ctl` (`suites/cli_bench/cache_ctl.c`):

### 3.1 Warm Page-Cache Regime (CPU & Memory-Bandwidth Bound)
1. Recursively sequential-read every target file (`cache-ctl warm <paths...>`) to populate the Linux kernel page cache.
2. Verify page residency via `mincore(2)` on a read-only `mmap` of each file (best-effort own-mapping residency report under Linux unprivileged `mincore` semantics; target `>= 99.9%` resident for corpora fitting comfortably in RAM).
3. Execute unmeasured warmup pass(es) before collecting timed iterations so branch predictors, instruction caches, and CPU frequency states stabilize.

### 3.2 Cold File-Data Cache Regime (NVMe / Disk I/O Bound)
1. Before **every** cold iteration of each candidate binary, run `cache-ctl cold <paths...>`, which recursively opens each target file and invokes:
   ```c
   posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
   ```
   (after ensuring dirty pages are clean via `fsync`/read-only corpus invariant).
2. Verify eviction immediately via `mincore(2)` (`0.0%` resident pages).
3. **Scope transparency**: Rootless `POSIX_FADV_DONTNEED` surgically evicts **file data pages** for the target inodes globally without requiring `CAP_SYS_ADMIN`, but does **not** flush kernel dentry/inode slab caches. Reports explicitly distinguish **"cold file-data cache (`POSIX_FADV_DONTNEED`)"** from privileged **`/proc/sys/vm/drop_caches=3` ("cold dentry+inode+data")**.

---

## 4. Execution Scheduling & Environmental Controls

### 4.1 ABBA Balanced Interleaving
Thermal drift, background OS daemons, and dynamic boost-clock decay bias back-to-back runs (`AAAA` then `BBBB`). For every round comparing candidate **A** (`wg-cli`) and baseline **B** (`rg`), `run_bench.py` executes balanced **ABBA** pairs:

```text
Round 1: A -> B -> B -> A
Round 2: A -> B -> B -> A
...
```

- ABBA cancels first-order linear frequency or thermal drift between **A** and **B**.
- **Known limitation**: ABBA cannot cancel a sudden step-function thermal throttling cliff. On sustained multi-minute sweeps, monitor CPU clock/temperature or insert brief cooldown intervals and inspect per-query `CV%` / `MAD/median` flags.

### 4.2 Direct `execve`, CPU Affinity & Monotonic Timing
- `cache-ctl exec --cpu <core_list> --stdout <file_or_null> -- <cmd...>`:
  - Pins single-threaded benchmarks to a fixed physical core via `sched_setaffinity(2)` to prevent cross-CCX / cross-core migration jitter.
  - Redirects stdout directly at the fd level before `execve(2)` (zero `/bin/sh` fork/exec overhead).
  - Measures wall-clock duration with `clock_gettime(CLOCK_MONOTONIC_RAW)` (immune to NTP slew adjustments).
  - Captures kernel `wait4(2)` `struct rusage` (`ru_maxrss` peak RSS in KiB, user CPU time, system CPU time).
- Single-process Zig and C ABI microbenchmarks run in `ReleaseFast` (`-Doptimize=ReleaseFast`) with explicit ISA selection (`-Dteddy=avx2|ssse3|neon|runtime|off`).

---

## 5. Workload Execution Models (`rebar` Taxonomy)

Following BurntSushi's `rebar`, `libwebgrep-corpus` separates distinct engine costs rather than conflating them into a single opaque number:

| Execution Model | What It Measures | Where Implemented |
| :--- | :--- | :--- |
| **`compile`** | Pattern parsing, AST/HIR lowering, literal/prefilter extraction, Teddy/AC/DFA construction | `suites/zig_micro/main.zig` |
| **`oneshot`** | End-to-end compile + single search over a haystack (amortization floor for short inputs) | `suites/zig_micro/main.zig`, CLI `wg-cli` / `rg` |
| **`prebuilt`** | Steady-state search throughput with pre-compiled immutable matcher (`*const Finder/Multi/Regex/RegexSet`) + reusable `Scratch` pool | `suites/zig_micro/main.zig`, `suites/c_abi/cabi_suite.c` |
| **`grep`** | Line-oriented search emitting matching lines (optionally with `-n`, `-A/-B/-C`, `-v`, `-c`) | `suites/zig_micro/main.zig`, `suites/cli_bench/run_bench.py` |
| **`count-spans`** | Exhaustive non-overlapping match span enumeration (`-o` / `LineEvent.matches`) | `suites/zig_micro/main.zig`, `suites/cli_bench/run_bench.py` |
| **`count-captures`** | Submatch capture resolution (`$1`..`$32`, named `${name}`, `-r` replacement preview) | `suites/zig_micro/main.zig`, `suites/c_abi/cabi_suite.c`, CLI `-r` |
| **`tree-walk`** | Multi-file recursive traversal, `.gitignore`/`.ignore` evaluation, file-type filtering, work-stealing parallelism (`1T` vs `8T`), `--mmap` vs `--no-mmap` | `suites/cli_bench/run_bench.py` |
| **`service-overhead`** | `Scratch` zero-alloc steady state, `AnyMatcher` / `AnyEventSink` vtable indirection, `NgramBloom` pre-screen acceleration, and C11 FFI boundary overhead (`<0.5%` target) | `suites/zig_micro/main.zig`, `suites/c_abi/cabi_suite.c` |

---

## 6. Statistical Reporting & Stability Gates

For every benchmark scenario with $N$ measured samples $\{t_1, \dots, t_N\}$:

- **Location**: Sample **median** $\tilde{t}$ (robust against OS scheduler outliers), plus **min** and **p95**.
- **Dispersion**:
  - **IQR** ($Q_3 - Q_1$)
  - **MAD** ($\text{median}(|t_i - \tilde{t}|)$)
  - **Coefficient of Variation** ($\text{CV} = \sigma / \mu \times 100\%$)
  - **Noise warning gate**: Flag any benchmark with **`CV > 3.0%`** or **`MAD / median > 2.0%`** as noisy so unstable measurements are never silently published.
- **Throughput**: $\text{MiB/s} = \frac{\text{bytes\_scanned} / 2^{20}}{\tilde{t}_{\text{sec}}}$.
- **Relative Speedup**: $r_k = \tilde{t}_{\text{baseline},k} / \tilde{t}_{\text{candidate},k}$ (`> 1.0x` indicates `libwebgrep` is faster).
- **Suite Aggregation (Kalibera & Jones)**: **Geometric mean** across $M$ benchmarks:
  $$G = \left(\prod_{k=1}^{M} r_k\right)^{1/M}$$
  paired with a **95% non-parametric bootstrap confidence interval** (resampling per-query ratios over $B \ge 2,000$ bootstrap replicates).

---

## 7. Correctness & Distortion Guards

1. **Hard Output-Parity Oracle**: Before timing any CLI query, `run_bench.py` executes both `wg-cli` and `rg` with stdout captured, canonicalizes multi-file output line ordering (when parallel scheduling can reorder files), and asserts **exact equality** of:
   - Process exit code (`0` = match, `1` = no match)
   - Line count
   - Byte count
   - SHA-256 digest of canonicalized stdout
   Any discrepancy **hard-fails** the query and excludes it from timing summaries.
2. **Dead-Code Elimination (DCE) Barriers**:
   - Zig microbenchmarks accumulate match counts and span-offset checksums into `std.mem.doNotOptimizeAway(...)`.
   - C11 FFI benchmarks accumulate results into a `volatile uint64_t` sink and assert exact expected match counts.
3. **Environment & Provenance Recording**: JSON and Markdown benchmark reports record OS kernel, CPU model & core count, Zig version, `rg` version, target ISA (`-Dteddy`), optimization mode, cache mode (`warm`/`cold`), and corpus manifest SHA-256 checksums.
