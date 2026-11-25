//! Zig In-Process Microbenchmark Suite for `libwebgrep v0.10.3`.
//!
//! Adopts BurntSushi `rebar` execution models (`compile`, `oneshot`, `prebuilt`, `grep`,
//! `count-spans`, `count-captures`, `replace`) alongside engine-specific benchmarks:
//! - `Multi` 4-tier dispatch (`ByteSet`, `RarePair`, `Teddy`, `AhoCorasick`)
//! - `RegexSet` scan & multiline (`-U`) cross-line search
//! - Compression codecs (`.gz`, `.zst`, `.xz`, `.bz2`, `.lz4`)
//! - Encodings (UTF-8, GBK, GB18030, UTF-16LE, UTF-16BE, Shift_JIS, Windows-1252)
//! - Archives (`searchArchiveSlice` vs streaming `searchTarStream`, `.tar.gz` & `.zip`)
//! - Seekable compressed random access (`GzipIndex` / `ZstdSeekTable` `probeLineAt` & range)
//! - Reverse tail search (`searchSourceReverseSlice`) & zero-alloc `probeLineAtBuf`
//! - `Scratch` 0-alloc steady-state, `NgramBloom` pre-screening, `AnyMatcher`/`AnyEventSink`
//! - `SourcePull` / `ReaderPull` iterators
//! - Intra-source parallel scaling (`countSliceParallel` 1T/2T/4T/8T & `searchSourceSliceParallel` 1T/4T)
//!
//! Usage:
//!   zig build bench-micro -Doptimize=ReleaseFast -- [options]
//!
//! Options:
//!   --quick             Use `corpus/fixtures/` and reduced rounds for fast smoke runs
//!   --corpus <dir>      Override standard corpus directory (default: `corpus/generated/standard`)
//!   --filter <substr>   Run only benchmarks whose name or model contains `<substr>`
//!   --rounds <N>        Measured rounds per benchmark (default: 9, or 5 with `--quick`)
//!   --warmup <N>        Warmup rounds per benchmark (default: 2, or 1 with `--quick`)
//!   --min-round-ms <F>  Minimum target duration (ms) per timed round for adaptive calibration (default: 2.0)
//!   --json              Emit machine-readable JSON instead of Markdown table

const builtin = @import("builtin");
const std = @import("std");
const wg = @import("libwebgrep");
const bench_options = @import("bench_options");

const wg_version = "0.10.3";
const max_corpus_file_bytes: usize = 128 * 1024 * 1024;
const max_calibrated_iters: usize = 200_000;

const CliOptions = struct {
    quick: bool = false,
    json: bool = false,
    corpus_dir: []const u8 = "corpus/generated/standard",
    filter: ?[]const u8 = null,
    rounds: usize = 9,
    warmup: usize = 2,
    min_round_ms: f64 = 2.0,
};

const Provenance = struct {
    version: []const u8,
    optimize_mode: []const u8,
    zig_version: []const u8,
    arch: []const u8,
    os: []const u8,
    cpu_model: []const u8,
    cpu_features: []const u8,
    teddy: []const u8,
    mmap_windows: bool,
    owned_cpu_model: ?[]u8 = null,
    owned_cpu_features: ?[]u8 = null,

    fn detect(gpa: std.mem.Allocator, io: std.Io) !Provenance {
        var owned_model: ?[]u8 = null;
        const cpu_model: []const u8 = blk: {
            if (builtin.os.tag == .linux) {
                if (readLinuxCpuModel(gpa, io)) |m| {
                    owned_model = m;
                    break :blk m;
                }
            }
            break :blk builtin.cpu.model.name;
        };
        errdefer if (owned_model) |m| gpa.free(m);

        const feats = try formatCpuFeatures(gpa);
        return .{
            .version = wg_version,
            .optimize_mode = @tagName(builtin.mode),
            .zig_version = builtin.zig_version_string,
            .arch = @tagName(builtin.cpu.arch),
            .os = @tagName(builtin.os.tag),
            .cpu_model = cpu_model,
            .cpu_features = feats,
            .teddy = bench_options.teddy_mode,
            .mmap_windows = bench_options.mmap_windows,
            .owned_cpu_model = owned_model,
            .owned_cpu_features = feats,
        };
    }

    fn deinit(self: *Provenance, gpa: std.mem.Allocator) void {
        if (self.owned_cpu_model) |m| gpa.free(m);
        if (self.owned_cpu_features) |f| gpa.free(f);
    }
};

fn readLinuxCpuModel(gpa: std.mem.Allocator, io: std.Io) ?[]u8 {
    // /proc/cpuinfo is a procfs pseudo-file (st_size == 0), so read via streaming reader.
    const file = std.Io.Dir.openFileAbsolute(io, "/proc/cpuinfo", .{}) catch return null;
    defer file.close(io);
    var rbuf: [4096]u8 = undefined;
    var fr = file.readerStreaming(io, &rbuf);
    const raw = fr.interface.allocRemaining(gpa, .limited(256 * 1024)) catch return null;
    defer gpa.free(raw);
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "model name")) {
            if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t\r");
                if (val.len > 0) return gpa.dupe(u8, val) catch null;
            }
        }
    }
    return null;
}

fn formatCpuFeatures(gpa: std.mem.Allocator) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const appendFeat = struct {
        fn add(a: std.mem.Allocator, l: *std.ArrayList(u8), name: []const u8) !void {
            if (l.items.len > 0) try l.append(a, ',');
            try l.appendSlice(a, name);
        }
    }.add;

    switch (builtin.cpu.arch) {
        .x86_64, .x86 => {
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .sse2)) try appendFeat(gpa, &list, "sse2");
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .ssse3)) try appendFeat(gpa, &list, "ssse3");
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2)) try appendFeat(gpa, &list, "sse4.2");
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx)) try appendFeat(gpa, &list, "avx");
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) try appendFeat(gpa, &list, "avx2");
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f)) try appendFeat(gpa, &list, "avx512f");
            if (std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2)) try appendFeat(gpa, &list, "bmi2");
        },
        .aarch64 => {
            if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon)) try appendFeat(gpa, &list, "neon");
            if (std.Target.aarch64.featureSetHas(builtin.cpu.features, .sve)) try appendFeat(gpa, &list, "sve");
        },
        .wasm32, .wasm64 => {
            if (std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128)) try appendFeat(gpa, &list, "simd128");
        },
        else => {},
    }
    if (list.items.len == 0) try list.appendSlice(gpa, "baseline");
    return list.toOwnedSlice(gpa);
}

const Stats = struct {
    median_ns: f64,
    iqr_ns: f64,
    mad_ns: f64,
    cv_pct: f64,
    min_ns: f64,
    mib_per_s: f64,
    noisy: bool,
};

const BenchRow = struct {
    model: []const u8,
    name: []const u8,
    bytes: usize,
    matches: u64,
    inner_iters: usize,
    is_compressed: bool,
    stats: Stats,
    note: []const u8 = "",
};

const BenchSuite = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
    rows: std.ArrayList(BenchRow) = .empty,

    fn deinit(self: *BenchSuite) void {
        self.rows.deinit(self.gpa);
    }

    fn wants(self: *const BenchSuite, model: []const u8, name: []const u8) bool {
        const f = self.opts.filter orelse return true;
        return std.mem.find(u8, name, f) != null or std.mem.find(u8, model, f) != null;
    }

    /// Runs adaptive calibration so each timed round stays >= `min_round_ms` (eliminating
    /// sub-microsecond timer noise), then executes `warmup` unmeasured rounds and `rounds`
    /// measured rounds.
    fn run(
        self: *BenchSuite,
        model: []const u8,
        name: []const u8,
        bytes_per_iter: usize,
        min_inner_iters: usize,
        note: []const u8,
        comptime func: anytype,
        ctx: anytype,
    ) !void {
        if (!self.wants(model, name)) return;

        const target_ns: i96 = @intFromFloat(@max(1.0, self.opts.min_round_ms * 1_000_000.0));
        var inner_iters: usize = @max(@as(usize, 1), min_inner_iters);
        var last_matches: u64 = 0;

        // Adaptive calibration: scale inner_iters up until one round spans >= target_ns
        if (self.opts.min_round_ms > 0.0) {
            var cal_pass: usize = 0;
            while (cal_pass < 4) : (cal_pass += 1) {
                asm volatile ("" ::: .{ .memory = true });
                const ct0 = std.Io.Timestamp.now(self.io, .awake);
                var acc: u64 = 0;
                var k: usize = 0;
                while (k < inner_iters) : (k += 1) {
                    const m = try func(ctx);
                    acc +%= m;
                    last_matches = m;
                }
                std.mem.doNotOptimizeAway(acc);
                const ct1 = std.Io.Timestamp.now(self.io, .awake);
                const dt = @max(@as(i96, 1), ct0.durationTo(ct1).nanoseconds);
                if (dt >= target_ns or inner_iters >= max_calibrated_iters) break;

                // Multiply conservatively to reach ~1.25x target_ns
                const target_f = @as(f64, @floatFromInt(target_ns)) * 1.25;
                const dt_f = @as(f64, @floatFromInt(dt));
                const scale = @max(2.0, @ceil(target_f / dt_f));
                const next_f = @as(f64, @floatFromInt(inner_iters)) * scale;
                const next_iters: usize = if (next_f >= @as(f64, @floatFromInt(max_calibrated_iters)))
                    max_calibrated_iters
                else
                    @intFromFloat(next_f);
                if (next_iters <= inner_iters) break;
                inner_iters = next_iters;
            }
        }

        // Warmup rounds
        var w: usize = 0;
        while (w < self.opts.warmup) : (w += 1) {
            var k: usize = 0;
            while (k < inner_iters) : (k += 1) {
                const res = try func(ctx);
                std.mem.doNotOptimizeAway(res);
                last_matches = res;
            }
        }

        const samples = try self.gpa.alloc(f64, self.opts.rounds);
        defer self.gpa.free(samples);

        var r: usize = 0;
        while (r < self.opts.rounds) : (r += 1) {
            asm volatile ("" ::: .{ .memory = true });
            const t0 = std.Io.Timestamp.now(self.io, .awake);
            var acc: u64 = 0;
            var k: usize = 0;
            while (k < inner_iters) : (k += 1) {
                const m = try func(ctx);
                acc +%= m;
                last_matches = m;
            }
            std.mem.doNotOptimizeAway(acc);
            const t1 = std.Io.Timestamp.now(self.io, .awake);
            const dt_ns = t0.durationTo(t1).nanoseconds;
            const per_iter_ns = @as(f64, @floatFromInt(@max(@as(i96, 1), dt_ns))) / @as(f64, @floatFromInt(inner_iters));
            samples[r] = per_iter_ns;
        }

        const expect_zero = std.mem.eql(u8, name, "finder_miss_floor") or
            std.mem.eql(u8, name, "ngram_bloom_index_slice");
        if (expect_zero) {
            if (last_matches != 0) {
                std.debug.print("ERROR: zero-match benchmark '{s}/{s}' produced {d} matches (expected 0)\n", .{ model, name, last_matches });
                return error.UnexpectedMatchesInZeroBenchmark;
            }
        } else {
            if (last_matches == 0) {
                std.debug.print("ERROR: positive benchmark '{s}/{s}' produced 0 matches (expected > 0)\n", .{ model, name });
                return error.ZeroMatchesInPositiveBenchmark;
            }
        }

        const is_compressed = std.mem.startsWith(u8, name, "compressed_stream_") or
            std.mem.eql(u8, model, "archive");

        const st = try computeStats(self.gpa, samples, bytes_per_iter);
        try self.rows.append(self.gpa, .{
            .model = model,
            .name = name,
            .bytes = bytes_per_iter,
            .matches = last_matches,
            .inner_iters = inner_iters,
            .is_compressed = is_compressed,
            .stats = st,
            .note = note,
        });
    }
};

fn computeStats(gpa: std.mem.Allocator, raw: []const f64, bytes: usize) !Stats {
    const sorted = try gpa.dupe(f64, raw);
    defer gpa.free(sorted);
    std.mem.sort(f64, sorted, {}, std.sort.asc(f64));

    const n = sorted.len;
    const median = percentileSorted(sorted, 0.50);
    const p25 = percentileSorted(sorted, 0.25);
    const p75 = percentileSorted(sorted, 0.75);
    const iqr = p75 - p25;

    const abs_devs = try gpa.alloc(f64, n);
    defer gpa.free(abs_devs);
    for (sorted, abs_devs) |v, *d| {
        d.* = @abs(v - median);
    }
    std.mem.sort(f64, abs_devs, {}, std.sort.asc(f64));
    const mad = percentileSorted(abs_devs, 0.50);

    var mean: f64 = 0.0;
    for (sorted) |v| mean += v;
    mean /= @as(f64, @floatFromInt(n));

    var var_sum: f64 = 0.0;
    for (sorted) |v| {
        const diff = v - mean;
        var_sum += diff * diff;
    }
    const denom: f64 = if (n > 1) @as(f64, @floatFromInt(n - 1)) else 1.0;
    const stddev = @sqrt(var_sum / denom);
    const cv_pct = if (mean > 0.0) (stddev / mean) * 100.0 else 0.0;

    const secs = median / 1e9;
    const mib_per_s = if (bytes > 0 and secs > 0.0)
        (@as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0)) / secs
    else
        0.0;

    return .{
        .median_ns = median,
        .iqr_ns = iqr,
        .mad_ns = mad,
        .cv_pct = cv_pct,
        .min_ns = sorted[0],
        .mib_per_s = mib_per_s,
        .noisy = cv_pct > 3.0,
    };
}

fn percentileSorted(sorted: []const f64, p: f64) f64 {
    if (sorted.len == 0) return 0.0;
    if (sorted.len == 1) return sorted[0];
    const pos = p * @as(f64, @floatFromInt(sorted.len - 1));
    const lo: usize = @intFromFloat(@floor(pos));
    const hi: usize = @min(sorted.len - 1, lo + 1);
    const frac = pos - @as(f64, @floatFromInt(lo));
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

const LoadedCorpora = struct {
    gpa: std.mem.Allocator,
    using_standard: bool,
    prose: []u8,
    logs: []u8,
    multi_utf8: []u8,
    multi_gbk: []u8,
    multi_u16le: []u8,
    multi_u16be: []u8,
    shift_jis: []u8,
    win1252: []u8,
    adversarial: []u8,
    multiline: []u8,
    redos: []u8,
    sample_plain: []u8,
    sample_gz: []u8,
    sample_mm_gz: []u8,
    sample_zst: []u8,
    sample_xz: []u8,
    sample_bz2: []u8,
    sample_lz4: []u8,
    archive_targz: []u8,
    archive_zip: []u8,

    fn load(gpa: std.mem.Allocator, io: std.Io, opts: CliOptions) !LoadedCorpora {
        const using_standard = !opts.quick;

        const prose = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "prose_en.txt")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt");
        errdefer gpa.free(prose);

        // In --quick mode, synthesize realistic NDJSON log traffic rather than falling back to English prose
        // so ISO-date, log-level alternation, and capture/replacement benchmarks always match realistically.
        const logs = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "logs_ndjson.jsonl")
        else
            try buildSyntheticQuickLogs(gpa, 512);
        errdefer gpa.free(logs);

        const multi_utf8 = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "multilingual_utf8.txt")
        else
            try readRequired(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
        errdefer gpa.free(multi_utf8);

        const multi_gbk = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "multilingual_gbk.txt")
        else
            try readRequired(gpa, io, "corpus/fixtures/encodings/gbk_sample.txt");
        errdefer gpa.free(multi_gbk);

        const multi_u16le = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "multilingual_utf16le.txt")
        else
            try readRequired(gpa, io, "corpus/fixtures/encodings/utf16le_bom.txt");
        errdefer gpa.free(multi_u16le);

        const multi_u16be = try readRequired(gpa, io, "corpus/fixtures/encodings/utf16be_bom.txt");
        errdefer gpa.free(multi_u16be);

        const shift_jis = try readRequired(gpa, io, "corpus/fixtures/encodings/shift_jis.txt");
        errdefer gpa.free(shift_jis);

        const win1252 = try readRequired(gpa, io, "corpus/fixtures/encodings/windows1252.txt");
        errdefer gpa.free(win1252);

        const adversarial = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "adversarial_prefilter.txt")
        else
            try readRequired(gpa, io, "corpus/fixtures/adversarial/prefilter_fp_trap.txt");
        errdefer gpa.free(adversarial);

        const multiline = try readRequired(gpa, io, "corpus/fixtures/adversarial/multiline_blocks.txt");
        errdefer gpa.free(multiline);

        const redos = try readRequired(gpa, io, "corpus/fixtures/adversarial/redos_traps.txt");
        errdefer gpa.free(redos);

        const sample_plain = try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt");
        errdefer gpa.free(sample_plain);

        const sample_gz = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.gz")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt.gz");
        errdefer gpa.free(sample_gz);

        const sample_mm_gz = try readRequired(gpa, io, "corpus/fixtures/compressed/sample_multimember.txt.gz");
        errdefer gpa.free(sample_mm_gz);

        const sample_zst = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.zst")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt.zst");
        errdefer gpa.free(sample_zst);

        const sample_xz = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.xz")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt.xz");
        errdefer gpa.free(sample_xz);

        const sample_bz2 = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.bz2")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt.bz2");
        errdefer gpa.free(sample_bz2);

        const sample_lz4 = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.lz4")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/sample.txt.lz4");
        errdefer gpa.free(sample_lz4);

        const archive_targz = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/code_bundle.tar.gz")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/archive.tar.gz");
        errdefer gpa.free(archive_targz);

        const archive_zip = if (using_standard)
            try readJoinedRequired(gpa, io, opts.corpus_dir, "compressed_standard/code_bundle.zip")
        else
            try readRequired(gpa, io, "corpus/fixtures/compressed/archive.zip");
        errdefer gpa.free(archive_zip);

        return .{
            .gpa = gpa,
            .using_standard = using_standard,
            .prose = prose,
            .logs = logs,
            .multi_utf8 = multi_utf8,
            .multi_gbk = multi_gbk,
            .multi_u16le = multi_u16le,
            .multi_u16be = multi_u16be,
            .shift_jis = shift_jis,
            .win1252 = win1252,
            .adversarial = adversarial,
            .multiline = multiline,
            .redos = redos,
            .sample_plain = sample_plain,
            .sample_gz = sample_gz,
            .sample_mm_gz = sample_mm_gz,
            .sample_zst = sample_zst,
            .sample_xz = sample_xz,
            .sample_bz2 = sample_bz2,
            .sample_lz4 = sample_lz4,
            .archive_targz = archive_targz,
            .archive_zip = archive_zip,
        };
    }

    fn deinit(self: *LoadedCorpora) void {
        self.gpa.free(self.prose);
        self.gpa.free(self.logs);
        self.gpa.free(self.multi_utf8);
        self.gpa.free(self.multi_gbk);
        self.gpa.free(self.multi_u16le);
        self.gpa.free(self.multi_u16be);
        self.gpa.free(self.shift_jis);
        self.gpa.free(self.win1252);
        self.gpa.free(self.adversarial);
        self.gpa.free(self.multiline);
        self.gpa.free(self.redos);
        self.gpa.free(self.sample_plain);
        self.gpa.free(self.sample_gz);
        self.gpa.free(self.sample_mm_gz);
        self.gpa.free(self.sample_zst);
        self.gpa.free(self.sample_xz);
        self.gpa.free(self.sample_bz2);
        self.gpa.free(self.sample_lz4);
        self.gpa.free(self.archive_targz);
        self.gpa.free(self.archive_zip);
    }
};

fn buildSyntheticQuickLogs(gpa: std.mem.Allocator, lines: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const levels = [_][]const u8{ "INFO", "INFO", "INFO", "WARN", "ERROR", "FATAL", "INFO", "TIMEOUT" };
    const svcs = [_][]const u8{ "auth", "gateway", "search", "ingest", "billing", "index" };
    const codes = [_]u16{ 200, 201, 204, 429, 503, 500, 200, 504 };
    var line_buf: [256]u8 = undefined;
    for (0..lines) |i| {
        const lv = levels[i % levels.len];
        const svc = svcs[(i * 3 + 1) % svcs.len];
        const code = codes[i % codes.len];
        const day: usize = 1 + (i % 28);
        const hr: usize = i % 24;
        const mn: usize = (i * 7) % 60;
        const sc: usize = (i * 13) % 60;
        const row = try std.fmt.bufPrint(
            &line_buf,
            "{{\"ts\":\"2026-11-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z\",\"level\":\"{s}\",\"svc\":\"{s}\",\"req\":\"{x:0>8}-{x:0>4}\",\"status\":{d}}}\n",
            .{ day, hr, mn, sc, lv, svc, 0xdead0000 +% i, 0x1000 +% (i % 4096), code },
        );
        try out.appendSlice(gpa, row);
    }
    return out.toOwnedSlice(gpa);
}

fn readJoinedRequired(gpa: std.mem.Allocator, io: std.Io, dir: []const u8, rel: []const u8) ![]u8 {
    const joined = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ dir, rel });
    defer gpa.free(joined);
    return std.Io.Dir.cwd().readFileAlloc(io, joined, gpa, .limited(max_corpus_file_bytes)) catch |err| switch (err) {
        error.FileNotFound => {
            std.debug.print(
                "ERROR: missing required standard corpus file '{s}'.\n" ++
                    "       Run 'zig build gen-corpus' to generate Tier 1 corpus, or pass '--quick' to benchmark against Tier 0 fixtures.\n",
                .{joined},
            );
            return error.MissingStandardCorpus;
        },
        else => return err,
    };
}

fn readRequired(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_corpus_file_bytes)) catch |err| switch (err) {
        error.FileNotFound => {
            std.debug.print("ERROR: missing required corpus fixture '{s}'.\n", .{path});
            return error.MissingCorpusFixture;
        },
        else => return err,
    };
}

const CountSink = struct {
    matches: u64 = 0,
    checksum: u64 = 0,

    pub fn event(self: *CountSink, ev: wg.Event) wg.Flow {
        switch (ev) {
            .match => |le| {
                self.matches += le.matches.len;
                self.checksum +%= le.absolute_offset ^ le.bytes.len;
                if (le.replaced) |rep| self.checksum +%= rep.len;
            },
            else => {},
        }
        return .cont;
    }
};

const CountingAlloc = struct {
    child: std.mem.Allocator,
    allocs: usize = 0,

    fn allocator(self: *CountingAlloc) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAlloc = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, alignment, ret_addr);
        if (p != null) self.allocs += 1;
        return p;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAlloc = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAlloc = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAlloc = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

// ============================================================================
// Benchmark Families
// ============================================================================

fn benchCompileModel(suite: *BenchSuite, pats16: []const []const u8, pats64: []const []const u8) !void {
    const gpa = suite.gpa;

    const FinderCompileCtx = struct { pat: []const u8, opts: wg.FindOptions };
    var fc_sens = FinderCompileCtx{ .pat = "Sherlock Holmes", .opts = .{} };
    try suite.run("compile", "finder_sensitive", 0, 500, "", struct {
        fn f(c: *FinderCompileCtx) !u64 {
            const x = try wg.Finder.init(c.pat, c.opts);
            std.mem.doNotOptimizeAway(x);
            return x.pattern.len;
        }
    }.f, &fc_sens);

    const MultiCompileCtx = struct { gpa: std.mem.Allocator, pats: []const []const u8 };
    var mc16 = MultiCompileCtx{ .gpa = gpa, .pats = pats16 };
    try suite.run("compile", "multi_16_teddy", 0, 20, "", struct {
        fn f(c: *MultiCompileCtx) !u64 {
            var m = try wg.Multi.init(c.gpa, c.pats, .{});
            defer m.deinit();
            return m.patterns.len;
        }
    }.f, &mc16);

    var mc64 = MultiCompileCtx{ .gpa = gpa, .pats = pats64 };
    try suite.run("compile", "multi_64_ac", 0, 10, "", struct {
        fn f(c: *MultiCompileCtx) !u64 {
            var m = try wg.Multi.init(c.gpa, c.pats, .{});
            defer m.deinit();
            return m.patterns.len;
        }
    }.f, &mc64);

    const RegexCompileCtx = struct { gpa: std.mem.Allocator, pat: []const u8, opts: wg.RegexOptions };
    var rc_pre = RegexCompileCtx{ .gpa = gpa, .pat = "ERROR.*req=[0-9a-f]{8,12}", .opts = .{} };
    try suite.run("compile", "regex_prefixed", 0, 10, "", struct {
        fn f(c: *RegexCompileCtx) !u64 {
            var re = try wg.Regex.init(c.gpa, c.pat, c.opts);
            defer re.deinit();
            return 1;
        }
    }.f, &rc_pre);

    var rc_uni = RegexCompileCtx{ .gpa = gpa, .pat = "\\b\\p{L}{4,10}\\b", .opts = .{} };
    try suite.run("compile", "regex_unicode_prop", 0, 4, "", struct {
        fn f(c: *RegexCompileCtx) !u64 {
            var re = try wg.Regex.init(c.gpa, c.pat, c.opts);
            defer re.deinit();
            return 1;
        }
    }.f, &rc_uni);

    const SetCompileCtx = struct { gpa: std.mem.Allocator, pats: []const []const u8 };
    var sc32 = SetCompileCtx{ .gpa = gpa, .pats = pats64[0..32] };
    try suite.run("compile", "regex_set_32", 0, 4, "", struct {
        fn f(c: *SetCompileCtx) !u64 {
            var rs = try wg.RegexSet.init(c.gpa, c.pats, .{});
            defer rs.deinit();
            return 32;
        }
    }.f, &sc32);
}

fn benchOneshotAndPrebuilt(
    suite: *BenchSuite,
    corpora: *const LoadedCorpora,
    pats16: []const []const u8,
    pats64: []const []const u8,
) !void {
    const gpa = suite.gpa;
    const prose = corpora.prose;
    const inner_scan: usize = 1;

    // 1. Oneshot model: compile + count spans
    const OneFinderCtx = struct { hay: []const u8, pat: []const u8 };
    var of_ctx = OneFinderCtx{ .hay = prose, .pat = "Sherlock" };
    try suite.run("oneshot", "finder_sherlock", prose.len, inner_scan, "", struct {
        fn f(c: *OneFinderCtx) !u64 {
            const finder = try wg.Finder.init(c.pat, .{});
            return countAllSpans(&finder, c.hay);
        }
    }.f, &of_ctx);

    const OneRegexCtx = struct { gpa: std.mem.Allocator, hay: []const u8, pat: []const u8 };
    var or_ctx = OneRegexCtx{ .gpa = gpa, .hay = prose, .pat = "Sherlock\\s+[A-Z][a-z]+" };
    try suite.run("oneshot", "regex_sherlock_nextword", prose.len, inner_scan, "", struct {
        fn f(c: *OneRegexCtx) !u64 {
            var re = try wg.Regex.init(c.gpa, c.pat, .{});
            defer re.deinit();
            return countAllSpans(&re, c.hay);
        }
    }.f, &or_ctx);

    // 2. Prebuilt & count-spans models
    const f_sens = try wg.Finder.init("Sherlock", .{ .case = .sensitive });
    const f_icase = try wg.Finder.init("sherlock", .{ .case = .insensitive });
    const f_ucase = try wg.Finder.init("stra\u{00DF}e", .{ .case = .insensitive, .unicode_case = true });
    const f_miss = try wg.Finder.init("ZZZ_NEVER_PRESENT_TOKEN_99", .{ .case = .sensitive });

    const FScanCtx = struct { finder: *const wg.Finder, hay: []const u8 };
    var fs_sens = FScanCtx{ .finder = &f_sens, .hay = prose };
    var fs_icase = FScanCtx{ .finder = &f_icase, .hay = prose };
    var fs_miss = FScanCtx{ .finder = &f_miss, .hay = prose };
    var fs_ucase = FScanCtx{ .finder = &f_ucase, .hay = corpora.multi_utf8 };

    try suite.run("prebuilt", "finder_miss_floor", prose.len, inner_scan, "", struct {
        fn f(c: *FScanCtx) !u64 {
            return countAllSpans(c.finder, c.hay);
        }
    }.f, &fs_miss);
    try suite.run("count-spans", "finder_sensitive_prose", prose.len, inner_scan, "", struct {
        fn f(c: *FScanCtx) !u64 {
            return countAllSpans(c.finder, c.hay);
        }
    }.f, &fs_sens);
    try suite.run("count-spans", "finder_ascii_icase_prose", prose.len, inner_scan, "", struct {
        fn f(c: *FScanCtx) !u64 {
            return countAllSpans(c.finder, c.hay);
        }
    }.f, &fs_icase);
    try suite.run("count-spans", "finder_unicode_icase_utf8", corpora.multi_utf8.len, inner_scan, "", struct {
        fn f(c: *FScanCtx) !u64 {
            return countAllSpans(c.finder, c.hay);
        }
    }.f, &fs_ucase);

    // Multi engines: ByteSet, RarePair, Teddy-16, AhoCorasick-64
    // Note: {"W", "Y", "M"} are single-byte uppercase anchors present in both sample.txt and prose_en.txt.
    const pats_bytes = [_][]const u8{ "W", "Y", "M" };
    const pats_pair = [_][]const u8{ "Sherlock", "Moriarty" };
    var m_bytes = try wg.Multi.init(gpa, &pats_bytes, .{});
    defer m_bytes.deinit();
    var m_pair = try wg.Multi.init(gpa, &pats_pair, .{});
    defer m_pair.deinit();
    var m_16 = try wg.Multi.init(gpa, pats16, .{});
    defer m_16.deinit();
    var m_64 = try wg.Multi.init(gpa, pats64, .{});
    defer m_64.deinit();

    // Enforce genuine engine tier dispatch so multi_64_adversarial never silently degrades to RarePair
    if (!std.mem.eql(u8, m_bytes.engineName(), "bytes")) return error.ExpectedByteSetEngine;
    if (!std.mem.eql(u8, m_pair.engineName(), "pairs")) return error.ExpectedRarePairEngine;
    if (!std.mem.eql(u8, m_64.engineName(), "ac")) return error.ExpectedAhoCorasickEngine;

    const MScanCtx = struct { multi: *const wg.Multi, hay: []const u8 };
    var ms_bytes = MScanCtx{ .multi = &m_bytes, .hay = prose };
    var ms_pair = MScanCtx{ .multi = &m_pair, .hay = prose };
    var ms_16 = MScanCtx{ .multi = &m_16, .hay = corpora.adversarial };
    var ms_64 = MScanCtx{ .multi = &m_64, .hay = corpora.adversarial };

    try suite.run("prebuilt", "multi_byteset", prose.len, inner_scan, m_bytes.engineName(), struct {
        fn f(c: *MScanCtx) !u64 {
            return countAllSpans(c.multi, c.hay);
        }
    }.f, &ms_bytes);
    try suite.run("prebuilt", "multi_rarepair", prose.len, inner_scan, m_pair.engineName(), struct {
        fn f(c: *MScanCtx) !u64 {
            return countAllSpans(c.multi, c.hay);
        }
    }.f, &ms_pair);
    try suite.run("prebuilt", "multi_16_adversarial", corpora.adversarial.len, inner_scan, m_16.engineName(), struct {
        fn f(c: *MScanCtx) !u64 {
            return countAllSpans(c.multi, c.hay);
        }
    }.f, &ms_16);
    try suite.run("prebuilt", "multi_64_adversarial", corpora.adversarial.len, inner_scan, m_64.engineName(), struct {
        fn f(c: *MScanCtx) !u64 {
            return countAllSpans(c.multi, c.hay);
        }
    }.f, &ms_64);

    // Regex prebuilt, RegexSet scan, & ReDoS linear-time
    var re_prefix = try wg.Regex.init(gpa, "Sherlock\\s+[A-Z][a-z]+", .{});
    defer re_prefix.deinit();
    var re_alt = try wg.Regex.init(gpa, "(?:ERROR|FATAL|CRITICAL|TIMEOUT)", .{});
    defer re_alt.deinit();
    var re_litless = try wg.Regex.init(gpa, "[0-9]{4}-[0-9]{2}-[0-9]{2}", .{});
    defer re_litless.deinit();
    var re_redos = try wg.Regex.init(gpa, "(a+)+b", .{});
    defer re_redos.deinit();

    const RScanCtx = struct { re: *const wg.Regex, hay: []const u8, scratch: *wg.RegexScratch };
    var rscratch = wg.RegexScratch.init(gpa);
    defer rscratch.deinit();

    var rs_pre = RScanCtx{ .re = &re_prefix, .hay = prose, .scratch = &rscratch };
    var rs_alt = RScanCtx{ .re = &re_alt, .hay = corpora.logs, .scratch = &rscratch };
    var rs_lit = RScanCtx{ .re = &re_litless, .hay = corpora.logs, .scratch = &rscratch };
    var rs_redos = RScanCtx{ .re = &re_redos, .hay = corpora.redos, .scratch = &rscratch };

    try suite.run("count-spans", "regex_prefix_prose", prose.len, inner_scan, "", struct {
        fn f(c: *RScanCtx) !u64 {
            return countAllSpansRegex(c.re, c.hay, c.scratch);
        }
    }.f, &rs_pre);
    try suite.run("count-spans", "regex_alt_logs", corpora.logs.len, inner_scan, "", struct {
        fn f(c: *RScanCtx) !u64 {
            return countAllSpansRegex(c.re, c.hay, c.scratch);
        }
    }.f, &rs_alt);
    try suite.run("count-spans", "regex_literalless_date", corpora.logs.len, inner_scan, "", struct {
        fn f(c: *RScanCtx) !u64 {
            return countAllSpansRegex(c.re, c.hay, c.scratch);
        }
    }.f, &rs_lit);
    try suite.run("prebuilt", "regex_redos_linear_guard", corpora.redos.len, inner_scan, "O(n) DFA/NFA", struct {
        fn f(c: *RScanCtx) !u64 {
            return countAllSpansRegex(c.re, c.hay, c.scratch);
        }
    }.f, &rs_redos);

    // RegexSet simultaneous multi-regex line scan (12 log triage regexes)
    const rset_pats = [_][]const u8{
        "ERROR",
        "FATAL",
        "WARN",
        "TIMEOUT",
        "status\":50[0-9]",
        "status\":429",
        "svc\":\"auth\"",
        "svc\":\"gateway\"",
        "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}",
        "req\":\"[0-9a-f]{8}",
        "PANIC_[A-Z]+",
        "DEADLOCK_[0-9]+",
    };
    var rset = try wg.RegexSet.init(gpa, &rset_pats, .{});
    defer rset.deinit();
    const RSetCtx = struct { rs: *const wg.RegexSet, hay: []const u8 };
    var rset_ctx = RSetCtx{ .rs = &rset, .hay = corpora.logs };
    try suite.run("prebuilt", "regex_set_12_logs", corpora.logs.len, inner_scan, "12-pattern set", struct {
        fn f(c: *RSetCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "rset", c.hay, c.rs, .{
                .max_source_bytes = 64 * 1024 * 1024,
                .max_request_bytes = 64 * 1024 * 1024,
                .max_output_bytes = 64 * 1024 * 1024,
            });
            return r.matched_lines;
        }
    }.f, &rset_ctx);

    // 3. count-captures model
    var re_cap = try wg.Regex.init(gpa, "(?P<level>ERROR|WARN|INFO).*?([0-9]{3})", .{});
    defer re_cap.deinit();
    var cap_ctx = RScanCtx{ .re = &re_cap, .hay = corpora.logs, .scratch = &rscratch };
    try suite.run("count-captures", "regex_named_captures_logs", corpora.logs.len, inner_scan, "", struct {
        fn f(c: *RScanCtx) !u64 {
            var pos: usize = 0;
            var count: u64 = 0;
            var cap_sum: usize = 0;
            while (pos < c.hay.len) {
                const caps = c.re.findCapturesWithScratch(c.hay, pos, .earliest, c.scratch) orelse break;
                count += 1;
                if (caps.group(1)) |g| cap_sum +%= (g.end - g.start);
                pos = if (caps.match.end > caps.match.start) caps.match.end else caps.match.end + 1;
            }
            std.mem.doNotOptimizeAway(&cap_sum);
            return count;
        }
    }.f, &cap_ctx);
}

fn benchGrepModel(suite: *BenchSuite, corpora: *const LoadedCorpora) !void {
    const gpa = suite.gpa;
    const prose = corpora.prose;
    const inner: usize = 1;

    const f_sh = try wg.Finder.init("Sherlock", .{});
    const base_cfg = wg.SearchConfig{
        .max_source_bytes = 64 * 1024 * 1024,
        .max_request_bytes = 64 * 1024 * 1024,
        .max_output_bytes = 64 * 1024 * 1024,
        .max_decode_bytes = 32 * 1024 * 1024,
    };

    const GrepFinderCtx = struct { hay: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };

    var gf_plain = GrepFinderCtx{ .hay = prose, .finder = &f_sh, .cfg = base_cfg };
    try suite.run("grep", "slice_literal_prose", prose.len, inner, "", struct {
        fn f(c: *GrepFinderCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "p", c.hay, c.finder, c.cfg);
            std.mem.doNotOptimizeAway(&s.checksum);
            return r.matched_lines;
        }
    }.f, &gf_plain);

    // Whole-word Unicode vs ASCII explicit split (avoiding ugrep-vs-rg apples-to-oranges pitfall)
    var cfg_wu = base_cfg;
    cfg_wu.whole_word = true;
    cfg_wu.whole_word_unicode = true;
    var gf_wu = GrepFinderCtx{ .hay = prose, .finder = &f_sh, .cfg = cfg_wu };
    try suite.run("grep", "whole_word_unicode", prose.len, inner, "UTS#18", struct {
        fn f(c: *GrepFinderCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "wu", c.hay, c.finder, c.cfg);
            return r.matched_lines;
        }
    }.f, &gf_wu);

    var cfg_wa = base_cfg;
    cfg_wa.whole_word = true;
    cfg_wa.whole_word_unicode = false;
    var gf_wa = GrepFinderCtx{ .hay = prose, .finder = &f_sh, .cfg = cfg_wa };
    try suite.run("grep", "whole_word_ascii", prose.len, inner, "--no-unicode", struct {
        fn f(c: *GrepFinderCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "wa", c.hay, c.finder, c.cfg);
            return r.matched_lines;
        }
    }.f, &gf_wa);

    // Multiline (-U) cross-line regex over `corpora.multiline`
    const GrepRegexCtx = struct { hay: []const u8, re: *const wg.Regex, cfg: wg.SearchConfig };
    {
        var re_ml = try wg.Regex.init(gpa, "[A-Za-z_][A-Za-z0-9_ ]*\\{\\n[^\\}]*\\}", .{
            .multiline = true,
            .dot_all = false,
        });
        defer re_ml.deinit();
        var cfg_ml = base_cfg;
        cfg_ml.multiline = true;
        var g_ml = GrepRegexCtx{ .hay = corpora.multiline, .re = &re_ml, .cfg = cfg_ml };
        try suite.run("grep", "multiline_blocks_u", corpora.multiline.len, inner, "-U cross-line", struct {
            fn f(c: *GrepRegexCtx) !u64 {
                var s = CountSink{};
                const r = try wg.searchSourceSlice(CountSink, &s, "ml", c.hay, c.re, c.cfg);
                return r.matched_lines;
            }
        }.f, &g_ml);
    }

    // Replacement (-r) with named captures on logs
    {
        var re_rep = try wg.Regex.init(gpa, "(?P<level>ERROR|WARN|FATAL).*?(?P<code>[0-9]{3})", .{});
        defer re_rep.deinit();
        var cfg_rep = base_cfg;
        cfg_rep.allocator = gpa;
        cfg_rep.replacement = "[${level}@${code}]";
        var g_rep = GrepRegexCtx{ .hay = corpora.logs, .re = &re_rep, .cfg = cfg_rep };
        try suite.run("replace", "regex_named_replace_logs", corpora.logs.len, inner, "-r ${name}", struct {
            fn f(c: *GrepRegexCtx) !u64 {
                var s = CountSink{};
                const r = try wg.searchSourceSlice(CountSink, &s, "rep", c.hay, c.re, c.cfg);
                std.mem.doNotOptimizeAway(&s.checksum);
                return r.matched_lines;
            }
        }.f, &g_rep);
    }

    // Encoding transcoding grep: UTF-8, GBK, GB18030, UTF-16LE, UTF-16BE, Shift_JIS, Windows-1252
    var re_han = try wg.Regex.init(gpa, "\\p{Han}+", .{});
    defer re_han.deinit();

    var gr_u8 = GrepRegexCtx{ .hay = corpora.multi_utf8, .re = &re_han, .cfg = base_cfg };
    try suite.run("grep", "encoding_utf8_han", corpora.multi_utf8.len, inner, "", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "u8", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_u8);

    var cfg_gbk = base_cfg;
    cfg_gbk.encoding = .gbk;
    cfg_gbk.allocator = gpa;
    var gr_gbk = GrepRegexCtx{ .hay = corpora.multi_gbk, .re = &re_han, .cfg = cfg_gbk };
    try suite.run("grep", "encoding_gbk_transcode", corpora.multi_gbk.len, inner, "SIMD GBK", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "gbk", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_gbk);

    var cfg_gb18030 = base_cfg;
    cfg_gb18030.encoding = .gb18030;
    cfg_gb18030.allocator = gpa;
    var gr_gb18030 = GrepRegexCtx{ .hay = corpora.multi_gbk, .re = &re_han, .cfg = cfg_gb18030 };
    try suite.run("grep", "encoding_gb18030_transcode", corpora.multi_gbk.len, inner, "GB18030", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "gb18030", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_gb18030);

    var cfg_u16 = base_cfg;
    cfg_u16.encoding = .auto;
    cfg_u16.allocator = gpa;
    var gr_u16 = GrepRegexCtx{ .hay = corpora.multi_u16le, .re = &re_han, .cfg = cfg_u16 };
    try suite.run("grep", "encoding_utf16le_transcode", corpora.multi_u16le.len, inner, "SIMD UTF16LE", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "u16le", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_u16);

    var gr_u16be = GrepRegexCtx{ .hay = corpora.multi_u16be, .re = &re_han, .cfg = cfg_u16 };
    try suite.run("grep", "encoding_utf16be_transcode", corpora.multi_u16be.len, inner, "UTF16BE BOM", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "u16be", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_u16be);

    var cfg_sjis = base_cfg;
    cfg_sjis.encoding = .shift_jis;
    cfg_sjis.allocator = gpa;
    var gr_sjis = GrepRegexCtx{ .hay = corpora.shift_jis, .re = &re_han, .cfg = cfg_sjis };
    try suite.run("grep", "encoding_shift_jis_transcode", corpora.shift_jis.len, inner, "Shift_JIS", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "sjis", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_sjis);

    var re_latin = try wg.Regex.init(gpa, "[A-Za-z]{4,}", .{});
    defer re_latin.deinit();
    var cfg_w1252 = base_cfg;
    cfg_w1252.encoding = .windows1252;
    cfg_w1252.allocator = gpa;
    var gr_w1252 = GrepRegexCtx{ .hay = corpora.win1252, .re = &re_latin, .cfg = cfg_w1252 };
    try suite.run("grep", "encoding_windows1252_transcode", corpora.win1252.len, inner, "CP1252", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "w1252", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_w1252);

    // Compressed streaming grep (.gz, .zst, .xz, .bz2, .lz4)
    const CompCtx = struct { gpa: std.mem.Allocator, data: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };
    var cfg_comp = base_cfg;
    cfg_comp.compression = .auto;
    cfg_comp.max_decompressed_bytes = 64 * 1024 * 1024;

    const comp_cases = [_]struct { name: []const u8, data: []const u8 }{
        .{ .name = "compressed_stream_gzip", .data = corpora.sample_gz },
        .{ .name = "compressed_stream_zstd", .data = corpora.sample_zst },
        .{ .name = "compressed_stream_xz", .data = corpora.sample_xz },
        .{ .name = "compressed_stream_bzip2", .data = corpora.sample_bz2 },
        .{ .name = "compressed_stream_lz4", .data = corpora.sample_lz4 },
    };
    for (comp_cases) |cc| {
        if (cc.data.len == 0) return error.EmptyCompressedCorpus;
        var ctx = CompCtx{ .gpa = gpa, .data = cc.data, .finder = &f_sh, .cfg = cfg_comp };
        try suite.run("grep", cc.name, cc.data.len, inner, "compressed MiB/s", struct {
            fn f(c: *CompCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.data);
                var s = CountSink{};
                const r = try wg.searchSource(CountSink, c.gpa, &s, &rdr, "comp", c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &ctx);
    }
}

fn benchEngineSpecific(suite: *BenchSuite, corpora: *const LoadedCorpora) !void {
    const gpa = suite.gpa;
    const io = suite.io;
    const prose = corpora.prose;
    const inner: usize = 1;
    const f_sh = try wg.Finder.init("Sherlock", .{});
    const base_cfg = wg.SearchConfig{
        .max_source_bytes = 64 * 1024 * 1024,
        .max_request_bytes = 64 * 1024 * 1024,
        .max_output_bytes = 64 * 1024 * 1024,
        .buffer_size = 256 * 1024,
    };

    // 1. Scratch 0-alloc steady-state vs unpooled streaming searchSource
    {
        var ca_no = CountingAlloc{ .child = gpa };
        const StreamNoPoolCtx = struct { alloc: std.mem.Allocator, data: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };
        var snp = StreamNoPoolCtx{ .alloc = ca_no.allocator(), .data = prose, .finder = &f_sh, .cfg = base_cfg };
        try suite.run("scratch", "stream_without_scratch_pool", prose.len, inner, "allocs/call>0", struct {
            fn f(c: *StreamNoPoolCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.data);
                var s = CountSink{};
                const r = try wg.searchSource(CountSink, c.alloc, &s, &rdr, "np", c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &snp);

        var ca_yes = CountingAlloc{ .child = gpa };
        var scratch = wg.Scratch.init(ca_yes.allocator());
        defer scratch.deinit();
        var cfg_pool = base_cfg;
        cfg_pool.scratch_pool = &scratch;
        // Prime scratch pool once before resetting alloc counter
        {
            var rdr = std.Io.Reader.fixed(prose);
            var s = CountSink{};
            _ = try wg.searchSource(CountSink, ca_yes.allocator(), &s, &rdr, "prime", &f_sh, cfg_pool);
        }
        ca_yes.allocs = 0;

        var syp = StreamNoPoolCtx{ .alloc = ca_yes.allocator(), .data = prose, .finder = &f_sh, .cfg = cfg_pool };
        try suite.run("scratch", "stream_with_scratch_pool", prose.len, inner, "0-alloc steady", struct {
            fn f(c: *StreamNoPoolCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.data);
                var s = CountSink{};
                const r = try wg.searchSource(CountSink, c.alloc, &s, &rdr, "sp", c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &syp);
        if (ca_yes.allocs != 0) return error.ExpectedZeroSteadyStateAllocs;
    }

    // 2. NgramBloom indexing & pre-screening
    {
        const bcfg = wg.BloomConfig{ .bit_count = 65536, .num_hashes = 3, .ngram_len = 3, .ascii_lower = true };
        const bloom_slice = prose[0..@min(prose.len, 1024 * 1024)];
        var bloom = try wg.NgramBloom.init(gpa, bcfg);
        defer bloom.deinit();

        const BloomIdxCtx = struct { b: *wg.NgramBloom, data: []const u8 };
        var bidx = BloomIdxCtx{ .b = &bloom, .data = bloom_slice };
        try suite.run("bloom", "ngram_bloom_index_slice", bloom_slice.len, 1, "64Kbit/3-gram", struct {
            fn f(c: *BloomIdxCtx) !u64 {
                c.b.clear();
                c.b.addSlice(c.data);
                std.mem.doNotOptimizeAway(&c.b.bits[0]);
                return 0;
            }
        }.f, &bidx);

        bloom.clear();
        bloom.addSlice(bloom_slice);
        const f_absent = try wg.Finder.init("QXJ_IMPOSSIBLE_BLOOM_SKIP_99", .{});
        const BloomQueryCtx = struct { b: *const wg.NgramBloom, f_hit: *const wg.Finder, f_miss: *const wg.Finder };
        var bq = BloomQueryCtx{ .b = &bloom, .f_hit = &f_sh, .f_miss = &f_absent };
        try suite.run("bloom", "ngram_bloom_prescreen_query", 0, 2000, "hit+miss pair", struct {
            fn f(c: *BloomQueryCtx) !u64 {
                const a: u64 = @intFromBool(c.b.mayContainFinder(c.f_hit));
                const b: u64 = @intFromBool(c.b.mayContainFinder(c.f_miss));
                return a + b;
            }
        }.f, &bq);
    }

    // 3. AnyMatcher + AnyEventSink polymorphism overhead vs monomorphized direct call
    {
        const DirectCtx = struct { hay: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };
        var dctx = DirectCtx{ .hay = prose, .finder = &f_sh, .cfg = base_cfg };
        try suite.run("polymorphism", "direct_finder_monomorphized", prose.len, inner, "baseline", struct {
            fn f(c: *DirectCtx) !u64 {
                var s = CountSink{};
                const r = try wg.searchSourceSlice(CountSink, &s, "dir", c.hay, c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &dctx);

        const any_m = wg.AnyMatcher.init(wg.Finder, &f_sh);
        const AnyCtx = struct { hay: []const u8, any_m: wg.AnyMatcher, cfg: wg.SearchConfig };
        var actx = AnyCtx{ .hay = prose, .any_m = any_m, .cfg = base_cfg };
        try suite.run("polymorphism", "any_matcher_any_event_sink", prose.len, inner, "type-erased", struct {
            fn f(c: *AnyCtx) !u64 {
                var s = CountSink{};
                var any_s = wg.AnyEventSink.init(CountSink, &s);
                const r = try wg.searchSourceSlice(wg.AnyEventSink, &any_s, "any", c.hay, c.any_m, c.cfg);
                return r.matched_lines;
            }
        }.f, &actx);
    }

    // 4. Pull iterators (`SourcePull` & `ReaderPull`)
    {
        const PullCtx = struct { gpa: std.mem.Allocator, hay: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };
        var pctx = PullCtx{ .gpa = gpa, .hay = prose, .finder = &f_sh, .cfg = base_cfg };
        try suite.run("pull", "source_pull_slice", prose.len, inner, "openSourcePull", struct {
            fn f(c: *PullCtx) !u64 {
                var pull = wg.openSourcePull(c.gpa, c.finder, "sp", c.hay, c.cfg);
                defer pull.deinit();
                var matches: u64 = 0;
                while (try pull.next()) |pev| {
                    if (pev.kind == .match) matches += 1;
                }
                return matches;
            }
        }.f, &pctx);

        try suite.run("pull", "reader_pull_stream", prose.len, inner, "openReaderPull", struct {
            fn f(c: *PullCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.hay);
                var pull = try wg.openReaderPull(c.gpa, c.finder, "rp", &rdr, c.cfg);
                defer pull.deinit();
                var matches: u64 = 0;
                while (try pull.next()) |pev| {
                    if (pev.kind == .match) matches += 1;
                }
                return matches;
            }
        }.f, &pctx);
    }

    // 5. Reverse tail search (`searchSourceReverseSlice`) & zero-alloc line probe (`probeLineAtBuf`)
    {
        const RevCtx = struct { hay: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };
        var rfull = RevCtx{ .hay = prose, .finder = &f_sh, .cfg = base_cfg };
        try suite.run("reverse", "search_reverse_slice_full", prose.len, inner, "newest-first", struct {
            fn f(c: *RevCtx) !u64 {
                var s = CountSink{};
                const r = try wg.searchSourceReverseSlice(CountSink, &s, "rev", c.hay, c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &rfull);

        var cfg_tail = base_cfg;
        cfg_tail.max_results = 5;
        var rtail = RevCtx{ .hay = prose, .finder = &f_sh, .cfg = cfg_tail };
        try suite.run("reverse", "search_reverse_slice_tail5", prose.len, inner, "max_results=5", struct {
            fn f(c: *RevCtx) !u64 {
                var s = CountSink{};
                const r = try wg.searchSourceReverseSlice(CountSink, &s, "tail", c.hay, c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &rtail);

        const prose_ro: []const u8 = prose;
        const ra_prose = wg.RandomAccess.fromSlice(&prose_ro);
        const ProbeCtx = struct { ra: wg.RandomAccess, len: usize };
        var prb = ProbeCtx{ .ra = ra_prose, .len = prose.len };
        try suite.run("probe", "probe_line_at_buf_8offsets", 0, 100, "0-alloc 8 probes", struct {
            fn f(c: *ProbeCtx) !u64 {
                var buf: [4096]u8 = undefined;
                var total: u64 = 0;
                for (0..8) |i| {
                    const off: u64 = (@as(u64, c.len) * (i + 1)) / 9;
                    if (try wg.probeLineAtBuf(c.ra, off, &buf, .{})) |lp| {
                        total += lp.bytes.len;
                    }
                }
                return total;
            }
        }.f, &prb);
    }

    // 6. Archives: `searchArchiveSlice` vs constant-memory `searchTarStream` (.tar.gz & .zip)
    {
        var re_word = try wg.Regex.init(gpa, "[A-Za-z]{5,}", .{});
        defer re_word.deinit();
        const ArchCtx = struct { gpa: std.mem.Allocator, io: std.Io, data: []const u8, re: *const wg.Regex };
        if (corpora.archive_targz.len == 0) return error.EmptyArchiveCorpus;
        var ac_tgz = ArchCtx{ .gpa = gpa, .io = io, .data = corpora.archive_targz, .re = &re_word };
        try suite.run("archive", "archive_targz_slice", corpora.archive_targz.len, inner, "in-mem unpack", struct {
            fn f(c: *ArchCtx) !u64 {
                var s = CountSink{};
                const sum = try wg.searchArchiveSlice(CountSink, c.gpa, c.io, &s, c.data, c.re, .{});
                return sum.matched_lines;
            }
        }.f, &ac_tgz);

        try suite.run("archive", "archive_targz_tar_stream", corpora.archive_targz.len, inner, "O(buf) stream", struct {
            fn f(c: *ArchCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.data);
                var s = CountSink{};
                const sum = try wg.searchTarStream(CountSink, c.gpa, c.io, &s, &rdr, c.re, .{});
                return sum.matched_lines;
            }
        }.f, &ac_tgz);

        if (corpora.archive_zip.len == 0) return error.EmptyArchiveCorpus;
        var ac_zip = ArchCtx{ .gpa = gpa, .io = io, .data = corpora.archive_zip, .re = &re_word };
        try suite.run("archive", "archive_zip_slice", corpora.archive_zip.len, inner, "in-mem zip", struct {
            fn f(c: *ArchCtx) !u64 {
                var s = CountSink{};
                const sum = try wg.searchArchiveSlice(CountSink, c.gpa, c.io, &s, c.data, c.re, .{});
                return sum.matched_lines;
            }
        }.f, &ac_zip);
    }

    // 7. Seekable compressed random-access: `GzipIndex` & `ZstdSeekTable`
    {
        if (corpora.sample_mm_gz.len == 0) return error.EmptySeekableCorpus;
        {
            var gidx = try wg.GzipIndex.buildFromSlice(gpa, corpora.sample_mm_gz, 0);
            defer gidx.deinit(gpa);
            const mm_ro: []const u8 = corpora.sample_mm_gz;
            const ra_mm = wg.RandomAccess.fromSlice(&mm_ro);
            const idx_rdr = wg.IndexedGzipReader.init(gpa, ra_mm, &gidx);
            const ra_uncomp = idx_rdr.randomAccess();
            const total_sz = gidx.total_uncompressed_size;

            const GzSeekCtx = struct { gpa: std.mem.Allocator, ra: wg.RandomAccess, total: u64 };
            var gsc = GzSeekCtx{ .gpa = gpa, .ra = ra_uncomp, .total = total_sz };
            try suite.run("seekable", "gzip_index_probe_line_at", 0, 10, "O(log C) probe", struct {
                fn f(c: *GzSeekCtx) !u64 {
                    const off = (c.total * 2) / 3;
                    var lp = (try wg.probeLineAt(c.gpa, c.ra, off, .{})) orelse return 0;
                    defer lp.deinit(c.gpa);
                    return lp.bytes.len;
                }
            }.f, &gsc);
        }

        if (corpora.sample_plain.len == 0) return error.EmptySeekableCorpus;
        {
            const sz_bytes = try wg.seekable.compressSeekableZstdAlloc(gpa, corpora.sample_plain, 4096);
            defer gpa.free(sz_bytes);
            var ztbl = try wg.ZstdSeekTable.parseFromSlice(gpa, sz_bytes);
            defer ztbl.deinit(gpa);
            const sz_ro: []const u8 = sz_bytes;
            const ra_sz = wg.RandomAccess.fromSlice(&sz_ro);
            const sz_rdr = wg.SeekableZstdReader.init(gpa, ra_sz, &ztbl);
            const ra_uncomp = sz_rdr.randomAccess();

            const ZstSeekCtx = struct { gpa: std.mem.Allocator, ra: wg.RandomAccess, total: u64 };
            var zsc = ZstSeekCtx{ .gpa = gpa, .ra = ra_uncomp, .total = ztbl.total_uncompressed_size };
            try suite.run("seekable", "zstd_seek_table_probe_line_at", 0, 10, "O(log F) probe", struct {
                fn f(c: *ZstSeekCtx) !u64 {
                    const off = (c.total * 2) / 3;
                    var lp = (try wg.probeLineAt(c.gpa, c.ra, off, .{})) orelse return 0;
                    defer lp.deinit(c.gpa);
                    return lp.bytes.len;
                }
            }.f, &zsc);
        }
    }

    // 8. Intra-source parallel scaling (`countSliceParallel` 1/2/4/8T + `searchSourceSliceParallel` 1/4T)
    {
        const min_par_len: usize = 4 * 1024 * 1024;
        var owned_par: ?[]u8 = null;
        defer if (owned_par) |b| gpa.free(b);
        const par_hay: []const u8 = if (prose.len >= min_par_len) prose else blk: {
            const rep_buf = try gpa.alloc(u8, min_par_len);
            var off: usize = 0;
            while (off < rep_buf.len) {
                const n = @min(prose.len, rep_buf.len - off);
                @memcpy(rep_buf[off .. off + n], prose[0..n]);
                off += n;
            }
            owned_par = rep_buf;
            break :blk rep_buf;
        };

        const ParCtx = struct {
            gpa: std.mem.Allocator,
            io: std.Io,
            hay: []const u8,
            finder: *const wg.Finder,
            cfg: wg.SearchConfig,
            workers: u32,
        };
        const worker_counts = [_]struct { w: u32, name: []const u8 }{
            .{ .w = 1, .name = "count_slice_parallel_1t" },
            .{ .w = 2, .name = "count_slice_parallel_2t" },
            .{ .w = 4, .name = "count_slice_parallel_4t" },
            .{ .w = 8, .name = "count_slice_parallel_8t" },
        };
        for (worker_counts) |wc| {
            var pctx = ParCtx{
                .gpa = gpa,
                .io = suite.io,
                .hay = par_hay,
                .finder = &f_sh,
                .cfg = base_cfg,
                .workers = wc.w,
            };
            try suite.run("parallel", wc.name, par_hay.len, 1, "", struct {
                fn f(c: *ParCtx) !u64 {
                    const r = try wg.countSliceParallel(c.gpa, c.io, c.hay, c.finder, c.cfg, .{
                        .workers = c.workers,
                        .chunk_size = 256 * 1024,
                        .min_parallel_bytes = 512 * 1024,
                    });
                    return r.matched_lines;
                }
            }.f, &pctx);
        }

        const event_workers = [_]struct { w: u32, name: []const u8 }{
            .{ .w = 1, .name = "search_source_parallel_1t" },
            .{ .w = 4, .name = "search_source_parallel_4t" },
        };
        for (event_workers) |wc| {
            var pctx = ParCtx{
                .gpa = gpa,
                .io = suite.io,
                .hay = par_hay,
                .finder = &f_sh,
                .cfg = base_cfg,
                .workers = wc.w,
            };
            try suite.run("parallel", wc.name, par_hay.len, 1, "ordered events", struct {
                fn f(c: *ParCtx) !u64 {
                    var s = CountSink{};
                    const r = try wg.searchSourceSliceParallel(CountSink, c.gpa, c.io, &s, "par", c.hay, c.finder, c.cfg, .{
                        .workers = c.workers,
                        .chunk_size = 256 * 1024,
                        .min_parallel_bytes = 512 * 1024,
                    });
                    return r.matched_lines;
                }
            }.f, &pctx);
        }
    }
}

fn countAllSpans(matcher: anytype, hay: []const u8) u64 {
    var pos: usize = 0;
    var count: u64 = 0;
    var checksum: u64 = 0;
    while (pos < hay.len) {
        const m = matcher.find(hay, pos, .earliest) orelse break;
        count += 1;
        checksum +%= m.start ^ m.end;
        pos = if (m.end > m.start) m.end else m.end + 1;
    }
    std.mem.doNotOptimizeAway(checksum);
    return count;
}

fn countAllSpansRegex(re: *const wg.Regex, hay: []const u8, scratch: *wg.RegexScratch) u64 {
    var pos: usize = 0;
    var count: u64 = 0;
    var checksum: u64 = 0;
    while (pos < hay.len) {
        const m = re.findWithScratch(hay, pos, .earliest, scratch) orelse break;
        count += 1;
        checksum +%= m.start ^ m.end;
        pos = if (m.end > m.start) m.end else m.end + 1;
    }
    std.mem.doNotOptimizeAway(checksum);
    return count;
}

const GeomeanSummary = struct {
    overall_mib_s: f64,
    overall_count: usize,
    uncompressed_mib_s: f64,
    uncompressed_count: usize,
    compressed_mib_s: f64,
    compressed_count: usize,
};

fn computeGeomeans(rows: []const BenchRow) GeomeanSummary {
    var all_log: f64 = 0.0;
    var all_n: usize = 0;
    var uncomp_log: f64 = 0.0;
    var uncomp_n: usize = 0;
    var comp_log: f64 = 0.0;
    var comp_n: usize = 0;

    for (rows) |row| {
        if (row.stats.mib_per_s > 0.0) {
            const lg = @log(row.stats.mib_per_s);
            all_log += lg;
            all_n += 1;
            if (row.is_compressed) {
                comp_log += lg;
                comp_n += 1;
            } else {
                uncomp_log += lg;
                uncomp_n += 1;
            }
        }
    }

    return .{
        .overall_mib_s = if (all_n > 0) @exp(all_log / @as(f64, @floatFromInt(all_n))) else 0.0,
        .overall_count = all_n,
        .uncompressed_mib_s = if (uncomp_n > 0) @exp(uncomp_log / @as(f64, @floatFromInt(uncomp_n))) else 0.0,
        .uncompressed_count = uncomp_n,
        .compressed_mib_s = if (comp_n > 0) @exp(comp_log / @as(f64, @floatFromInt(comp_n))) else 0.0,
        .compressed_count = comp_n,
    };
}

fn writeJsonString(out: *std.Io.Writer, s: []const u8) !void {
    try out.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try out.writeAll("\\\""),
            '\\' => try out.writeAll("\\\\"),
            '\n' => try out.writeAll("\\n"),
            '\r' => try out.writeAll("\\r"),
            '\t' => try out.writeAll("\\t"),
            else => {
                if (c < 0x20) {
                    try out.print("\\u{x:0>4}", .{c});
                } else {
                    try out.writeByte(c);
                }
            },
        }
    }
    try out.writeByte('"');
}

fn writeMarkdown(out: *std.Io.Writer, suite: *const BenchSuite, using_standard: bool, prov: *const Provenance) !void {
    try out.print(
        "# libwebgrep v{s} Zig In-Process Microbenchmark Report\n\n" ++
            "- Build: `optimize={s}`, `zig={s}`, `teddy={s}`, `mmap_windows={}`\n" ++
            "- Host: `arch={s}`, `os={s}`, `cpu={s}`, `features={s}`\n" ++
            "- Corpus mode: `{s}`\n" ++
            "- Warmup rounds: `{d}`, Measured rounds: `{d}`, Min round target: `{d:.1} ms`\n" ++
            "- Note: `CV% > 3.0%` is flagged with `*`.\n\n" ++
            "| Model | Benchmark | Bytes | Matches | Iters | Median (ms) | IQR (ms) | MAD (ms) | CV% | Throughput (MiB/s) | Notes |\n" ++
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |\n",
        .{
            prov.version,
            prov.optimize_mode,
            prov.zig_version,
            prov.teddy,
            prov.mmap_windows,
            prov.arch,
            prov.os,
            prov.cpu_model,
            prov.cpu_features,
            if (using_standard) "standard (corpus/generated/standard)" else "quick/fixtures (corpus/fixtures)",
            suite.opts.warmup,
            suite.opts.rounds,
            suite.opts.min_round_ms,
        },
    );

    for (suite.rows.items) |row| {
        const med_ms = row.stats.median_ns / 1e6;
        const iqr_ms = row.stats.iqr_ns / 1e6;
        const mad_ms = row.stats.mad_ns / 1e6;
        const flag: []const u8 = if (row.stats.noisy) "*" else "";
        try out.print(
            "| {s} | `{s}` | {d} | {d} | {d} | {d:.4} | {d:.4} | {d:.4} | {d:.2}%{s} | {d:.1} | {s} |\n",
            .{
                row.model,
                row.name,
                row.bytes,
                row.matches,
                row.inner_iters,
                med_ms,
                iqr_ms,
                mad_ms,
                row.stats.cv_pct,
                flag,
                row.stats.mib_per_s,
                row.note,
            },
        );
    }

    const gm = computeGeomeans(suite.rows.items);
    if (gm.overall_count > 0) {
        try out.print(
            "\n**Summary**: `{d}` benchmarks executed | " ++
                "uncompressed geomean (`{d}`) = **{d:.1} MiB/s** | " ++
                "compressed geomean (`{d}`) = **{d:.1} MiB/s** | " ++
                "overall geomean (`{d}`) = **{d:.1} MiB/s**.\n",
            .{
                suite.rows.items.len,
                gm.uncompressed_count,
                gm.uncompressed_mib_s,
                gm.compressed_count,
                gm.compressed_mib_s,
                gm.overall_count,
                gm.overall_mib_s,
            },
        );
    }
}

fn writeJson(out: *std.Io.Writer, suite: *const BenchSuite, using_standard: bool, prov: *const Provenance) !void {
    const gm = computeGeomeans(suite.rows.items);
    try out.writeAll("{\"provenance\":{\"version\":");
    try writeJsonString(out, prov.version);
    try out.writeAll(",\"optimize_mode\":");
    try writeJsonString(out, prov.optimize_mode);
    try out.writeAll(",\"zig_version\":");
    try writeJsonString(out, prov.zig_version);
    try out.writeAll(",\"arch\":");
    try writeJsonString(out, prov.arch);
    try out.writeAll(",\"os\":");
    try writeJsonString(out, prov.os);
    try out.writeAll(",\"cpu_model\":");
    try writeJsonString(out, prov.cpu_model);
    try out.writeAll(",\"cpu_features\":");
    try writeJsonString(out, prov.cpu_features);
    try out.writeAll(",\"teddy\":");
    try writeJsonString(out, prov.teddy);
    try out.print(
        ",\"mmap_windows\":{}}},\"corpus_mode\":\"{s}\",\"warmup\":{d},\"rounds\":{d},\"min_round_ms\":{d:.2}," ++
            "\"summary\":{{\"benchmarks_executed\":{d},\"uncompressed_count\":{d},\"uncompressed_geomean_mib_s\":{d:.2}," ++
            "\"compressed_count\":{d},\"compressed_geomean_mib_s\":{d:.2},\"overall_count\":{d},\"overall_geomean_mib_s\":{d:.2}}}," ++
            "\"benchmarks\":[",
        .{
            prov.mmap_windows,
            if (using_standard) "standard" else "quick",
            suite.opts.warmup,
            suite.opts.rounds,
            suite.opts.min_round_ms,
            suite.rows.items.len,
            gm.uncompressed_count,
            gm.uncompressed_mib_s,
            gm.compressed_count,
            gm.compressed_mib_s,
            gm.overall_count,
            gm.overall_mib_s,
        },
    );
    for (suite.rows.items, 0..) |row, idx| {
        if (idx > 0) try out.writeByte(',');
        try out.print(
            "{{\"model\":\"{s}\",\"name\":\"{s}\",\"bytes\":{d},\"matches\":{d},\"inner_iters\":{d},\"is_compressed\":{}," ++
                "\"median_ns\":{d:.2},\"iqr_ns\":{d:.2},\"mad_ns\":{d:.2},\"cv_pct\":{d:.3}," ++
                "\"min_ns\":{d:.2},\"mib_per_s\":{d:.2},\"noisy\":{},\"note\":\"{s}\"}}",
            .{
                row.model,
                row.name,
                row.bytes,
                row.matches,
                row.inner_iters,
                row.is_compressed,
                row.stats.median_ns,
                row.stats.iqr_ns,
                row.stats.mad_ns,
                row.stats.cv_pct,
                row.stats.min_ns,
                row.stats.mib_per_s,
                row.stats.noisy,
                row.note,
            },
        );
    }
    try out.writeAll("]}\n");
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var opts = CliOptions{};
    var rounds_overridden = false;
    var warmup_overridden = false;

    var args_it = try std.process.Args.Iterator.initAllocator(init.minimal.args, gpa);
    defer args_it.deinit();
    _ = args_it.next(); // argv[0]
    while (args_it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--quick")) {
            opts.quick = true;
        } else if (std.mem.eql(u8, arg, "--json")) {
            opts.json = true;
        } else if (std.mem.eql(u8, arg, "--corpus")) {
            if (args_it.next()) |val| opts.corpus_dir = val;
        } else if (std.mem.eql(u8, arg, "--filter")) {
            if (args_it.next()) |val| opts.filter = val;
        } else if (std.mem.eql(u8, arg, "--rounds")) {
            if (args_it.next()) |val| {
                opts.rounds = try std.fmt.parseInt(usize, val, 10);
                rounds_overridden = true;
            }
        } else if (std.mem.eql(u8, arg, "--warmup")) {
            if (args_it.next()) |val| {
                opts.warmup = try std.fmt.parseInt(usize, val, 10);
                warmup_overridden = true;
            }
        } else if (std.mem.eql(u8, arg, "--min-round-ms")) {
            if (args_it.next()) |val| {
                opts.min_round_ms = try std.fmt.parseFloat(f64, val);
            }
        }
    }
    if (opts.quick) {
        if (!rounds_overridden) opts.rounds = 5;
        if (!warmup_overridden) opts.warmup = 1;
    }

    var corpora = try LoadedCorpora.load(gpa, io, opts);
    defer corpora.deinit();

    // Deterministic 16-pattern (Teddy tier) and 64-pattern (Aho-Corasick tier) sets.
    // Includes real hits present in BOTH `prefilter_fp_trap.txt` (`ERROR_CRITICAL_PANIC`,
    // `SHERLOCK_HOLMES_TRUE`) and `adversarial_prefilter.txt` (`AKIA`, `ghp_`, `sk_live_`).
    // Patterns 16..63 use completely distinct 2-byte prefixes/suffixes so `Multi` exceeds
    // RarePair's 16-rule budget and genuinely dispatches to Aho-Corasick ("ac").
    var pat_bufs: [64][16]u8 = undefined;
    var pat_slices: [64][]const u8 = undefined;
    const seed_pats = [_][]const u8{
        "ERROR_CRITICAL_PANIC", "SHERLOCK_HOLMES_TRUE", "AKIAIOSFODNN", "ghp_secret",
        "sk_live_",             "AIzaSy",               "xoxb-",        "glpat-",
        "Sherlock",             "Moriarty",             "Watson",       "deadlock",
        "overflow",             "rejected",             "sentinel",     "eyJhbGci",
    };
    const alpha_hi = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const alpha_lo = "abcdefghijklmnopqrstuvwxyz";
    const alpha_dg = "0123456789";
    for (0..64) |i| {
        if (i < seed_pats.len) {
            pat_slices[i] = seed_pats[i];
        } else {
            const j = i - seed_pats.len;
            const c0 = alpha_hi[j % alpha_hi.len];
            const c1 = alpha_lo[(j * 7 + 3) % alpha_lo.len];
            const c2 = alpha_dg[(j * 3 + 1) % alpha_dg.len];
            const c3 = alpha_hi[(j * 11 + 5) % alpha_hi.len];
            const c4 = alpha_lo[(j * 5 + 11) % alpha_lo.len];
            pat_slices[i] = try std.fmt.bufPrint(&pat_bufs[i], "{c}{c}{c}{c}{c}", .{ c0, c1, c2, c3, c4 });
        }
    }

    var suite = BenchSuite{
        .gpa = gpa,
        .io = io,
        .opts = opts,
    };
    defer suite.deinit();

    try benchCompileModel(&suite, pat_slices[0..16], pat_slices[0..64]);
    try benchOneshotAndPrebuilt(&suite, &corpora, pat_slices[0..16], pat_slices[0..64]);
    try benchGrepModel(&suite, &corpora);
    try benchEngineSpecific(&suite, &corpora);

    var prov = try Provenance.detect(gpa, io);
    defer prov.deinit(gpa);

    var stdout_buf: [64 * 1024]u8 = undefined;
    var stdout_fw = std.Io.File.stdout().writerStreaming(io, &stdout_buf);
    const out = &stdout_fw.interface;
    if (opts.json) {
        try writeJson(out, &suite, corpora.using_standard, &prov);
    } else {
        try writeMarkdown(out, &suite, corpora.using_standard, &prov);
    }
    try out.flush();
}
