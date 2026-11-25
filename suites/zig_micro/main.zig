//! Zig In-Process Microbenchmark Suite for `libwebgrep v0.10.1`.
//!
//! Adopts BurntSushi `rebar` execution models (`compile`, `oneshot`, `prebuilt`, `grep`,
//! `count-spans`, `count-captures`) alongside engine-specific benchmarks (`Scratch` 0-alloc
//! steady-state, `NgramBloom` pre-screening, `AnyMatcher`/`AnyEventSink` polymorphism overhead,
//! and intra-source parallel scaling via `countSliceParallel` / `searchSourceSliceParallel`).
//!
//! Usage:
//!   zig build bench-micro -Doptimize=ReleaseFast -- [options]
//!
//! Options:
//!   --quick           Use `corpus/fixtures/` and reduced rounds for fast smoke runs
//!   --corpus <dir>    Override standard corpus directory (default: `corpus/generated/standard`)
//!   --filter <substr> Run only benchmarks whose name or model contains `<substr>`
//!   --rounds <N>      Measured rounds per benchmark (default: 9, or 5 with `--quick`)
//!   --warmup <N>      Warmup rounds per benchmark (default: 2, or 1 with `--quick`)
//!   --json            Emit machine-readable JSON instead of Markdown table

const std = @import("std");
const wg = @import("libwebgrep");

const max_corpus_file_bytes: usize = 128 * 1024 * 1024;

const CliOptions = struct {
    quick: bool = false,
    json: bool = false,
    corpus_dir: []const u8 = "corpus/generated/standard",
    filter: ?[]const u8 = null,
    rounds: usize = 9,
    warmup: usize = 2,
};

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

    /// Runs `warmup` unmeasured rounds, then `rounds` timed rounds (each repeating `inner_iters`
    /// times so fast micro-operations stay well above timer resolution).
    fn run(
        self: *BenchSuite,
        model: []const u8,
        name: []const u8,
        bytes_per_iter: usize,
        inner_iters: usize,
        note: []const u8,
        comptime func: anytype,
        ctx: anytype,
    ) !void {
        if (!self.wants(model, name)) return;

        var last_matches: u64 = 0;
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

        const st = try computeStats(self.gpa, samples, bytes_per_iter);
        try self.rows.append(self.gpa, .{
            .model = model,
            .name = name,
            .bytes = bytes_per_iter,
            .matches = last_matches,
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
    adversarial: []u8,
    multiline: []u8,
    redos: []u8,
    sample_gz: []u8,
    sample_zst: []u8,

    fn load(gpa: std.mem.Allocator, io: std.Io, opts: CliOptions) !LoadedCorpora {
        const try_std = !opts.quick;
        const std_prose = if (try_std) try readJoinedOptional(gpa, io, opts.corpus_dir, "prose_en.txt") else null;
        const using_standard = (std_prose != null);

        const prose = std_prose orelse try readWithFallbackRepeat(gpa, io, "corpus/fixtures/compressed/sample.txt", fallback_prose_unit, 256);
        errdefer gpa.free(prose);

        const logs = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "logs_ndjson.jsonl") else null) orelse
            try readWithFallbackRepeat(gpa, io, "corpus/fixtures/compressed/sample.txt", fallback_logs_unit, 256);
        errdefer gpa.free(logs);

        const multi_utf8 = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "multilingual_utf8.txt") else null) orelse
            try readWithFallbackRepeat(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt", fallback_utf8_unit, 128);
        errdefer gpa.free(multi_utf8);

        const multi_gbk = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "multilingual_gbk.txt") else null) orelse
            try readWithFallbackRepeat(gpa, io, "corpus/fixtures/encodings/gbk_sample.txt", fallback_ascii_unit, 128);
        errdefer gpa.free(multi_gbk);

        const multi_u16le = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "multilingual_utf16le.txt") else null) orelse
            try readWithFallbackRepeat(gpa, io, "corpus/fixtures/encodings/utf16le_bom.txt", fallback_utf16le_unit, 1);
        errdefer gpa.free(multi_u16le);

        const adversarial = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "adversarial_prefilter.txt") else null) orelse
            try readWithFallbackRepeat(gpa, io, "corpus/fixtures/adversarial/prefilter_fp_trap.txt", fallback_prose_unit, 256);
        errdefer gpa.free(adversarial);

        const multiline = try readWithFallbackRepeat(gpa, io, "corpus/fixtures/adversarial/multiline_blocks.txt", fallback_multiline_unit, 64);
        errdefer gpa.free(multiline);

        const redos = try readWithFallbackRepeat(gpa, io, "corpus/fixtures/adversarial/redos_traps.txt", fallback_redos_unit, 32);
        errdefer gpa.free(redos);

        const sample_gz = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.gz") else null) orelse
            try readOptionalOrEmpty(gpa, io, "corpus/fixtures/compressed/sample.txt.gz");
        errdefer gpa.free(sample_gz);

        const sample_zst = (if (using_standard) try readJoinedOptional(gpa, io, opts.corpus_dir, "compressed_standard/prose_en_sub.txt.zst") else null) orelse
            try readOptionalOrEmpty(gpa, io, "corpus/fixtures/compressed/sample.txt.zst");
        errdefer gpa.free(sample_zst);

        return .{
            .gpa = gpa,
            .using_standard = using_standard,
            .prose = prose,
            .logs = logs,
            .multi_utf8 = multi_utf8,
            .multi_gbk = multi_gbk,
            .multi_u16le = multi_u16le,
            .adversarial = adversarial,
            .multiline = multiline,
            .redos = redos,
            .sample_gz = sample_gz,
            .sample_zst = sample_zst,
        };
    }

    fn deinit(self: *LoadedCorpora) void {
        self.gpa.free(self.prose);
        self.gpa.free(self.logs);
        self.gpa.free(self.multi_utf8);
        self.gpa.free(self.multi_gbk);
        self.gpa.free(self.multi_u16le);
        self.gpa.free(self.adversarial);
        self.gpa.free(self.multiline);
        self.gpa.free(self.redos);
        self.gpa.free(self.sample_gz);
        self.gpa.free(self.sample_zst);
    }
};

fn readJoinedOptional(gpa: std.mem.Allocator, io: std.Io, dir: []const u8, rel: []const u8) !?[]u8 {
    const joined = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ dir, rel });
    defer gpa.free(joined);
    return std.Io.Dir.cwd().readFileAlloc(io, joined, gpa, .limited(max_corpus_file_bytes)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
}

fn readOptionalOrEmpty(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_corpus_file_bytes)) catch |err| switch (err) {
        error.FileNotFound => return gpa.dupe(u8, ""),
        else => return err,
    };
}

fn readWithFallbackRepeat(
    gpa: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    unit: []const u8,
    reps: usize,
) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_corpus_file_bytes)) catch |err| switch (err) {
        error.FileNotFound => {
            const out = try gpa.alloc(u8, unit.len * reps);
            for (0..reps) |i| {
                @memcpy(out[i * unit.len .. (i + 1) * unit.len], unit);
            }
            return out;
        },
        else => return err,
    };
}

const fallback_prose_unit = "Sherlock Holmes examined the manuscript by lamplight in Baker Street, London.\n";
const fallback_logs_unit = "{\"ts\":\"2026-11-25T08:00:00Z\",\"level\":\"ERROR\",\"svc\":\"auth\",\"req\":\"0000deadbeef\",\"status\":503}\n";
const fallback_utf8_unit = "2026 WARN \u{212A}elvin caf\u{00E9} \u{4E2D}\u{6587}\u{6D4B}\u{8BD5} stra\u{00DF}e STRA\u{1E9E}E\n";
const fallback_ascii_unit = "INFO benchmark fallback text line 12345\n";
const fallback_utf16le_unit = "\xFF\xFES\x00h\x00e\x00r\x00l\x00o\x00c\x00k\x00\n\x00";
const fallback_multiline_unit = "pub const Packet = struct {\n    id: u64,\n    payload: []const u8,\n};\n";
const fallback_redos_unit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";

const CountSink = struct {
    matches: u64 = 0,
    checksum: u64 = 0,

    pub fn event(self: *CountSink, ev: wg.Event) wg.Flow {
        switch (ev) {
            .match => |le| {
                self.matches += le.matches.len;
                self.checksum +%= le.absolute_offset ^ le.bytes.len;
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
    try suite.run("compile", "finder_sensitive", 0, 2000, "", struct {
        fn f(c: *FinderCompileCtx) !u64 {
            const x = try wg.Finder.init(c.pat, c.opts);
            std.mem.doNotOptimizeAway(x);
            return x.pattern.len;
        }
    }.f, &fc_sens);

    const MultiCompileCtx = struct { gpa: std.mem.Allocator, pats: []const []const u8 };
    var mc16 = MultiCompileCtx{ .gpa = gpa, .pats = pats16 };
    try suite.run("compile", "multi_16_teddy", 0, 50, "", struct {
        fn f(c: *MultiCompileCtx) !u64 {
            var m = try wg.Multi.init(c.gpa, c.pats, .{});
            defer m.deinit();
            return m.patterns.len;
        }
    }.f, &mc16);

    var mc64 = MultiCompileCtx{ .gpa = gpa, .pats = pats64 };
    try suite.run("compile", "multi_64_ac", 0, 20, "", struct {
        fn f(c: *MultiCompileCtx) !u64 {
            var m = try wg.Multi.init(c.gpa, c.pats, .{});
            defer m.deinit();
            return m.patterns.len;
        }
    }.f, &mc64);

    const RegexCompileCtx = struct { gpa: std.mem.Allocator, pat: []const u8, opts: wg.RegexOptions };
    var rc_pre = RegexCompileCtx{ .gpa = gpa, .pat = "ERROR.*req=[0-9a-f]{8,12}", .opts = .{} };
    try suite.run("compile", "regex_prefixed", 0, 100, "", struct {
        fn f(c: *RegexCompileCtx) !u64 {
            var re = try wg.Regex.init(c.gpa, c.pat, c.opts);
            defer re.deinit();
            return 1;
        }
    }.f, &rc_pre);

    var rc_uni = RegexCompileCtx{ .gpa = gpa, .pat = "\\b\\p{L}{4,10}\\b", .opts = .{} };
    try suite.run("compile", "regex_unicode_prop", 0, 50, "", struct {
        fn f(c: *RegexCompileCtx) !u64 {
            var re = try wg.Regex.init(c.gpa, c.pat, c.opts);
            defer re.deinit();
            return 1;
        }
    }.f, &rc_uni);

    const SetCompileCtx = struct { gpa: std.mem.Allocator, pats: []const []const u8 };
    var sc32 = SetCompileCtx{ .gpa = gpa, .pats = pats64[0..32] };
    try suite.run("compile", "regex_set_32", 0, 10, "", struct {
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
    const inner_scan: usize = if (prose.len < 256 * 1024) 16 else 1;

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
    const pats_bytes = [_][]const u8{ "Q", "Z", "X" };
    const pats_pair = [_][]const u8{ "Sherlock", "Moriarty" };
    var m_bytes = try wg.Multi.init(gpa, &pats_bytes, .{});
    defer m_bytes.deinit();
    var m_pair = try wg.Multi.init(gpa, &pats_pair, .{});
    defer m_pair.deinit();
    var m_16 = try wg.Multi.init(gpa, pats16, .{});
    defer m_16.deinit();
    var m_64 = try wg.Multi.init(gpa, pats64, .{});
    defer m_64.deinit();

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

    // Regex prebuilt & ReDoS linear-time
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
    try suite.run("prebuilt", "regex_redos_linear_guard", corpora.redos.len, 8, "O(n) DFA/NFA", struct {
        fn f(c: *RScanCtx) !u64 {
            return countAllSpansRegex(c.re, c.hay, c.scratch);
        }
    }.f, &rs_redos);

    // 3. count-captures model
    var re_cap = try wg.Regex.init(gpa, "(?P<level>ERROR|WARN|INFO).*?([0-9]{3})", .{});
    defer re_cap.deinit();
    var cap_ctx = RScanCtx{ .re = &re_cap, .hay = corpora.logs, .scratch = &rscratch };
    try suite.run("count-captures", "regex_named_captures_logs", corpora.logs.len, inner_scan, "", struct {
        fn f(c: *RScanCtx) !u64 {
            var pos: usize = 0;
            var count: u64 = 0;
            while (pos < c.hay.len) {
                const caps = c.re.findCapturesWithScratch(c.hay, pos, .earliest, c.scratch) orelse break;
                count += 1;
                if (caps.group(1) != null) count +%= 0;
                pos = if (caps.match.end > caps.match.start) caps.match.end else caps.match.end + 1;
            }
            return count;
        }
    }.f, &cap_ctx);
}

fn benchGrepModel(suite: *BenchSuite, corpora: *const LoadedCorpora) !void {
    const gpa = suite.gpa;
    const prose = corpora.prose;
    const inner: usize = if (prose.len < 256 * 1024) 8 else 1;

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
            return r.matched_lines ^ (s.checksum & 0);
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

    // Encoding transcoding grep: UTF-8 vs GBK vs UTF-16LE
    var re_han = try wg.Regex.init(gpa, "\\p{Han}+", .{});
    defer re_han.deinit();
    const GrepRegexCtx = struct { hay: []const u8, re: *const wg.Regex, cfg: wg.SearchConfig };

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

    var cfg_u16 = base_cfg;
    cfg_u16.encoding = .auto;
    cfg_u16.allocator = gpa;
    var gr_u16 = GrepRegexCtx{ .hay = corpora.multi_u16le, .re = &re_han, .cfg = cfg_u16 };
    try suite.run("grep", "encoding_utf16le_transcode", corpora.multi_u16le.len, inner, "SIMD UTF16LE", struct {
        fn f(c: *GrepRegexCtx) !u64 {
            var s = CountSink{};
            const r = try wg.searchSourceSlice(CountSink, &s, "u16", c.hay, c.re, c.cfg);
            return r.matched_lines;
        }
    }.f, &gr_u16);

    // Compressed streaming grep (.gz and .zst)
    const CompCtx = struct { gpa: std.mem.Allocator, data: []const u8, finder: *const wg.Finder, cfg: wg.SearchConfig };
    var cfg_comp = base_cfg;
    cfg_comp.compression = .auto;
    cfg_comp.max_decompressed_bytes = 64 * 1024 * 1024;

    if (corpora.sample_gz.len > 0) {
        var cg = CompCtx{ .gpa = gpa, .data = corpora.sample_gz, .finder = &f_sh, .cfg = cfg_comp };
        try suite.run("grep", "compressed_stream_gzip", corpora.sample_gz.len, inner, "raw MiB/s", struct {
            fn f(c: *CompCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.data);
                var s = CountSink{};
                const r = try wg.searchSource(CountSink, c.gpa, &s, &rdr, "gz", c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &cg);
    }
    if (corpora.sample_zst.len > 0) {
        var cz = CompCtx{ .gpa = gpa, .data = corpora.sample_zst, .finder = &f_sh, .cfg = cfg_comp };
        try suite.run("grep", "compressed_stream_zstd", corpora.sample_zst.len, inner, "raw MiB/s", struct {
            fn f(c: *CompCtx) !u64 {
                var rdr = std.Io.Reader.fixed(c.data);
                var s = CountSink{};
                const r = try wg.searchSource(CountSink, c.gpa, &s, &rdr, "zst", c.finder, c.cfg);
                return r.matched_lines;
            }
        }.f, &cz);
    }
}

fn benchEngineSpecific(suite: *BenchSuite, corpora: *const LoadedCorpora) !void {
    const gpa = suite.gpa;
    const prose = corpora.prose;
    const inner: usize = if (prose.len < 256 * 1024) 8 else 1;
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
                return c.b.bits[0];
            }
        }.f, &bidx);

        bloom.clear();
        bloom.addSlice(bloom_slice);
        const f_absent = try wg.Finder.init("QXJ_IMPOSSIBLE_BLOOM_SKIP_99", .{});
        const BloomQueryCtx = struct { b: *const wg.NgramBloom, f_hit: *const wg.Finder, f_miss: *const wg.Finder };
        var bq = BloomQueryCtx{ .b = &bloom, .f_hit = &f_sh, .f_miss = &f_absent };
        try suite.run("bloom", "ngram_bloom_prescreen_query", 0, 10000, "hit+miss pair", struct {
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

    // 4. Intra-source parallel scaling (1, 2, 4, 8 workers)
    {
        // Ensure at least 4 MiB buffer when in quick/fixture mode so parallel workers have real chunks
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

fn writeMarkdown(out: *std.Io.Writer, suite: *const BenchSuite, using_standard: bool) !void {
    try out.print(
        "# libwebgrep Zig In-Process Microbenchmark Report\n\n" ++
            "- Corpus mode: `{s}`\n" ++
            "- Warmup rounds: `{d}`, Measured rounds: `{d}`\n" ++
            "- Note: `CV% > 3.0%` is flagged with `*`.\n\n" ++
            "| Model | Benchmark | Bytes | Matches | Median (ms) | IQR (ms) | MAD (ms) | CV% | Throughput (MiB/s) | Notes |\n" ++
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |\n",
        .{
            if (using_standard) "standard (corpus/generated/standard)" else "quick/fixtures (corpus/fixtures)",
            suite.opts.warmup,
            suite.opts.rounds,
        },
    );

    var log_sum: f64 = 0.0;
    var tp_count: usize = 0;

    for (suite.rows.items) |row| {
        const med_ms = row.stats.median_ns / 1e6;
        const iqr_ms = row.stats.iqr_ns / 1e6;
        const mad_ms = row.stats.mad_ns / 1e6;
        const flag: []const u8 = if (row.stats.noisy) "*" else "";
        if (row.stats.mib_per_s > 0.0) {
            log_sum += @log(row.stats.mib_per_s);
            tp_count += 1;
        }
        try out.print(
            "| {s} | `{s}` | {d} | {d} | {d:.4} | {d:.4} | {d:.4} | {d:.2}%{s} | {d:.1} | {s} |\n",
            .{
                row.model,
                row.name,
                row.bytes,
                row.matches,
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

    if (tp_count > 0) {
        const geomean = @exp(log_sum / @as(f64, @floatFromInt(tp_count)));
        try out.print("\n**Summary**: `{d}` benchmarks executed, throughput geometric mean = **{d:.1} MiB/s**.\n", .{
            suite.rows.items.len,
            geomean,
        });
    }
}

fn writeJson(out: *std.Io.Writer, suite: *const BenchSuite, using_standard: bool) !void {
    try out.print(
        "{{\"corpus_mode\":\"{s}\",\"warmup\":{d},\"rounds\":{d},\"benchmarks\":[",
        .{
            if (using_standard) "standard" else "quick",
            suite.opts.warmup,
            suite.opts.rounds,
        },
    );
    for (suite.rows.items, 0..) |row, idx| {
        if (idx > 0) try out.writeByte(',');
        try out.print(
            "{{\"model\":\"{s}\",\"name\":\"{s}\",\"bytes\":{d},\"matches\":{d}," ++
                "\"median_ns\":{d:.2},\"iqr_ns\":{d:.2},\"mad_ns\":{d:.2},\"cv_pct\":{d:.3}," ++
                "\"min_ns\":{d:.2},\"mib_per_s\":{d:.2},\"noisy\":{},\"note\":\"{s}\"}}",
            .{
                row.model,
                row.name,
                row.bytes,
                row.matches,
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
        }
    }
    if (opts.quick) {
        if (!rounds_overridden) opts.rounds = 5;
        if (!warmup_overridden) opts.warmup = 1;
    }

    var corpora = try LoadedCorpora.load(gpa, io, opts);
    defer corpora.deinit();

    // Deterministic 16-pattern (Teddy tier) and 64-pattern (Aho-Corasick tier) sets
    var pat_bufs: [64][16]u8 = undefined;
    var pat_slices: [64][]const u8 = undefined;
    const seed_pats = [_][]const u8{
        "Sherlock",   "Moriarty", "Watson",        "AKIAIOSFODNN",
        "ghp_secret", "sk_live_", "ERROR_TIMEOUT", "FATAL_ABORT",
        "DEA_HIT",    "DFB_HIT",  "DEB_REAL",      "PREFIX_MATCH",
        "deadlock",   "overflow", "rejected",      "sentinel",
    };
    for (0..64) |i| {
        if (i < seed_pats.len) {
            pat_slices[i] = seed_pats[i];
        } else {
            pat_slices[i] = try std.fmt.bufPrint(&pat_bufs[i], "SIG_RULE_{d:0>4}_X", .{i});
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

    var stdout_buf: [64 * 1024]u8 = undefined;
    var stdout_fw = std.Io.File.stdout().writerStreaming(io, &stdout_buf);
    const out = &stdout_fw.interface;
    if (opts.json) {
        try writeJson(out, &suite, corpora.using_standard);
    } else {
        try writeMarkdown(out, &suite, corpora.using_standard);
    }
    try out.flush();
}
