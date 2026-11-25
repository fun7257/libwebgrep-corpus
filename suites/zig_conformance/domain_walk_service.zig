//! Conformance Tests: Domain 6 (Walk Building Blocks, `searchTree`, Intra-Source Parallel)
//! and Domain 7 (Service APIs: Chunk-Boundary Invariance, Flow Pause/Resume/SkipTo, ByteRange,
//! Reverse Search, `probeLine*`, `NgramBloom`, `Scratch` 0-alloc, `AnyMatcher`/`AnyEventSink`, Budgets).

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

// ============================================================================
// Domain 6: Walk Building Blocks, Virtual Tree Search & Intra-Source Parallel
// ============================================================================

test "Domain 6: walk_types (172 built-in types), walk_glob, and walk_ignore" {
    const gpa = std.testing.allocator;

    // 1. walk_types: verify exact 172 built-in types, sorted order, key extensions, and custom override
    try std.testing.expectEqual(@as(usize, 172), wg.walk_types.builtin.len);
    for (1..wg.walk_types.builtin.len) |i| {
        try std.testing.expect(std.mem.order(u8, wg.walk_types.builtin[i - 1].name, wg.walk_types.builtin[i].name) == .lt);
    }
    const key_types = [_][]const u8{
        "zig",      "rust",       "c",    "cpp",  "py", "ts",   "js",   "json",
        "markdown", "dockerfile", "make", "lock", "sh", "zstd", "gzip",
    };
    for (key_types) |tname| {
        const found = wg.walk_types.find(tname) orelse return error.MissingBuiltinType;
        try std.testing.expect(found.patterns.len > 0);
    }

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const aa = arena.allocator();

    const custom = [_]wg.walk_types.Type{
        .{ .name = "wgcustom", .patterns = &.{ "*.wgc", "WGFile" } },
    };
    try std.testing.expect(wg.walk_types.findInTable(&custom, "wgcustom") != null);
    const type_globs = try wg.walk_types.expandTypesToGlobs(aa, &custom, &.{ "zig", "wgcustom" }, &.{"py"});
    try std.testing.expect(wg.walk_glob.matchGlobs(type_globs, "src/main.zig", "main.zig", false));
    try std.testing.expect(wg.walk_glob.matchGlobs(type_globs, "a/foo.wgc", "foo.wgc", false));
    try std.testing.expect(!wg.walk_glob.matchGlobs(type_globs, "app.py", "app.py", false));

    // 2. walk_glob: nested braces, negation precedence, case-insensitivity, and safety caps
    const compiled = try wg.walk_glob.compileGlobs(aa, &.{ "*.{zig,{c,h}}", "!*.gen.c" }, .{});
    try std.testing.expect(wg.walk_glob.matchGlobs(compiled, "src/core.c", "core.c", false));
    try std.testing.expect(wg.walk_glob.matchGlobs(compiled, "src/core.h", "core.h", false));
    try std.testing.expect(wg.walk_glob.matchGlobs(compiled, "src/main.zig", "main.zig", false));
    try std.testing.expect(!wg.walk_glob.matchGlobs(compiled, "src/foo.gen.c", "foo.gen.c", false));

    const iglobs = try wg.walk_glob.compileGlobs(aa, &.{"*.MD"}, .{ .case_insensitive = true });
    try std.testing.expect(wg.walk_glob.matchGlobs(iglobs, "README.md", "README.md", false));

    try std.testing.expectError(
        error.GlobBraceDepthExceeded,
        wg.walk_glob.compileGlobs(aa, &.{"{a,{b,{c,d}}}"}, .{ .max_brace_depth = 2 }),
    );
    try std.testing.expectError(
        error.GlobTooLong,
        wg.walk_glob.compileGlobs(aa, &.{"aaaaaaaaaa"}, .{ .max_rule_len = 5 }),
    );

    // 3. walk_ignore: compound extensions (*.gen.c, *.local.log), !negation, dir-only, parent dir finality
    var rules: std.ArrayList(wg.walk_glob.Glob) = .empty;
    try wg.walk_ignore.parseLayerInto(aa, .{
        .gitignore = "*.gen.c\n*.local.log\nbuild/\n!build/keep.txt\n*.tmp\n!important.tmp\n",
    }, .{}, &rules);
    const set = try wg.walk_ignore.build(aa, gpa, null, 0, "", rules.items);
    var scratch: [256]u8 = undefined;
    try std.testing.expect(wg.walk_ignore.isIgnored(&set, "src/foo.gen.c", false, &scratch));
    try std.testing.expect(!wg.walk_ignore.isIgnored(&set, "src/foo.c", false, &scratch));
    try std.testing.expect(wg.walk_ignore.isIgnored(&set, "logs/app.local.log", false, &scratch));
    try std.testing.expect(wg.walk_ignore.isIgnored(&set, "scratch.tmp", false, &scratch));
    try std.testing.expect(!wg.walk_ignore.isIgnored(&set, "important.tmp", false, &scratch));
    // Once parent directory `build/` is ignored, files inside it cannot be re-included!
    try std.testing.expect(wg.walk_ignore.isIgnored(&set, "build/keep.txt", false, &scratch));
}

test "Domain 6: searchTree on in-memory mirror of corpus/fixtures/walk_tree/ (ignore, types, hidden, concurrency)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var mem_tree = try helpers.LoadedMemoryTree.loadFromDir(gpa, io, "corpus/fixtures/walk_tree");
    defer mem_tree.deinit();

    var re_any = try wg.Regex.init(gpa, "[A-Za-z0-9_]{3,}", .{});
    defer re_any.deinit();

    // 1. Default search respecting .gitignore / .ignore / .rgignore and skipping hidden dotfiles
    var rec_default = helpers.EventRecorder.init(gpa);
    defer rec_default.deinit();
    const sum_default = try wg.searchTree(helpers.EventRecorder, gpa, io, &rec_default, mem_tree.source(), "", &re_any, .{
        .respect_gitignore = true,
        .respect_ignore = true,
        .respect_rgignore = true,
        .hidden = false,
    });
    try std.testing.expect(sum_default.searches > 0);
    try std.testing.expect(sum_default.matches > 0);

    // 2. Disabling ignore & enabling hidden must search >= default files
    var s_all = helpers.CountEventSink{};
    const sum_all = try wg.searchTree(helpers.CountEventSink, gpa, io, &s_all, mem_tree.source(), "", &re_any, .{
        .read_ignore = false,
        .hidden = true,
    });
    try std.testing.expect(sum_all.searches > sum_default.searches);

    // 3. Type filtering: `-t zig` returns only `.zig` files
    var rec_zig = helpers.EventRecorder.init(gpa);
    defer rec_zig.deinit();
    const sum_zig = try wg.searchTree(helpers.EventRecorder, gpa, io, &rec_zig, mem_tree.source(), "", &re_any, .{
        .types = &.{"zig"},
    });
    try std.testing.expect(sum_zig.searches >= 1);
    for (rec_zig.match_lines.items) |ev| {
        try std.testing.expect(std.mem.endsWith(u8, ev.source_id, ".zig"));
    }

    // 4. Multi-threaded searchTree (max_concurrency = 4) matches serial (max_concurrency = 1) totals
    var s_par = helpers.CountEventSink{};
    const sum_par = try wg.searchTree(helpers.CountEventSink, gpa, io, &s_par, mem_tree.source(), "", &re_any, .{
        .max_concurrency = 4,
    });
    try std.testing.expectEqual(sum_default.searches, sum_par.searches);
    try std.testing.expectEqual(sum_default.matched_lines, sum_par.matched_lines);
    try std.testing.expectEqual(sum_default.matches, sum_par.matches);
}

test "Domain 6: Intra-source searchSliceParallel & countSliceParallel exact parity with serial" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Build a deterministic ~2 MiB haystack (exceeds default min_parallel_bytes = 2 * chunk_size)
    // and also test with small chunk_size so multiple workers definitely engage!
    const total_lines: usize = 32768;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    var line_tmp: [128]u8 = undefined;
    for (0..total_lines) |i| {
        const line = if (i % 137 == 0)
            try std.fmt.bufPrint(&line_tmp, "line={d:0>6} status=ERROR_SHARD_MATCH payload=alpha_beta_gamma\n", .{i})
        else
            try std.fmt.bufPrint(&line_tmp, "line={d:0>6} status=OK_NORMAL_TRAFFIC payload=lorem_ipsum_dolor\n", .{i});
        try buf.appendSlice(gpa, line);
    }
    const hay: []const u8 = buf.items;

    var f = try wg.Finder.init("ERROR_SHARD_MATCH", .{});
    const cfg = wg.SearchConfig{
        .max_source_bytes = 32 * 1024 * 1024,
        .max_request_bytes = 32 * 1024 * 1024,
        .max_output_bytes = 8 * 1024 * 1024,
    };

    var rec_serial = helpers.EventRecorder.init(gpa);
    defer rec_serial.deinit();
    const r_serial = try wg.searchSourceSlice(helpers.EventRecorder, &rec_serial, "par", hay, &f, cfg);

    var rec_par = helpers.EventRecorder.init(gpa);
    defer rec_par.deinit();
    const par_opts = wg.ParallelOptions{
        .workers = 4,
        .chunk_size = 64 * 1024,
        .min_parallel_bytes = 128 * 1024,
    };
    const r_par = try wg.searchSourceSliceParallel(helpers.EventRecorder, gpa, io, &rec_par, "par", hay, &f, cfg, par_opts);
    const r_cnt = try wg.countSliceParallel(gpa, io, hay, &f, cfg, par_opts);

    try std.testing.expectEqual(r_serial.matched_lines, r_par.matched_lines);
    try std.testing.expectEqual(r_serial.matches, r_par.matches);
    try std.testing.expectEqual(r_serial.matched_lines, r_cnt.matched_lines);
    try helpers.EventRecorder.expectEqualMatches(&rec_serial, &rec_par);

    // Also test legacy searchSliceParallel & countParallelAt via RandomAccess
    const LegacyCount = struct {
        lines: u64 = 0,
        last_off: u64 = 0,
        ordered: bool = true,
        pub fn matched(self: *@This(), line: wg.Line) bool {
            if (self.lines > 0 and line.offset <= self.last_off) self.ordered = false;
            self.last_off = line.offset;
            self.lines += 1;
            return true;
        }
    };
    var lc = LegacyCount{};
    const r_lpar = try wg.searchSliceParallel(LegacyCount, gpa, io, &lc, hay, "par", &f, cfg, par_opts);
    try std.testing.expect(lc.ordered);
    try std.testing.expectEqual(r_serial.matched_lines, lc.lines);
    try std.testing.expectEqual(r_serial.matched_lines, r_lpar.matched_lines);

    const ra = wg.RandomAccess.fromSlice(&hay);
    const r_ra_cnt = try wg.countParallelAt(gpa, io, ra, &f, cfg, par_opts);
    try std.testing.expectEqual(r_serial.matched_lines, r_ra_cnt.matched_lines);
}

// ============================================================================
// Domain 7: Service APIs & Multi-Tenant Budgets
// ============================================================================

test "Domain 7: Chunk-boundary split invariance (1B, 7B, 64B, 4 KiB ChunkedReader vs slice)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);
    const crlf_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/crlf_mixed.txt");
    defer gpa.free(crlf_fix);
    const gz_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt.gz");
    defer gpa.free(gz_fix);

    var re = try wg.Regex.init(gpa, "[A-Za-z]{4,}", .{});
    defer re.deinit();

    // 1. UTF-8 and CRLF slice vs ChunkedReader at 1B, 7B, 64B, 4 KiB
    for ([_][]const u8{ utf8_fix, crlf_fix }) |payload| {
        var rec_ref = helpers.EventRecorder.init(gpa);
        defer rec_ref.deinit();
        const r_ref = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ref, "chunk", payload, &re, .{});

        for ([_]usize{ 1, 7, 64, 4096 }) |chunk_sz| {
            var rdr_buf: [64]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(payload, chunk_sz, &rdr_buf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r_got = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, "chunk", &re, .{
                .buffer_size = 512,
            });
            try std.testing.expectEqual(r_ref.matched_lines, r_got.matched_lines);
            try std.testing.expectEqual(r_ref.matches, r_got.matches);
            try helpers.EventRecorder.expectEqualMatches(&rec_ref, &rec);
        }
    }

    // 2. Compressed .gz stream split at 7B and 64B boundaries vs full fixed reader
    {
        var full_rdr = std.Io.Reader.fixed(gz_fix);
        var rec_ref = helpers.EventRecorder.init(gpa);
        defer rec_ref.deinit();
        const r_ref = try wg.searchSource(helpers.EventRecorder, gpa, &rec_ref, &full_rdr, "gz", &re, .{
            .compression = .auto,
        });

        for ([_]usize{ 7, 64, 4096 }) |chunk_sz| {
            var rdr_buf: [64]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(gz_fix, chunk_sz, &rdr_buf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r_got = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, "gz", &re, .{
                .compression = .auto,
                .buffer_size = 1024,
            });
            try std.testing.expectEqual(r_ref.matched_lines, r_got.matched_lines);
            try helpers.EventRecorder.expectEqualMatches(&rec_ref, &rec);
        }
    }
}

test "Domain 7: Flow.pause + resumeSourceSlice/resumeSource, Flow.skipTo, ByteRange & LineNumberMode" {
    const gpa = std.testing.allocator;

    const doc =
        "line 1 alpha\n" ++
        "line 2 HIT one\n" ++
        "line 3 beta\n" ++
        "line 4 HIT two\n" ++
        "line 5 gamma\n" ++
        "line 6 HIT three\n" ++
        "line 7 HIT four\n";

    var f = try wg.Finder.init("HIT", .{});

    // 1. Flow.pause + resumeSourceSlice: paginate 1 match at a time; verify begin emitted ONCE
    {
        const PauseSink = struct {
            begins: u64 = 0,
            ends: u64 = 0,
            summaries: u64 = 0,
            line_nums: [8]u64 = @splat(0),
            count: usize = 0,
            pause_after_next: bool = true,

            pub fn event(self: *@This(), ev: wg.Event) wg.Flow {
                switch (ev) {
                    .begin => self.begins += 1,
                    .match => |le| {
                        self.line_nums[self.count] = le.line_number;
                        self.count += 1;
                        if (self.pause_after_next) return .pause;
                    },
                    .end => self.ends += 1,
                    .summary => self.summaries += 1,
                    else => {},
                }
                return .cont;
            }
        };

        var ps = PauseSink{};
        var res = try wg.searchSourceSlice(PauseSink, &ps, "p", doc, &f, .{});
        try std.testing.expect(res.paused);
        try std.testing.expectEqual(@as(u64, 1), ps.begins);
        try std.testing.expectEqual(@as(u64, 0), ps.ends);

        var steps: usize = 0;
        while (res.paused) : (steps += 1) {
            try std.testing.expect(steps < 10);
            res = try wg.resumeSourceSlice(PauseSink, &ps, "p", doc, &f, .{}, res);
        }
        try std.testing.expectEqual(@as(u64, 1), ps.begins); // begin NEVER re-emitted
        try std.testing.expectEqual(@as(u64, 1), ps.ends);
        try std.testing.expectEqual(@as(u64, 1), ps.summaries);
        try std.testing.expectEqual(@as(usize, 4), ps.count);
        try std.testing.expectEqualSlices(u64, &.{ 2, 4, 6, 7 }, ps.line_nums[0..ps.count]);

        // Also verify resumeSource over *std.Io.Reader
        var ps_r = PauseSink{};
        var rdr1 = std.Io.Reader.fixed(doc);
        var res_r = try wg.searchSource(PauseSink, gpa, &ps_r, &rdr1, "pr", &f, .{});
        try std.testing.expect(res_r.paused);
        while (res_r.paused) {
            var rdr_next = std.Io.Reader.fixed(doc);
            res_r = try wg.resumeSource(PauseSink, gpa, &ps_r, &rdr_next, "pr", &f, .{}, res_r);
        }
        try std.testing.expectEqual(@as(u64, 1), ps_r.begins);
        try std.testing.expectEqual(@as(usize, 4), ps_r.count);
        try std.testing.expectEqualSlices(u64, &.{ 2, 4, 6, 7 }, ps_r.line_nums[0..ps_r.count]);
    }

    // 2. Flow.skipTo(offset): after line 2 match, jump directly to line 6 offset -> skips line 4!
    {
        const line6_off: u64 = @intCast(std.mem.find(u8, doc, "line 6").?);
        const SkipSink = struct {
            target: u64,
            jumped: bool = false,
            hits: [4]u64 = @splat(0),
            n: usize = 0,

            pub fn event(self: *@This(), ev: wg.Event) wg.FlowAction {
                switch (ev) {
                    .match => |le| {
                        self.hits[self.n] = le.absolute_offset;
                        self.n += 1;
                        if (!self.jumped) {
                            self.jumped = true;
                            return wg.Flow.skipTo(self.target);
                        }
                    },
                    else => {},
                }
                return .cont;
            }
        };
        var ss = SkipSink{ .target = line6_off };
        const res = try wg.searchSourceSlice(SkipSink, &ss, "skip", doc, &f, .{});
        try std.testing.expectEqual(wg.Outcome.complete, res.outcome);
        try std.testing.expectEqual(@as(usize, 3), ss.n); // lines 2, 6, 7 (skipped line 4)
        try std.testing.expectEqual(line6_off, ss.hits[1]);
    }

    // 3. ByteRange + range_align_lines + LineNumberMode (.auto / .from_one / .unknown) + initial_line_number
    {
        const doc_slice: []const u8 = doc;
        const ra = wg.RandomAccess.fromSlice(&doc_slice);
        // Pick start in the middle of line 2 and end in the middle of line 6
        const mid_l2: u64 = @intCast(std.mem.find(u8, doc, "HIT one").?);
        const mid_l6: u64 = @intCast(std.mem.find(u8, doc, "HIT three").?);
        const range = wg.ByteRange{ .start = mid_l2, .end = mid_l6 };

        // range_align_lines = true advances start to line 3 and extends end through end of line 6 -> hits line 4 & 6
        var rec_auto = helpers.EventRecorder.init(gpa);
        defer rec_auto.deinit();
        const r_auto = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_auto, ra, range, "rng", &f, .{
            .range_align_lines = true,
            .line_number_mode = .auto,
        });
        try std.testing.expectEqual(@as(u64, 2), r_auto.matched_lines);
        try std.testing.expect(!rec_auto.match_lines.items[0].line_number_known);
        try std.testing.expectEqual(@as(u64, 0), rec_auto.match_lines.items[0].line_number);

        // .from_one counts relative to aligned start (line 3 -> 1, line 4 -> 2, line 6 -> 4)
        var rec_f1 = helpers.EventRecorder.init(gpa);
        defer rec_f1.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_f1, ra, range, "rng", &f, .{
            .range_align_lines = true,
            .line_number_mode = .from_one,
        });
        try std.testing.expect(rec_f1.match_lines.items[0].line_number_known);
        try std.testing.expectEqual(@as(u64, 2), rec_f1.match_lines.items[0].line_number);

        // .unknown suppresses line numbers even when starting at 0
        var rec_unk = helpers.EventRecorder.init(gpa);
        defer rec_unk.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_unk, ra, .{ .start = 0, .end = null }, "rng", &f, .{
            .line_number_mode = .unknown,
        });
        try std.testing.expect(!rec_unk.match_lines.items[0].line_number_known);
    }
}

test "Domain 7: searchReverseSlice/searchReverseAt parity and probeLineSlice/probeLineAt partition invariant" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const doc =
        "row 001 ok\n" ++
        "row 002 EVENT alpha\n" ++
        "row 003 ok\n" ++
        "row 004 EVENT beta\n" ++
        "row 005 EVENT gamma\n" ++
        "row 006 ok\n";

    var f = try wg.Finder.init("EVENT", .{});

    // Forward reference
    var rec_fwd = helpers.EventRecorder.init(gpa);
    defer rec_fwd.deinit();
    _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_fwd, "fwd", doc, &f, .{});
    try std.testing.expectEqual(@as(usize, 3), rec_fwd.match_lines.items.len);

    // Reverse slice & reverse RandomAccess must emit exact reverse order of forward search
    var rec_rev_s = helpers.EventRecorder.init(gpa);
    defer rec_rev_s.deinit();
    _ = try wg.searchSourceReverseSlice(helpers.EventRecorder, &rec_rev_s, "rev_s", doc, &f, .{});

    const doc_slice: []const u8 = doc;
    const ra = wg.RandomAccess.fromSlice(&doc_slice);
    var rec_rev_ra = helpers.EventRecorder.init(gpa);
    defer rec_rev_ra.deinit();
    _ = try wg.searchSourceReverseAt(helpers.EventRecorder, gpa, &rec_rev_ra, ra, "rev_ra", &f, .{});

    try std.testing.expectEqual(@as(usize, 3), rec_rev_s.match_lines.items.len);
    try std.testing.expectEqual(@as(usize, 3), rec_rev_ra.match_lines.items.len);
    for (0..3) |i| {
        const fwd_item = rec_fwd.match_lines.items[2 - i];
        try std.testing.expectEqual(fwd_item.absolute_offset, rec_rev_s.match_lines.items[i].absolute_offset);
        try std.testing.expectEqualStrings(fwd_item.bytes, rec_rev_s.match_lines.items[i].bytes);
        try std.testing.expectEqual(fwd_item.absolute_offset, rec_rev_ra.match_lines.items[i].absolute_offset);
    }

    // Reverse pagination via max_results + resume_at
    var rec_p1 = helpers.EventRecorder.init(gpa);
    defer rec_p1.deinit();
    const r_p1 = try wg.searchSourceReverseSlice(helpers.EventRecorder, &rec_p1, "rp", doc, &f, .{ .max_results = 2 });
    try std.testing.expectEqual(@as(u64, 2), r_p1.matched_lines);
    try std.testing.expect(r_p1.resume_at != null);
    var rec_p2 = helpers.EventRecorder.init(gpa);
    defer rec_p2.deinit();
    const r_p2 = try wg.searchSourceReverseSlice(helpers.EventRecorder, &rec_p2, "rp", doc, &f, .{
        .byte_range = .{ .start = 0, .end = r_p1.resume_at.? },
    });
    try std.testing.expectEqual(@as(u64, 1), r_p2.matched_lines);
    try std.testing.expectEqualStrings("row 002 EVENT alpha", rec_p2.match_lines.items[0].bytes);

    // probeLineSlice & probeLineAt partition invariant over crlf_mixed.txt
    const crlf = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/crlf_mixed.txt");
    defer gpa.free(crlf);
    const crlf_ro: []const u8 = crlf;
    const ra_crlf = wg.RandomAccess.fromSlice(&crlf_ro);

    var cursor: u64 = 0;
    while (cursor < crlf.len) {
        const lp_s = wg.probeLineSlice(crlf, cursor, .{}) orelse return error.ExpectedProbe;
        try std.testing.expect(lp_s.start_offset <= cursor and cursor < lp_s.raw_end_offset);
        try std.testing.expectEqual(cursor, lp_s.start_offset);

        var lp_ra = (try wg.probeLineAt(gpa, ra_crlf, cursor, .{})) orelse return error.ExpectedProbe;
        defer lp_ra.deinit(gpa);
        try std.testing.expectEqual(lp_s.start_offset, lp_ra.start_offset);
        try std.testing.expectEqual(lp_s.end_offset, lp_ra.end_offset);
        try std.testing.expectEqual(lp_s.raw_end_offset, lp_ra.raw_end_offset);
        try std.testing.expectEqualStrings(lp_s.bytes, lp_ra.bytes);

        // Probe midpoint of the same line -> must return identical start/end/raw_end!
        const mid = lp_s.start_offset + (lp_s.raw_end_offset - lp_s.start_offset) / 2;
        const lp_mid = wg.probeLineSlice(crlf, mid, .{}) orelse return error.ExpectedProbe;
        try std.testing.expectEqual(lp_s.start_offset, lp_mid.start_offset);
        try std.testing.expectEqual(lp_s.raw_end_offset, lp_mid.raw_end_offset);

        cursor = lp_s.raw_end_offset;
    }
    try std.testing.expectEqual(@as(u64, crlf.len), cursor);
}

test "Domain 7: NgramBloom zero-false-negative invariant across Finder/Multi/Regex/RegexSet + Unicode folding" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);

    // Combine real multilingual fixture + explicit Unicode folding traps
    const extra = "\n2026 WARN \u{212A}elvin_probe \u{017F}ocket_io STRA\u{1E9E}E_ROAD shard_42\n";
    const corpus = try std.mem.concat(gpa, u8, &.{ utf8_fix, extra });
    defer gpa.free(corpus);

    for ([_]bool{ true, false }) |ascii_lower| {
        const cfg = wg.BloomConfig{
            .bit_count = 32768,
            .num_hashes = 3,
            .ngram_len = 3,
            .ascii_lower = ascii_lower,
        };
        var bloom = try wg.NgramBloom.init(gpa, cfg);
        defer bloom.deinit();
        bloom.addSlice(corpus);

        // Streaming chunk writer at 7B boundaries must produce bit-identical Bloom bits
        var bloom_stream = try wg.NgramBloom.init(gpa, cfg);
        defer bloom_stream.deinit();
        var w = bloom_stream.writer();
        var pos: usize = 0;
        while (pos < corpus.len) {
            const end = @min(pos + 7, corpus.len);
            w.addChunk(corpus[pos..end]);
            pos = end;
        }
        try std.testing.expectEqualSlices(u8, bloom.bits, bloom_stream.bits);

        // CRC32 serialize / deserialize round-trip
        const ser = try bloom.serializeAlloc(gpa);
        defer gpa.free(ser);
        var deser = try wg.NgramBloom.deserialize(gpa, ser);
        defer deser.deinit();
        try std.testing.expectEqualSlices(u8, bloom.bits, deser.bits);

        // 1. Finder (sensitive, ASCII -i, Unicode -i for Kelvin K, long-s ſ, ß/ẞ)
        const finder_cases = [_]struct { pat: []const u8, opt: wg.FindOptions }{
            .{ .pat = "kelvin_probe", .opt = .{ .case = .insensitive, .unicode_case = true } },
            .{ .pat = "socket_io", .opt = .{ .case = .insensitive, .unicode_case = true } },
            .{ .pat = "stra\u{00DF}e_road", .opt = .{ .case = .insensitive, .unicode_case = true } },
            .{ .pat = "shard_42", .opt = .{ .case = .sensitive } },
        };
        for (finder_cases) |fc| {
            const f = try wg.Finder.init(fc.pat, fc.opt);
            if (f.find(corpus, 0, .earliest) != null) {
                try std.testing.expect(deser.mayContainFinder(&f));
                try std.testing.expect(deser.mayContainMatcher(&f));
            }
        }

        // 2. Multi (Unicode case-folded)
        {
            const pats = [_][]const u8{ "nonexistent_aaa", "kelvin_probe", "nonexistent_bbb" };
            var m = try wg.Multi.init(gpa, &pats, .{ .case = .insensitive, .unicode_case = true });
            defer m.deinit();
            try std.testing.expect(m.find(corpus, 0, .earliest) != null);
            try std.testing.expect(deser.mayContainMulti(&m));
            try std.testing.expect(deser.mayContainMatcher(&m));
        }

        // 3. Regex (required literal + alternation)
        {
            var re = try wg.Regex.init(gpa, "shard_[0-9]{2}", .{});
            defer re.deinit();
            try std.testing.expect(re.find(corpus, 0, .earliest) != null);
            try std.testing.expect(deser.mayContainRegex(&re));
            try std.testing.expect(deser.mayContainMatcher(&re));
        }

        // 4. RegexSet
        {
            const rpats = [_][]const u8{ "DOES_NOT_EXIST_99", "WARN .*shard_[0-9]{2}" };
            var rs = try wg.RegexSet.init(gpa, &rpats, .{});
            defer rs.deinit();
            try std.testing.expect(rs.isMatch(corpus));
            try std.testing.expect(deser.mayContainRegexSet(&rs));
            try std.testing.expect(deser.mayContainMatcher(&rs));
        }

        // 5. True negative sanity check on absent sentinel
        const f_absent = try wg.Finder.init("QXJ_IMPOSSIBLE_ABSENT_TOKEN_777123", .{});
        try std.testing.expect(!deser.mayContainFinder(&f_absent));
    }
}

test "Domain 7: Scratch 0-alloc steady-state, AnyMatcher/AnyEventSink, Pull iterators, and Multi-Tenant Budgets" {
    const gpa = std.testing.allocator;

    const payload =
        "2026-11-25 INFO req=001 ok\n" ++
        "2026-11-25 ERROR req=002 fail\n" ++
        "2026-11-25 ERROR req=003 fail\n" ++
        "2026-11-25 ERROR req=004 fail\n" ++
        "2026-11-25 INFO req=005 ok\n";

    var f = try wg.Finder.init("ERROR", .{});

    // 1. Scratch pool zero-allocation steady-state verification
    {
        var counting = helpers.CountingAllocator{ .child = gpa };
        const ca = counting.allocator();
        var scratch = wg.Scratch.init(ca);
        defer scratch.deinit();

        // Warmup call populates Scratch buffers
        var rdr_warm = std.Io.Reader.fixed(payload);
        var s_warm = helpers.CountEventSink{};
        _ = try wg.searchSource(helpers.CountEventSink, ca, &s_warm, &rdr_warm, "warm", &f, .{
            .scratch_pool = &scratch,
            .buffer_size = 4096,
        });

        // Reset counters and run 10 steady-state streaming searches -> ZERO heap allocations!
        counting.resetCounts();
        for (0..10) |_| {
            var rdr = std.Io.Reader.fixed(payload);
            var s = helpers.CountEventSink{};
            const r = try wg.searchSource(helpers.CountEventSink, ca, &s, &rdr, "steady", &f, .{
                .scratch_pool = &scratch,
                .buffer_size = 4096,
            });
            try std.testing.expectEqual(@as(u64, 3), r.matched_lines);
        }
        try std.testing.expectEqual(@as(usize, 0), counting.alloc_calls);
    }

    // 2. AnyMatcher & AnyEventSink polymorphism parity + SourcePull / ReaderPull
    {
        var re = try wg.Regex.init(gpa, "ERROR req=[0-9]{3}", .{});
        defer re.deinit();

        const any_f = wg.AnyMatcher.init(wg.Finder, &f);
        const any_re = wg.AnyMatcher.init(wg.Regex, &re);

        var rec1 = helpers.EventRecorder.init(gpa);
        defer rec1.deinit();
        var any_sink1 = wg.AnyEventSink.init(helpers.EventRecorder, &rec1);
        const r1 = try wg.searchSourceSlice(wg.AnyEventSink, &any_sink1, "any", payload, any_f, .{});

        var rec2 = helpers.EventRecorder.init(gpa);
        defer rec2.deinit();
        var any_sink2 = wg.AnyEventSink.init(helpers.EventRecorder, &rec2);
        const r2 = try wg.searchSourceSlice(wg.AnyEventSink, &any_sink2, "any", payload, any_re, .{});

        try std.testing.expectEqual(@as(u64, 3), r1.matched_lines);
        try std.testing.expectEqual(r1.matched_lines, r2.matched_lines);

        // openSourcePull & openReaderPull parity
        var spull = wg.openSourcePull(gpa, &f, "sp", payload, .{});
        defer spull.deinit();
        var pull_matches: u64 = 0;
        while (try spull.next()) |pev| {
            if (pev.kind == .match) pull_matches += 1;
        }
        try std.testing.expectEqual(@as(u64, 3), pull_matches);

        var rdr = std.Io.Reader.fixed(payload);
        var rpull = try wg.openReaderPull(gpa, &f, "rp", &rdr, .{});
        defer rpull.deinit();
        var rpull_matches: u64 = 0;
        while (try rpull.next()) |pev| {
            if (pev.kind == .match) rpull_matches += 1;
        }
        try std.testing.expectEqual(@as(u64, 3), rpull_matches);
    }

    // 3. Multi-tenant budgets: max_source_bytes, max_results, time_budget_ns (clock hook), cancel, SoftError
    {
        // max_source_bytes -> LimitHit.max_bytes
        var s_bytes = helpers.CountEventSink{};
        const r_bytes = try wg.searchSourceSlice(helpers.CountEventSink, &s_bytes, "b", payload, &f, .{
            .max_source_bytes = 40,
        });
        try std.testing.expectEqual(wg.LimitHit.max_bytes, r_bytes.limit_hit);
        try std.testing.expect(r_bytes.partial);

        // max_results -> LimitHit.max_results + resume_at populated
        var s_res = helpers.CountEventSink{};
        const r_res = try wg.searchSourceSlice(helpers.CountEventSink, &s_res, "r", payload, &f, .{
            .max_results = 2,
        });
        try std.testing.expectEqual(wg.LimitHit.max_results, r_res.limit_hit);
        try std.testing.expectEqual(@as(u64, 2), r_res.matched_lines);
        try std.testing.expect(r_res.resume_at != null);

        // CancelToken -> LimitHit.cancelled
        var cancel = std.atomic.Value(bool).init(true);
        var s_can = helpers.CountEventSink{};
        const r_can = try wg.searchSourceSlice(helpers.CountEventSink, &s_can, "c", payload, &f, .{
            .cancel = &cancel,
        });
        try std.testing.expectEqual(wg.LimitHit.cancelled, r_can.limit_hit);
        try std.testing.expect(r_can.partial);

        // Deterministic clock hook -> LimitHit.deadline
        const FakeClock = struct {
            ticks: i128 = 0,
            fn now(ctx: ?*anyopaque) i128 {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                const cur = self.ticks;
                self.ticks += 10_000_000; // +10 ms per tick
                return cur;
            }
        };
        var clk = FakeClock{};
        var s_dl = helpers.CountEventSink{};
        const r_dl = try wg.searchSourceSlice(helpers.CountEventSink, &s_dl, "dl", payload, &f, .{
            .time_budget_ns = 1_000_000, // 1 ms
            .clock = FakeClock.now,
            .clock_ctx = &clk,
        });
        try std.testing.expectEqual(wg.LimitHit.deadline, r_dl.limit_hit);
        try std.testing.expect(r_dl.partial);

        // Upstream read error -> SoftError.read_failed without returning fatal error
        var rbuf: [16]u8 = undefined;
        var failing = helpers.ChunkedReader.init(payload, 10, &rbuf);
        failing.fail_at_call = 2;
        var rec_err = helpers.EventRecorder.init(gpa);
        defer rec_err.deinit();
        const r_err = try wg.searchSource(helpers.EventRecorder, gpa, &rec_err, &failing.interface, "err", &f, .{
            .buffer_size = 16,
        });
        try std.testing.expectEqual(@as(?wg.SoftError, .read_failed), r_err.soft_error);
        try std.testing.expectEqual(@as(u64, 1), rec_err.end_count);
    }
}
