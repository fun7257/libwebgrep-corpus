//! Conformance Tests: Domain 3 (`Regex`, `RegexSet`, Captures, Multiline, Context, ReDoS, Diagnostics).

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

test "Domain 3: Regex anchored, prefixed, interior, literal-less, alternation, Unicode \\p{...}, UTS #18 vs ASCII \\b" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const log_sample =
        "2026-11-25 INFO [http] req=0000deadbeef status=200\n" ++
        "2026-11-25 ERROR [http] req=0000cafebabe status=503\n" ++
        "2026-11-25 FATAL [db] deadlock on shard_07\n" ++
        "2026-11-25 WARN user=caf\u{00E9} msg=\u{4E2D}\u{6587}\u{6D4B}\u{8BD5} \u{03A3}\u{03B9}\u{03B3}\u{03BC}\u{03B1} \u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}\n";

    // Anchored (^ / $ / \A / \Z)
    {
        var re = try wg.Regex.init(gpa, "^2026-11-25 ERROR .*status=503$", .{});
        defer re.deinit();
        var s = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "log", log_sample, &re, .{});
        try std.testing.expectEqual(@as(u64, 1), r.matched_lines);
    }

    // Prefixed literal, interior literal, top-level alternation, literal-less, PrefixAnyTail
    const cases = [_]struct { pat: []const u8, expect_lines: u64 }{
        .{ .pat = "ERROR \\[http\\] req=[0-9a-f]{12}", .expect_lines = 1 },
        .{ .pat = "\\[[a-z]{4}\\] req=0000[0-9a-f]{8}", .expect_lines = 2 },
        .{ .pat = "(?:ERROR|FATAL|PANIC)", .expect_lines = 2 },
        .{ .pat = "[a-z]+_[0-9]{2}", .expect_lines = 1 },
        .{ .pat = "INFO.{1,40}200", .expect_lines = 1 },
        .{ .pat = "[[:xdigit:]]{12}", .expect_lines = 2 },
        .{ .pat = "\\p{Han}+", .expect_lines = 1 },
        .{ .pat = "\\p{Greek}+", .expect_lines = 1 },
        .{ .pat = "\\p{Cyrillic}+", .expect_lines = 1 },
    };

    var scratch = wg.RegexScratch.init(gpa);
    defer scratch.deinit();

    for (cases) |c| {
        var re = try wg.Regex.init(gpa, c.pat, .{});
        defer re.deinit();
        var s = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "log", log_sample, &re, .{});
        try std.testing.expectEqual(c.expect_lines, r.matched_lines);

        // Verify findWithScratch agrees with find
        const m1 = re.find(log_sample, 0, .earliest);
        const m2 = re.findWithScratch(log_sample, 0, .earliest, &scratch);
        try std.testing.expect(m1 != null and m2 != null);
        try std.testing.expectEqual(m1.?.start, m2.?.start);
        try std.testing.expectEqual(m1.?.end, m2.?.end);
    }

    // Explicit UTS #18 Unicode vs ASCII \b / \B distinction
    {
        const text = "caf\u{00E9} caf\n";
        var re_uni = try wg.Regex.init(gpa, "\\bcaf\\b", .{ .unicode_word_boundary = true });
        defer re_uni.deinit();
        var re_asc = try wg.Regex.init(gpa, "\\bcaf\\b", .{ .unicode_word_boundary = false });
        defer re_asc.deinit();

        var su = helpers.CountEventSink{};
        var sa = helpers.CountEventSink{};
        const ru = try wg.searchSourceSlice(helpers.CountEventSink, &su, "b", text, &re_uni, .{});
        const ra = try wg.searchSourceSlice(helpers.CountEventSink, &sa, "b", text, &re_asc, .{});
        try std.testing.expectEqual(@as(u64, 1), ru.matches); // only standalone "caf"
        try std.testing.expectEqual(@as(u64, 2), ra.matches); // "caf" in "café" + standalone "caf"
    }

    // Run Unicode property regex against golden utf8_multilingual.txt fixture
    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);
    var re_han = try wg.Regex.init(gpa, "\\p{Han}+", .{});
    defer re_han.deinit();
    var s_han = helpers.CountEventSink{};
    const r_han = try wg.searchSourceSlice(helpers.CountEventSink, &s_han, "utf8", utf8_fix, &re_han, .{});
    try std.testing.expect(r_han.matches > 0);
}

test "Domain 3: RegexSet multi-pattern simultaneous matching and ascending IDs" {
    const gpa = std.testing.allocator;

    const pats = [_][]const u8{
        "ERROR\\s+[0-9]+",
        "WARN\\s+[a-z]+",
        "token=[0-9a-f]{8}",
        "user:[A-Za-z_]+",
        "\\p{Han}+",
        "shard_[0-9]{2}",
        "timeout=[0-9]+ms",
        "FATAL_CRASH",
    };

    var rs = try wg.RegexSet.init(gpa, &pats, .{});
    defer rs.deinit();

    const line = "ERROR 502 user:alice token=deadbeef shard_09 timeout=150ms \u{6D4B}\u{8BD5}\n";
    try std.testing.expect(rs.isMatch(line));

    var ids: [16]u32 = undefined;
    const n = rs.matches(line, &ids);
    try std.testing.expectEqual(@as(usize, 6), n);
    try std.testing.expectEqualSlices(u32, &.{ 0, 2, 3, 4, 5, 6 }, ids[0..n]);

    // Verify searchSourceSlice delivers valid pattern_ids
    var rec = helpers.EventRecorder.init(gpa);
    defer rec.deinit();
    const res = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "rs", line, &rs, .{});
    try std.testing.expectEqual(@as(u64, 1), res.matched_lines);
    try std.testing.expect(rec.match_lines.items[0].spans.len >= 1);
    try std.testing.expectEqual(@as(?u32, 0), rec.match_lines.items[0].spans[0].pattern_id);
}

test "Domain 3: Multiline (-U) on multiline_blocks.txt, Captures $1..$32 & named ${name} replacement" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. Multiline (-U) on real multiline_blocks.txt fixture
    const ml_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/adversarial/multiline_blocks.txt");
    defer gpa.free(ml_fix);
    try std.testing.expect(ml_fix.len > 0);

    // Match multi-line brace or indented blocks (e.g. struct/fn/Traceback spanning at least one newline)
    var re_ml = try wg.Regex.init(gpa, "[A-Za-z_][A-Za-z0-9_ ]*\\{\\n[^\\}]*\\}", .{
        .multiline = true,
        .dot_all = false,
    });
    defer re_ml.deinit();
    var rec_ml = helpers.EventRecorder.init(gpa);
    defer rec_ml.deinit();
    const res_ml = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ml, "ml", ml_fix, &re_ml, .{
        .multiline = true,
    });
    try std.testing.expect(res_ml.matched_lines > 0);
    // Verify at least one emitted match actually spans a newline inside `bytes`
    var saw_cross_line = false;
    for (rec_ml.match_lines.items) |ev| {
        if (std.mem.findScalar(u8, ev.bytes, '\n') != null) {
            saw_cross_line = true;
            break;
        }
    }
    try std.testing.expect(saw_cross_line);

    // 2. Named captures (?P<name>...) and (?<name>...) + replacement ${name} / $1 / $$
    {
        var re_named = try wg.Regex.init(gpa, "(?P<level>ERROR|WARN):\\s+(?<svc>[a-z_]+)\\s+code=(?P<code>[0-9]+)", .{});
        defer re_named.deinit();
        try std.testing.expectEqual(@as(?usize, 1), re_named.groupIndexByName("level"));
        try std.testing.expectEqual(@as(?usize, 2), re_named.groupIndexByName("svc"));
        try std.testing.expectEqual(@as(?usize, 3), re_named.groupIndexByName("code"));

        const hay = "ts=1 ERROR: auth_svc code=401 retry\n";
        const caps = re_named.findCaptures(hay, 0, .earliest) orelse return error.ExpectedMatch;
        const g_svc = caps.byName(&re_named, "svc") orelse return error.ExpectedGroup;
        try std.testing.expectEqualStrings("auth_svc", hay[g_svc.start..g_svc.end]);
        try std.testing.expectEqualStrings("401", caps.slice(hay, 3).?);

        var rec_rep = helpers.EventRecorder.init(gpa);
        defer rec_rep.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_rep, "rep", hay, &re_named, .{
            .allocator = gpa,
            .replacement = "[${svc}@${code}:$1:$$]",
        });
        try std.testing.expectEqual(@as(usize, 1), rec_rep.match_lines.items.len);
        const rep = rec_rep.match_lines.items[0].replaced orelse return error.ExpectedReplacement;
        try std.testing.expectEqualStrings("ts=1 [auth_svc@401:ERROR:$] retry", rep);
    }

    // 3. Full 32 capture groups ($1..$32)
    {
        const pat32 =
            "(a)(b)(c)(d)(e)(f)(g)(h)" ++
            "(i)(j)(k)(l)(m)(n)(o)(p)" ++
            "(q)(r)(s)(t)(u)(v)(w)(x)" ++
            "(y)(z)(0)(1)(2)(3)(4)(5)";
        var re32 = try wg.Regex.init(gpa, pat32, .{});
        defer re32.deinit();
        const hay32 = "abcdefghijklmnopqrstuvwxyz012345\n";
        const caps32 = re32.findCaptures(hay32, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("a", caps32.slice(hay32, 1).?);
        try std.testing.expectEqualStrings("p", caps32.slice(hay32, 16).?);
        try std.testing.expectEqualStrings("5", caps32.slice(hay32, 32).?);

        var rec32 = helpers.EventRecorder.init(gpa);
        defer rec32.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec32, "c32", hay32, &re32, .{
            .allocator = gpa,
            .replacement = "${1}-${16}-${32}",
        });
        try std.testing.expectEqualStrings("a-p-5", rec32.match_lines.items[0].replaced.?);
    }
}

test "Domain 3: invert, max_count, -A/-B/-C context & context_break, line_filter" {
    const gpa = std.testing.allocator;

    const doc =
        "line 1\n" ++
        "line 2 HIT_A\n" ++
        "line 3\n" ++
        "line 4\n" ++
        "line 5\n" ++
        "line 6\n" ++
        "line 7 HIT_B\n" ++
        "line 8\n" ++
        "line 9 HIT_C\n" ++
        "line 10\n";

    var re = try wg.Regex.init(gpa, "HIT_[A-Z]", .{});
    defer re.deinit();

    // invert = true
    {
        var s = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "inv", doc, &re, .{ .invert = true });
        try std.testing.expectEqual(@as(u64, 7), r.matched_lines);
    }

    // max_count = 2
    {
        var s = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "mc", doc, &re, .{ .max_count = 2 });
        try std.testing.expectEqual(@as(u64, 2), r.matched_lines);
        try std.testing.expectEqual(wg.Outcome.stopped, r.outcome);
    }

    // Asymmetric -B 1 -A 1 context: line 2 (ctx 1,3) [break] line 7 (ctx 6,8) merged with line 9 (ctx 10)
    {
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "ctx", doc, &re, .{
            .before = 1,
            .after = 1,
        });
        try std.testing.expectEqual(@as(u64, 3), r.matched_lines);
        try std.testing.expectEqual(@as(u64, 1), rec.context_breaks);
        // Context lines: 1, 3, 6, 8, 10 -> 5 context events
        try std.testing.expectEqual(@as(usize, 5), rec.context_lines.items.len);
    }

    // Pre-quota line_filter: reject HIT_A before consuming max_count=1 -> HIT_B must still be returned!
    {
        const Filter = struct {
            fn keep(_: ?*anyopaque, cand: wg.LineFilterCandidate) bool {
                return std.mem.find(u8, cand.bytes, "HIT_A") == null;
            }
        };
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "lf", doc, &re, .{
            .max_count = 1,
            .line_filter = Filter.keep,
        });
        try std.testing.expectEqual(@as(u64, 1), r.matched_lines);
        try std.testing.expectEqual(@as(u64, 7), rec.match_lines.items[0].line_number);
    }
}

test "Domain 3: ReDoS linear-time guard on redos_traps.txt and CompileDiagnostic precision" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const redos_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/adversarial/redos_traps.txt");
    defer gpa.free(redos_fix);
    try std.testing.expect(redos_fix.len > 0);

    // Classic exponential backtracking patterns that hang PCRE/JS/Python engines for years
    const evil_patterns = [_][]const u8{
        "(a+)+b",
        "(a|aa)+b",
        "a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaa",
        "([a-zA-Z]+)*$",
        "\\s+\\s+\\s+!$",
    };

    const start = std.Io.Timestamp.now(io, .awake);
    for (evil_patterns) |pat| {
        var re = try wg.Regex.init(gpa, pat, .{});
        defer re.deinit();
        var s = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "redos", redos_fix, &re, .{
            .allocator = gpa,
            .max_source_bytes = 64 * 1024 * 1024,
            .max_request_bytes = 64 * 1024 * 1024,
        });
        try std.testing.expectEqual(wg.Outcome.complete, r.outcome);
    }
    const elapsed_ns = start.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds;
    // Must complete all 5 ReDoS regexes over the entire fixture well under 2 seconds (even in Debug!)
    try std.testing.expect(elapsed_ns < 2 * std.time.ns_per_s);

    // CompileDiagnostic exact reporting for Regex and RegexSet
    {
        var diag: wg.CompileDiagnostic = .{};
        try std.testing.expectError(
            error.RegexSyntax,
            wg.Regex.initDiagnostic(gpa, "abc(def[0-9]+", .{}, &diag),
        );
        try std.testing.expectEqual(wg.DiagnosticCode.unclosed_group, diag.code);
        try std.testing.expect(diag.message.len > 0);
        try std.testing.expectEqual(@as(usize, 1), diag.line);
        try std.testing.expect(diag.column >= 4);
    }

    {
        var diag: wg.CompileDiagnostic = .{};
        const bad_set = [_][]const u8{ "valid_pat", "also_valid", "bad_[z-a]_range" };
        try std.testing.expectError(
            error.RegexSyntax,
            wg.RegexSet.initDiagnostic(gpa, &bad_set, .{}, &diag),
        );
        try std.testing.expectEqual(@as(?usize, 2), diag.pattern_index);
        try std.testing.expectEqual(wg.DiagnosticCode.invalid_char_range, diag.code);
    }
}
