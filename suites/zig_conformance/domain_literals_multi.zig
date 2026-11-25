//! Conformance Tests: Domain 1 (Single Literals: `Finder`) & Domain 2 (Multi-Literal OR: `Multi`).
//!
//! Exercises case-folding (sensitive, ASCII `-i`, smart-case, Unicode Simple Case Folding
//! `K`, `ſ`, `ß`/`ẞ`), rare vs frequent bytes, match density regimes, Unicode vs ASCII
//! `whole_word`, `Multi` engine dispatch (`ByteSet`, `RarePair`, `Teddy`, `AhoCorasick`, `Mixed`),
//! exact `pattern_id` tie-breaking, and ghost-byte / prefilter-trap fixtures.

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

test "Domain 1: Finder sensitive, ASCII -i, smart-case, and Unicode case-folding (K, ſ, ß/ẞ)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1A. Targeted Unicode Simple Case Folding traps
    const trap_text =
        "Measurement: 300 \u{212A}elvin_unit\n" ++ // U+212A Kelvin sign -> k/K
        "Historic: \u{017F}ocket_stream\n" ++ // U+017F long s -> s/S
        "German: STRA\u{1E9E}E and stra\u{00DF}e\n" ++ // U+1E9E / U+00DF
        "Greek: \u{0394}elta and \u{03B4}elta\n" ++ // Δ / δ
        "Cyrillic: \u{041F}\u{0420}\u{0418}\u{0412}\u{0415}\u{0422} and \u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}\n";

    // Kelvin: ASCII 'k' folds to U+212A under unicode_case = true, NOT under ASCII-only
    {
        var f_ascii = try wg.Finder.init("kelvin_unit", .{ .case = .insensitive, .unicode_case = false });
        try std.testing.expect(f_ascii.find(trap_text, 0, .earliest) == null);

        var f_uni = try wg.Finder.init("kelvin_unit", .{ .case = .insensitive, .unicode_case = true });
        const hit = f_uni.find(trap_text, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\u{212A}elvin_unit", trap_text[hit.start..hit.end]);
    }

    // Long s (ſ): ASCII 's' folds to U+017F under unicode_case = true
    {
        var f_uni = try wg.Finder.init("socket_stream", .{ .case = .insensitive, .unicode_case = true });
        const hit = f_uni.find(trap_text, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\u{017F}ocket_stream", trap_text[hit.start..hit.end]);
    }

    // Sharp s: ß <-> ẞ (both uppercase and lowercase lines must match)
    {
        var f_sharp = try wg.Finder.init("stra\u{00DF}e", .{ .case = .insensitive, .unicode_case = true });
        var sink = helpers.CountEventSink{};
        const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "trap", trap_text, &f_sharp, .{});
        try std.testing.expectEqual(@as(u64, 1), res.matched_lines);
        try std.testing.expectEqual(@as(u64, 2), res.matches);
    }

    // Greek & Cyrillic Unicode folding
    {
        var f_greek = try wg.Finder.init("\u{03B4}elta", .{ .case = .insensitive, .unicode_case = true });
        var sink = helpers.CountEventSink{};
        const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "trap", trap_text, &f_greek, .{});
        try std.testing.expectEqual(@as(u64, 2), res.matches);

        var f_cyr = try wg.Finder.init("\u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}", .{ .case = .insensitive, .unicode_case = true });
        var sink2 = helpers.CountEventSink{};
        const res2 = try wg.searchSourceSlice(helpers.CountEventSink, &sink2, "trap", trap_text, &f_cyr, .{});
        try std.testing.expectEqual(@as(u64, 2), res2.matches);
    }

    // Smart-case: all-lowercase pattern is insensitive; mixed-case is sensitive
    {
        var f_smart_lo = try wg.Finder.init("german:", .{ .case = .smart });
        var f_smart_hi = try wg.Finder.init("GERMAN:", .{ .case = .smart });
        try std.testing.expect(f_smart_lo.find(trap_text, 0, .earliest) != null);
        try std.testing.expect(f_smart_hi.find(trap_text, 0, .earliest) == null);
    }

    // 1B. Validate against golden multilingual fixture on disk
    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);
    try std.testing.expect(utf8_fix.len > 0);
    try std.testing.expect(std.unicode.utf8ValidateSlice(utf8_fix));

    // Verify Unicode case-insensitive match count is >= ASCII-only match count for 'k' / 's' tokens
    for ([_][]const u8{ "kelvin", "strasse", "stra\u{00DF}e" }) |pat| {
        var f_sens = try wg.Finder.init(pat, .{ .case = .sensitive });
        var f_uni = try wg.Finder.init(pat, .{ .case = .insensitive, .unicode_case = true });
        var s_sens = helpers.CountEventSink{};
        var s_uni = helpers.CountEventSink{};
        const r_sens = try wg.searchSourceSlice(helpers.CountEventSink, &s_sens, "utf8", utf8_fix, &f_sens, .{});
        const r_uni = try wg.searchSourceSlice(helpers.CountEventSink, &s_uni, "utf8", utf8_fix, &f_uni, .{});
        try std.testing.expect(r_uni.matches >= r_sens.matches);
    }
}

test "Domain 1: Finder rare vs frequent bytes, long-pattern TwoWay fallback, densities, and SliceIter" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Empty pattern matches zero-width once per non-empty line; newline rejected unless multiline
    {
        var f_empty = try wg.Finder.init("", .{});
        var sink = helpers.CountEventSink{};
        const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "e", "a\nb\nc\n", &f_empty, .{});
        try std.testing.expectEqual(@as(u64, 3), res.matched_lines);

        try std.testing.expectError(error.PatternHasNewline, wg.Finder.init("foo\nbar", .{}));
        var f_ml = try wg.Finder.init("foo\nbar", .{ .multiline = true });
        try std.testing.expect(f_ml.find("xxxfoo\nbarzzz", 0, .earliest) != null);
    }

    // Repetitive prefix >32B triggering adaptive PackedPair -> TwoWay fallback
    {
        const pat = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"; // 42B
        var hay = try gpa.alloc(u8, 65536);
        defer gpa.free(hay);
        @memset(hay, 'a');
        hay[hay.len - 1] = 'b';
        var f = try wg.Finder.init(pat, .{ .prefilter_fp_threshold = 0.5 });
        const hit = f.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(hay.len - pat.len, hit.start);
        try std.testing.expectEqual(hay.len, hit.end);
    }

    // Zero, sparse, and dense match densities + rare vs frequent single-byte (memchr path)
    {
        const lines = try gpa.alloc(u8, 4096);
        defer gpa.free(lines);
        var pos: usize = 0;
        var idx: usize = 0;
        while (pos + 32 <= lines.len) : ({
            pos += 32;
            idx += 1;
        }) {
            const tpl = if (idx == 64)
                "line_with_RARE_Z_and_e_dense__\n"
            else
                "line_with_frequent_e_dense____\n";
            @memcpy(lines[pos .. pos + tpl.len], tpl);
        }
        const hay = lines[0..pos];

        var f_zero = try wg.Finder.init("NEVER_APPEARS_XYZ_999", .{});
        var f_rare = try wg.Finder.init("Z", .{});
        var f_freq = try wg.Finder.init("e", .{});

        var s0 = helpers.CountEventSink{};
        var sr = helpers.CountEventSink{};
        var sf = helpers.CountEventSink{};
        const r0 = try wg.searchSourceSlice(helpers.CountEventSink, &s0, "d", hay, &f_zero, .{});
        const rr = try wg.searchSourceSlice(helpers.CountEventSink, &sr, "d", hay, &f_rare, .{});
        const rf = try wg.searchSourceSlice(helpers.CountEventSink, &sf, "d", hay, &f_freq, .{});

        try std.testing.expectEqual(@as(u64, 0), r0.matched_lines);
        try std.testing.expectEqual(@as(u64, 1), rr.matched_lines);
        try std.testing.expectEqual(@as(u64, idx), rf.matched_lines);

        // SliceIter parity with searchSourceSlice
        var iter = wg.SliceIter(*const wg.Finder){
            .matcher = &f_rare,
            .haystack = hay,
            .line_numbers = true,
        };
        var iter_count: u64 = 0;
        while (iter.next()) |line| {
            iter_count += 1;
            try std.testing.expectEqual(@as(?u64, 65), line.number);
        }
        try std.testing.expectEqual(@as(u64, 1), iter_count);
    }

    // Optional Tier 1 standard corpus check when generated
    if (try helpers.readOptionalFile(gpa, io, "corpus/generated/standard/prose_en.txt")) |prose| {
        defer gpa.free(prose);
        var f_sh = try wg.Finder.init("Sherlock", .{ .case = .sensitive });
        var f_miss = try wg.Finder.init("ZZZ_UNLIKELY_SENTINEL_987654", .{ .case = .sensitive });
        var s_sh = helpers.CountEventSink{};
        var s_miss = helpers.CountEventSink{};
        const r_sh = try wg.searchSourceSlice(helpers.CountEventSink, &s_sh, "prose", prose, &f_sh, .{
            .max_source_bytes = 64 * 1024 * 1024,
            .max_request_bytes = 64 * 1024 * 1024,
            .max_output_bytes = 8 * 1024 * 1024,
        });
        const r_miss = try wg.searchSourceSlice(helpers.CountEventSink, &s_miss, "prose", prose, &f_miss, .{
            .max_source_bytes = 64 * 1024 * 1024,
            .max_request_bytes = 64 * 1024 * 1024,
        });
        try std.testing.expect(r_sh.matched_lines > 0);
        try std.testing.expectEqual(@as(u64, 0), r_miss.matched_lines);
    }
}

test "Domain 1: whole_word Unicode (whole_word_unicode=true) vs ASCII (whole_word_unicode=false)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Critical distinction: "caf" followed by UTF-8 'é' (U+00E9, Unicode Alphabetic).
    // Under Unicode UTS #18 whole_word, 'é' IS a word char -> "caf" MUST NOT match "café".
    // Under ASCII whole_word (rg -w --no-unicode), 0xC3 is NOT in [0-9A-Za-z_] -> "caf" MATCHES "café"!
    const sample =
        "caf\u{00E9} latte\n" ++ // "café"
        "caf alone\n" ++
        "na\u{00EF}ve\n" ++ // "naïve"
        "\u{4E2D}\u{6587}foo\u{8BCD}\n" ++ // "中文foo词"
        "(foo) foo_bar\n";

    var f_caf = try wg.Finder.init("caf", .{});
    {
        var s_uni = helpers.CountEventSink{};
        const r_uni = try wg.searchSourceSlice(helpers.CountEventSink, &s_uni, "w", sample, &f_caf, .{
            .whole_word = true,
            .whole_word_unicode = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_uni.matched_lines); // only "caf alone"

        var s_asc = helpers.CountEventSink{};
        const r_asc = try wg.searchSourceSlice(helpers.CountEventSink, &s_asc, "w", sample, &f_caf, .{
            .whole_word = true,
            .whole_word_unicode = false,
        });
        try std.testing.expectEqual(@as(u64, 2), r_asc.matched_lines); // "café" AND "caf alone"
    }

    // "foo" surrounded by CJK Han characters: Unicode rejects, ASCII accepts
    var f_foo = try wg.Finder.init("foo", .{});
    {
        var s_uni = helpers.CountEventSink{};
        const r_uni = try wg.searchSourceSlice(helpers.CountEventSink, &s_uni, "w", sample, &f_foo, .{
            .whole_word = true,
            .whole_word_unicode = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_uni.matched_lines); // only "(foo)"

        var s_asc = helpers.CountEventSink{};
        const r_asc = try wg.searchSourceSlice(helpers.CountEventSink, &s_asc, "w", sample, &f_foo, .{
            .whole_word = true,
            .whole_word_unicode = false,
        });
        try std.testing.expectEqual(@as(u64, 2), r_asc.matched_lines); // "中文foo词" AND "(foo)"
    }

    // whole_line ignores whole_word
    {
        var f_line = try wg.Finder.init("caf alone", .{});
        var s_wl = helpers.CountEventSink{};
        const r_wl = try wg.searchSourceSlice(helpers.CountEventSink, &s_wl, "w", sample, &f_line, .{
            .whole_line = true,
            .whole_word = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_wl.matched_lines);
    }

    // Exercise on real utf8_multilingual.txt fixture as well
    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);
    var f_fix = try wg.Finder.init("caf", .{});
    var su = helpers.CountEventSink{};
    var sa = helpers.CountEventSink{};
    const ru = try wg.searchSourceSlice(helpers.CountEventSink, &su, "f", utf8_fix, &f_fix, .{
        .whole_word = true,
        .whole_word_unicode = true,
    });
    const ra = try wg.searchSourceSlice(helpers.CountEventSink, &sa, "f", utf8_fix, &f_fix, .{
        .whole_word = true,
        .whole_word_unicode = false,
    });
    try std.testing.expect(ra.matches >= ru.matches);
}

test "Domain 2: Multi dispatch across ByteSet, RarePair, Teddy, AhoCorasick (2, 16, 64, 128 patterns)" {
    const gpa = std.testing.allocator;

    // 1. ByteSet (2 single-byte patterns)
    {
        const pats = [_][]const u8{ "Q", "Z" };
        var m = try wg.Multi.init(gpa, &pats, .{});
        defer m.deinit();
        try std.testing.expectEqualStrings("bytes", m.engineName());
        const hit = m.find("abcZdefQ", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hit.start);
        try std.testing.expectEqual(@as(?u32, 1), hit.pattern_id);
    }

    // 2. RarePair (2 multi-byte patterns -> always "pairs" regardless of Teddy build flag)
    {
        const pats = [_][]const u8{ "NEEDLE_ALPHA", "NEEDLE_OMEGA" };
        var m = try wg.Multi.init(gpa, &pats, .{});
        defer m.deinit();
        try std.testing.expectEqualStrings("pairs", m.engineName());
        const hit = m.find("...NEEDLE_OMEGA...NEEDLE_ALPHA...", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hit.start);
        try std.testing.expectEqual(@as(?u32, 1), hit.pattern_id);
    }

    // 3. Teddy tier (17 distinct 2-byte digrams: >16 pair rules -> "teddy" with Teddy enabled, or "ac" with -Dteddy=off)
    {
        var pat_bufs17: [17][2]u8 = undefined;
        var pats17: [17][]const u8 = undefined;
        for (0..17) |i| {
            pat_bufs17[i] = .{
                @as(u8, 'A') + @as(u8, @intCast(i / 16)),
                @as(u8, 'a') + @as(u8, @intCast(i % 16)),
            };
            pats17[i] = &pat_bufs17[i];
        }
        var m = try wg.Multi.init(gpa, &pats17, .{});
        defer m.deinit();
        const eng = m.engineName();
        try std.testing.expect(std.mem.eql(u8, eng, "teddy") or std.mem.eql(u8, eng, "ac"));

        var hay_buf: [64]u8 = undefined;
        const hay = try std.fmt.bufPrint(&hay_buf, "0000000{s}999999{s}", .{ pats17[13], pats17[0] });
        const hit = m.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 7), hit.start);
        try std.testing.expectEqual(@as(?u32, 13), hit.pattern_id);
    }

    // 4. Aho-Corasick tier (64 and 128 distinct 2-byte digrams -> >16 pair rules & >32 patterns -> always "ac")
    for ([_]usize{ 64, 128 }) |count| {
        var pat_bufs = try gpa.alloc([2]u8, count);
        defer gpa.free(pat_bufs);
        var pat_slices = try gpa.alloc([]const u8, count);
        defer gpa.free(pat_slices);
        for (0..count) |i| {
            pat_bufs[i] = .{
                @as(u8, 'A') + @as(u8, @intCast(i / 16)),
                @as(u8, 'a') + @as(u8, @intCast(i % 16)),
            };
            pat_slices[i] = &pat_bufs[i];
        }
        var m = try wg.Multi.init(gpa, pat_slices, .{});
        defer m.deinit();
        try std.testing.expectEqualStrings("ac", m.engineName());

        var hay_buf: [128]u8 = undefined;
        const target_id = count - 3;
        const hay = try std.fmt.bufPrint(&hay_buf, "000000000000 {s} 99999999", .{pat_slices[target_id]});
        const hit = m.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, @intCast(target_id)), hit.pattern_id);
    }

    // 5. Mixed per-pattern smart-case ("mixed") + PatternCountExceeded / PatternBytesExceeded
    {
        const mixed_pats = [_][]const u8{ "lowercase", "UPPERCASE" };
        var m_mixed = try wg.Multi.init(gpa, &mixed_pats, .{ .case = .smart });
        defer m_mixed.deinit();
        try std.testing.expectEqualStrings("mixed", m_mixed.engineName());
        try std.testing.expect(m_mixed.find("LoWeRcAsE", 0, .earliest) != null);
        try std.testing.expect(m_mixed.find("uppercase", 0, .earliest) == null);
        try std.testing.expect(m_mixed.find("UPPERCASE", 0, .earliest) != null);

        try std.testing.expectError(
            error.PatternCountExceeded,
            wg.Multi.init(gpa, &mixed_pats, .{ .max_pattern_count = 1 }),
        );
        try std.testing.expectError(
            error.PatternBytesExceeded,
            wg.Multi.init(gpa, &mixed_pats, .{ .max_pattern_bytes = 5 }),
        );
    }
}

test "Domain 2: Multi exact pattern_id tie-breaking and prefilter_fp_trap.txt ghost-byte parity" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // Tie-breaking: overlapping patterns in .earliest vs .leftmost_first
    {
        const pats = [_][]const u8{ "foobar", "foo", "bar" };
        var m = try wg.Multi.init(gpa, &pats, .{});
        defer m.deinit();

        // In earliest: "foo" ends at 3 (< 6), so pattern_id 1 wins
        const h_early = m.find("foobar", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 1), h_early.pattern_id);
        try std.testing.expectEqual(@as(usize, 0), h_early.start);
        try std.testing.expectEqual(@as(usize, 3), h_early.end);

        // In leftmost_first: at start=0, pattern 0 ("foobar") has smaller pattern_id than pattern 1 ("foo")
        const h_left = m.find("foobar", 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 0), h_left.pattern_id);
        try std.testing.expectEqual(@as(usize, 0), h_left.start);
        try std.testing.expectEqual(@as(usize, 6), h_left.end);
    }

    // Ghost-byte / prefilter-trap fixture parity against brute-force line oracle
    const trap = try helpers.readFixture(gpa, io, "corpus/fixtures/adversarial/prefilter_fp_trap.txt");
    defer gpa.free(trap);
    try std.testing.expect(trap.len > 0);

    // Classic Teddy ghost-byte collision set + common prefix traps (16 patterns -> exercises Teddy/AC)
    const ghost_pats = [_][]const u8{
        "DEA_HIT",      "DFB_HIT",        "DEB_REAL",       "ERROR_TIMEOUT",
        "WARN_RETRY",   "FATAL_ABORT",    "AKIAIOSFODNN",   "ghp_secret01",
        "sk_live_0001", "PREFIX_MATCH_A", "PREFIX_MATCH_B", "PREFIX_MATCH_C",
        "GHOST_ALPHA",  "GHOST_BRAVO",    "NEEDLE_EXACT",   "CALIBRATED_HIT",
    };
    var m = try wg.Multi.init(gpa, &ghost_pats, .{});
    defer m.deinit();

    var rec = helpers.EventRecorder.init(gpa);
    defer rec.deinit();
    const res = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "trap", trap, &m, .{
        .match_mode = .leftmost_first,
        .max_source_bytes = 64 * 1024 * 1024,
        .max_request_bytes = 64 * 1024 * 1024,
        .max_output_bytes = 8 * 1024 * 1024,
    });

    // Brute-force oracle: count lines containing any pattern in ghost_pats
    var expected_lines: u64 = 0;
    var line_it = std.mem.splitScalar(u8, trap, '\n');
    while (line_it.next()) |raw_line| {
        if (raw_line.len == 0 and line_it.index == null) break;
        const line = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        var matched = false;
        for (ghost_pats) |p| {
            if (std.mem.find(u8, line, p) != null) {
                matched = true;
                break;
            }
        }
        if (matched) expected_lines += 1;
    }

    try std.testing.expectEqual(expected_lines, res.matched_lines);
    try std.testing.expectEqual(expected_lines, rec.match_lines.items.len);

    // Verify every reported span and pattern_id matches the actual bytes in the line!
    for (rec.match_lines.items) |ev| {
        for (ev.spans) |sp| {
            const pid = sp.pattern_id orelse return error.MissingPatternId;
            try std.testing.expect(pid < ghost_pats.len);
            try std.testing.expectEqualStrings(ghost_pats[pid], ev.bytes[sp.start..sp.end]);
        }
    }
}
