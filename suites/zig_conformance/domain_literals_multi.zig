//! Conformance Tests: Domain 1 (Single Literals: `Finder`, `memchr`, `two_way`)
//! and Domain 2 (Multi-Literal OR: `Multi`).
//!
//! Exercises:
//! - Case-folding (sensitive, ASCII `-i`, smart-case, Unicode Simple Case Folding
//!   `K`, `ſ`, `ß`/`ẞ`, 3-way Greek `Σ`/`σ`/`ς`, `ÿ`/`Ÿ`, `Œ`/`œ`, and Turkish `İ`/`ı` C+S semantics)
//! - Exact ground-truth checks against `corpus/fixtures/expected_counts.json`
//! - `Finder.findWatched` (fused NUL detection), custom `FindOptions.frequency`, `requiredLiteral`
//! - Pattern length sweep (1B..512B), adaptive `PackedPair` -> `TwoWay` fallback, `two_way.TwoWay` & `memchr`
//! - `whole_word` Unicode vs ASCII + half-boundaries (`-2` vs `(-2)`), `whole_line` CRLF/empty, `SliceIter`
//! - `Multi` 4-tier dispatch (`ByteSet`, `RarePair`, `Teddy`, `AhoCorasick`, `Mixed`), `initFromText`,
//!   Unicode folding & `max_unicode_variants`, multiline, 500–1024 pattern stress, and 4-tier brute-force oracle

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

/// Naive brute-force multi-pattern oracle matching `wg.MatchMode` tie-breaking rules:
/// - `.earliest`: smallest `end`, then smallest `start`, then smallest `pattern_id`.
/// - `.leftmost_first`: smallest `start`, then smallest `pattern_id`.
fn bruteForceMultiFind(
    patterns: []const []const u8,
    haystack: []const u8,
    start: usize,
    mode: wg.MatchMode,
    ignore_ascii_case: bool,
) ?wg.Match {
    if (start > haystack.len) return null;
    var best: ?wg.Match = null;
    for (patterns, 0..) |pat, pid_usize| {
        const pid: u32 = @intCast(pid_usize);
        if (pat.len == 0) {
            const cand = wg.Match{ .start = start, .end = start, .pattern_id = pid };
            if (isBetterMatch(cand, best, mode)) best = cand;
            continue;
        }
        if (pat.len > haystack.len - start) continue;
        var pos = start;
        while (pos + pat.len <= haystack.len) : (pos += 1) {
            const eq = if (ignore_ascii_case)
                std.ascii.eqlIgnoreCase(haystack[pos .. pos + pat.len], pat)
            else
                std.mem.eql(u8, haystack[pos .. pos + pat.len], pat);
            if (eq) {
                const cand = wg.Match{ .start = pos, .end = pos + pat.len, .pattern_id = pid };
                if (isBetterMatch(cand, best, mode)) best = cand;
                break; // earliest occurrence of this pattern from `start`
            }
        }
    }
    return best;
}

fn isBetterMatch(cand: wg.Match, cur_opt: ?wg.Match, mode: wg.MatchMode) bool {
    const cur = cur_opt orelse return true;
    return switch (mode) {
        .earliest => {
            if (cand.end != cur.end) return cand.end < cur.end;
            if (cand.start != cur.start) return cand.start < cur.start;
            return cand.pattern_id.? < cur.pattern_id.?;
        },
        .leftmost_first => {
            if (cand.start != cur.start) return cand.start < cur.start;
            return cand.pattern_id.? < cur.pattern_id.?;
        },
    };
}

test "Domain 1: Finder case-folding (K, ſ, ß/ẞ, Σ/σ/ς, ÿ/Ÿ, Œ/œ, Turkish İ/ı) & expected_counts.json" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var expected = try helpers.ExpectedCounts.load(gpa, io);
    defer expected.deinit();

    // 1A. Targeted Unicode Simple Case Folding (C+S) & smart-case
    const trap_text =
        "Measurement: 300 \u{212A}elvin_unit\n" ++ // U+212A Kelvin sign -> k/K
        "Historic: \u{017F}ocket_stream\n" ++ // U+017F long s -> s/S
        "German: STRA\u{1E9E}E and stra\u{00DF}e\n" ++ // U+1E9E / U+00DF
        "Greek: \u{0394}elta \u{03B4}elta \u{03A3}igma \u{03C3}igma \u{03C2}igma\n" ++ // Δ/δ & 3-way Σ/σ/ς
        "LatinExt: \u{0178}et \u{00FF}et \u{0152}uvre \u{0153}uvre\n" ++ // Ÿ/ÿ & Œ/œ
        "Cyrillic: \u{041F}\u{0420}\u{0418}\u{0412}\u{0415}\u{0422} and \u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}\n" ++
        "Turkish: \u{0130}stanbul and \u{0131}stanbul and istanbul and ISTANBUL\n";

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

    // Sharp s (ß <-> ẞ), 3-way Greek Sigma (Σ/σ/ς), Ÿ/ÿ, Œ/œ, Cyrillic
    {
        const fold_cases = [_]struct { pat: []const u8, expect_matches: u64 }{
            .{ .pat = "stra\u{00DF}e", .expect_matches = 2 },
            .{ .pat = "\u{03B4}elta", .expect_matches = 2 },
            .{ .pat = "\u{03C3}igma", .expect_matches = 3 }, // Σ, σ, and final ς!
            .{ .pat = "\u{00FF}et", .expect_matches = 2 }, // Ÿ and ÿ
            .{ .pat = "\u{0153}uvre", .expect_matches = 2 }, // Œ and œ
            .{ .pat = "\u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}", .expect_matches = 2 },
        };
        for (fold_cases) |fc| {
            var f = try wg.Finder.init(fc.pat, .{ .case = .insensitive, .unicode_case = true });
            var sink = helpers.CountEventSink{};
            const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "trap", trap_text, &f, .{});
            try std.testing.expectEqual(fc.expect_matches, res.matches);
        }
    }

    // Turkish İ (U+0130) & ı (U+0131): under Unicode Simple Case Folding (C+S, matching ripgrep),
    // neither folds to ASCII 'i'/'I', and U+0130 is uppercase so `.smart` stays case-sensitive.
    {
        var f_ascii_i = try wg.Finder.init("istanbul", .{ .case = .insensitive, .unicode_case = true });
        var s_i = helpers.CountEventSink{};
        const r_i = try wg.searchSourceSlice(helpers.CountEventSink, &s_i, "tr", trap_text, &f_ascii_i, .{});
        try std.testing.expectEqual(@as(u64, 2), r_i.matches); // matches "istanbul" & "ISTANBUL", NOT "İstanbul"/"ıstanbul"

        var f_dotted_smart = try wg.Finder.init("\u{0130}stanbul", .{ .case = .smart, .unicode_case = true });
        try std.testing.expect(!f_dotted_smart.ignore_case); // U+0130 is uppercase -> smart keeps sensitive
        const hit_dot = f_dotted_smart.find(trap_text, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\u{0130}stanbul", trap_text[hit_dot.start..hit_dot.end]);

        var f_dotless = try wg.Finder.init("\u{0131}stanbul", .{ .case = .insensitive, .unicode_case = true });
        var s_dl = helpers.CountEventSink{};
        const r_dl = try wg.searchSourceSlice(helpers.CountEventSink, &s_dl, "tr", trap_text, &f_dotless, .{});
        try std.testing.expectEqual(@as(u64, 1), r_dl.matches);
    }

    // Smart-case: all-lowercase pattern is insensitive; mixed-case is sensitive
    {
        var f_smart_lo = try wg.Finder.init("german:", .{ .case = .smart });
        var f_smart_hi = try wg.Finder.init("GERMAN:", .{ .case = .smart });
        try std.testing.expect(f_smart_lo.find(trap_text, 0, .earliest) != null);
        try std.testing.expect(f_smart_hi.find(trap_text, 0, .earliest) == null);
    }

    // 1B. Exact ground-truth checks against corpus/fixtures/encodings/utf8_multilingual.txt & expected_counts.json
    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);
    try std.testing.expect(std.unicode.utf8ValidateSlice(utf8_fix));

    // Exact line count
    {
        var f_empty = try wg.Finder.init("", .{});
        var s_all = helpers.CountEventSink{};
        const r_all = try wg.searchSourceSlice(helpers.CountEventSink, &s_all, "utf8", utf8_fix, &f_empty, .{});
        try expected.expectFixtureLineCount("encodings", "utf8_multilingual.txt", r_all.matched_lines);
    }

    // Every calibrated needle in expected_counts.json -> exact sensitive match count
    const calibrated_needles = [_][]const u8{
        "Kelvin",
        "SHERLOCK_UTF8_NEEDLE",
        "caf\u{00E9}",
        "foo_bar",
        "stra\u{00DF}e",
        "\u{4E2D}\u{6587}\u{68C0}\u{7D22}\u{6D4B}\u{8BD5}",
        "\u{1F50D}",
    };
    for (calibrated_needles) |needle| {
        var f = try wg.Finder.init(needle, .{ .case = .sensitive });
        var sink = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "utf8", utf8_fix, &f, .{});
        try expected.expectFixtureCount("encodings", "utf8_multilingual.txt", needle, r.matches);
    }

    // Exact Unicode case-insensitive counts on utf8_multilingual.txt (no loose `>=` checks)
    {
        // "kelvin": line 11 has "(Kelvin", "Kelvin", "Kelvin", "kelvin"; line 18 has "Kelvin" -> 5 total (4 ASCII + 1 U+212A)
        var f_k_asc = try wg.Finder.init("kelvin", .{ .case = .insensitive, .unicode_case = false });
        var f_k_uni = try wg.Finder.init("kelvin", .{ .case = .insensitive, .unicode_case = true });
        var sk_a = helpers.CountEventSink{};
        var sk_u = helpers.CountEventSink{};
        const rk_a = try wg.searchSourceSlice(helpers.CountEventSink, &sk_a, "utf8", utf8_fix, &f_k_asc, .{});
        const rk_u = try wg.searchSourceSlice(helpers.CountEventSink, &sk_u, "utf8", utf8_fix, &f_k_uni, .{});
        try std.testing.expectEqual(@as(u64, 4), rk_a.matches);
        try std.testing.expectEqual(@as(u64, 5), rk_u.matches);

        // "straße": line 13 has "straße" & "STRAẞE"; line 18 has "straße" & "STRAẞE" -> 4 total under Unicode -i
        var f_ss_uni = try wg.Finder.init("stra\u{00DF}e", .{ .case = .insensitive, .unicode_case = true });
        var s_ss = helpers.CountEventSink{};
        const r_ss = try wg.searchSourceSlice(helpers.CountEventSink, &s_ss, "utf8", utf8_fix, &f_ss_uni, .{});
        try std.testing.expectEqual(@as(u64, 4), r_ss.matches);

        // Turkish İ / ı present on line 14 of utf8_multilingual.txt
        var f_tr_hi = try wg.Finder.init("\u{0130}stanbul", .{ .case = .sensitive });
        var f_tr_lo = try wg.Finder.init("\u{0131}stanbul", .{ .case = .sensitive });
        var str1 = helpers.CountEventSink{};
        var str2 = helpers.CountEventSink{};
        const rtr1 = try wg.searchSourceSlice(helpers.CountEventSink, &str1, "utf8", utf8_fix, &f_tr_hi, .{});
        const rtr2 = try wg.searchSourceSlice(helpers.CountEventSink, &str2, "utf8", utf8_fix, &f_tr_lo, .{});
        try std.testing.expectEqual(@as(u64, 1), rtr1.matches);
        try std.testing.expectEqual(@as(u64, 1), rtr2.matches);
    }
}

test "Domain 1: Finder findWatched (fused NUL), custom frequency, requiredLiteral, length sweep (1B..512B), TwoWay, memchr, SliceIter" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. Empty pattern & multiline newline check
    {
        var f_empty = try wg.Finder.init("", .{});
        var sink = helpers.CountEventSink{};
        const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "e", "a\nb\nc\n", &f_empty, .{});
        try std.testing.expectEqual(@as(u64, 3), res.matched_lines);

        try std.testing.expectError(error.PatternHasNewline, wg.Finder.init("foo\nbar", .{}));
        var f_ml = try wg.Finder.init("foo\nbar", .{ .multiline = true });
        const hit_ml = f_ml.find("xxxfoo\nbarzzz", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hit_ml.start);
        try std.testing.expectEqual(@as(usize, 10), hit_ml.end);
    }

    // 2. Finder.findWatched: fused NUL-race verification
    {
        var f = try wg.Finder.init("NEEDLE", .{});

        // Match before NUL -> match returned, nul remains null
        const hay_before = "prefix NEEDLE middle \x00 suffix";
        var nul1: ?usize = null;
        const m1 = f.findWatched(hay_before, 0, &nul1) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 7), m1.start);
        try std.testing.expectEqual(@as(usize, 13), m1.end);
        try std.testing.expectEqual(@as(?usize, null), nul1);

        // NUL before match -> nul records exact first NUL offset
        const hay_after = "prefix \x00 middle NEEDLE suffix";
        var nul2: ?usize = null;
        const m2 = f.findWatched(hay_after, 0, &nul2);
        try std.testing.expectEqual(@as(?usize, 7), nul2);
        if (m2) |hit| {
            try std.testing.expectEqual(@as(usize, 16), hit.start);
        }

        // NUL with no match -> null match, nul records exact NUL offset
        const hay_miss = "0123456789abcdef0123456789abcdef\x00no_hit_here";
        var nul3: ?usize = null;
        try std.testing.expectEqual(@as(?wg.Match, null), f.findWatched(hay_miss, 0, &nul3));
        try std.testing.expectEqual(@as(?usize, 32), nul3);
    }

    // 3. Custom FindOptions.frequency table + requiredLiteral()
    {
        var custom_freq: [256]u8 = @splat(128);
        custom_freq['e'] = 0; // force 'e' to be ranked rarest
        custom_freq['r'] = 1;
        custom_freq['Z'] = 255;

        const pat = "Zero_entropy_marker";
        var f_default = try wg.Finder.init(pat, .{});
        var f_custom = try wg.Finder.init(pat, .{ .frequency = custom_freq });

        const req = f_default.requiredLiteral() orelse return error.ExpectedRequiredLiteral;
        try std.testing.expectEqualStrings(pat, req.bytes);
        try std.testing.expectEqual(@as(usize, 0), req.offset_in_match);

        const hay = "prefix Zero_entropy_marker middle Zero_entropy_marker end";
        const h1 = f_default.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
        const h2 = f_custom.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(h1.start, h2.start);
        try std.testing.expectEqual(h1.end, h2.end);
        const h3 = f_default.find(hay, h1.end, .earliest) orelse return error.ExpectedMatch;
        const h4 = f_custom.find(hay, h2.end, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(h3.start, h4.start);
        try std.testing.expectEqual(h3.end, h4.end);
    }

    // 4. Pattern length sweep (1B, 2B, 3B, 7B, 16B, 31B, 32B, 33B, 64B, 128B, 512B)
    {
        var hay = try gpa.alloc(u8, 4096);
        defer gpa.free(hay);
        for (hay, 0..) |*b, idx| {
            b.* = 'a' + @as(u8, @intCast((idx * 17 + 3) % 26));
        }

        const lengths = [_]usize{ 1, 2, 3, 7, 16, 31, 32, 33, 64, 128, 512 };
        for (lengths) |plen| {
            const target_off: usize = 1337;
            const pat = try gpa.alloc(u8, plen);
            defer gpa.free(pat);
            for (pat, 0..) |*b, j| {
                b.* = 'A' + @as(u8, @intCast((j * 7 + plen) % 26));
            }
            @memcpy(hay[target_off .. target_off + plen], pat);
            defer {
                for (target_off..target_off + plen) |k| {
                    hay[k] = 'a' + @as(u8, @intCast((k * 17 + 3) % 26));
                }
            }

            var f_s = try wg.Finder.init(pat, .{ .case = .sensitive });
            const hs = f_s.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(target_off, hs.start);
            try std.testing.expectEqual(target_off + plen, hs.end);

            // Case-insensitive match with lowercased copy of `pat`
            const pat_lo = try gpa.alloc(u8, plen);
            defer gpa.free(pat_lo);
            for (pat, pat_lo) |src_b, *dst_b| dst_b.* = std.ascii.toLower(src_b);
            var f_i = try wg.Finder.init(pat_lo, .{ .case = .insensitive });
            const hi = f_i.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(std.mem.find(u8, hay, pat) orelse unreachable, hs.start);
            try std.testing.expect(hi.end - hi.start == plen);
            try std.testing.expect(std.ascii.eqlIgnoreCase(hay[hi.start..hi.end], pat_lo));
        }
    }

    // 5. Repetitive prefix >32B triggering adaptive PackedPair -> TwoWay fallback + direct wg.two_way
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

        // Direct wg.two_way.TwoWay: periodic & non-periodic, sensitive & ascii fold, empty
        const tw_per = wg.two_way.TwoWay.init("abcabcabc", .sensitive);
        try std.testing.expect(tw_per.periodic);
        try std.testing.expectEqual(@as(?usize, 6), tw_per.find("abcxyzabcabcabcZZ", 0));
        try std.testing.expectEqual(@as(?usize, null), tw_per.find("abcxyzabcabcabZZ", 0));

        const tw_non = wg.two_way.TwoWay.init("Sherlock", .ascii);
        try std.testing.expectEqual(@as(?usize, 4), tw_non.find("... sHeRlOcK ...", 0));

        const tw_empty = wg.two_way.TwoWay.init("", .sensitive);
        try std.testing.expectEqual(@as(?usize, 3), tw_empty.find("abc", 3));
        try std.testing.expectEqual(@as(?usize, null), tw_empty.find("abc", 4));
    }

    // 6. Direct wg.memchr (find, findEither, findAny, findLast, count, findSepOrNul) at widths 16 & 32
    {
        var buf: [192]u8 = @splat('.');
        buf[17] = 'X';
        buf[63] = 'Y';
        buf[129] = 'Z';
        buf[140] = '\n';
        buf[155] = 0;
        buf[180] = 'X';

        inline for (.{ 16, 32 }) |W| {
            try std.testing.expectEqual(@as(?usize, 17), wg.memchr.find(W, &buf, 0, 'X'));
            try std.testing.expectEqual(@as(?usize, 180), wg.memchr.find(W, &buf, 18, 'X'));
            try std.testing.expectEqual(@as(?usize, null), wg.memchr.find(W, &buf, 0, 'Q'));

            try std.testing.expectEqual(@as(?usize, 17), wg.memchr.findEither(W, &buf, 0, 'Y', 'X'));
            try std.testing.expectEqual(@as(?usize, 63), wg.memchr.findEither(W, &buf, 18, 'Y', 'Z'));

            const any_hit = wg.memchr.findAny(W, &buf, 18, 'Z', 'Y', 'Q') orelse return error.ExpectedMatch;
            try std.testing.expectEqual(@as(usize, 63), any_hit.index);
            try std.testing.expectEqual(@as(u8, 'Y'), any_hit.byte);

            try std.testing.expectEqual(@as(?usize, 180), wg.memchr.findLast(W, &buf, 0, buf.len, 'X'));
            try std.testing.expectEqual(@as(?usize, 17), wg.memchr.findLast(W, &buf, 0, 180, 'X'));

            try std.testing.expectEqual(@as(usize, 2), wg.memchr.count(W, &buf, 0, buf.len, 'X'));
            try std.testing.expectEqual(@as(usize, 1), wg.memchr.count(W, &buf, 0, 100, 'X'));

            // findSepOrNul: '\n' at 140 comes before NUL at 155
            const s1 = wg.memchr.findSepOrNul(W, &buf, 0, '\n');
            try std.testing.expectEqual(@as(?usize, 140), s1.pos);
            try std.testing.expect(!s1.is_nul);

            // After 141, NUL at 155 comes first
            const s2 = wg.memchr.findSepOrNul(W, &buf, 141, '\n');
            try std.testing.expectEqual(@as(?usize, 155), s2.pos);
            try std.testing.expect(s2.is_nul);

            // sep == 0 always reports is_nul = true
            const s3 = wg.memchr.findSepOrNul(W, &buf, 0, 0);
            try std.testing.expectEqual(@as(?usize, 155), s3.pos);
            try std.testing.expect(s3.is_nul);
        }
    }

    // 7. Densities & SliceIter full parity (line_numbers, empty, no-match, multiline)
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
                "line_with_RARE_Z_and_e_dense___\n"
            else
                "line_with_frequent_e_dense_____\n";
            try std.testing.expectEqual(@as(usize, 32), tpl.len);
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

        // SliceIter with line_numbers = true
        var iter = wg.SliceIter(*const wg.Finder){
            .matcher = &f_rare,
            .haystack = hay,
            .line_numbers = true,
        };
        var iter_count: u64 = 0;
        while (iter.next()) |line| {
            iter_count += 1;
            try std.testing.expectEqual(@as(?u64, 65), line.number);
            try std.testing.expectEqualStrings("line_with_RARE_Z_and_e_dense___", line.bytes);
        }
        try std.testing.expectEqual(@as(u64, 1), iter_count);

        // Dense matches on a single line (>32 inline span buffer overflow) & non-overlapping "aba" check
        const dense_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/dense_matches_line.txt");
        defer gpa.free(dense_fix);
        var exp_dense = try helpers.ExpectedCounts.load(gpa, io);
        defer exp_dense.deinit();

        var f_dtok = try wg.Finder.init("DENSE_TOK", .{});
        var rec_dtok = helpers.EventRecorder.init(gpa);
        defer rec_dtok.deinit();
        const r_dtok = try wg.searchSourceSlice(helpers.EventRecorder, &rec_dtok, "dense", dense_fix, &f_dtok, .{
            .allocator = gpa,
        });
        try exp_dense.expectFixtureCount("boundaries", "dense_matches_line.txt", "DENSE_TOK", r_dtok.matches);
        try std.testing.expectEqual(@as(usize, 1), rec_dtok.match_lines.items.len);
        try std.testing.expectEqual(@as(usize, 256), rec_dtok.match_lines.items[0].spans.len);

        var f_aba = try wg.Finder.init("aba", .{});
        var s_aba = helpers.CountEventSink{};
        const r_aba = try wg.searchSourceSlice(helpers.CountEventSink, &s_aba, "dense", dense_fix, &f_aba, .{
            .allocator = gpa,
        });
        try exp_dense.expectFixtureCount("boundaries", "dense_matches_line.txt", "aba_non_overlapping", r_aba.matches);

        // SliceIter on empty haystack & zero-match haystack
        var iter_empty = wg.SliceIter(*const wg.Finder).init("", &f_rare);
        try std.testing.expect(iter_empty.next() == null);
        var iter_miss = wg.SliceIter(*const wg.Finder).init(hay, &f_zero);
        try std.testing.expect(iter_miss.next() == null);

        // SliceIter with multiline Finder
        var f_ml = try wg.Finder.init("alpha\nbeta", .{ .multiline = true });
        var iter_ml = wg.SliceIter(*const wg.Finder){
            .matcher = &f_ml,
            .haystack = "l1\npre alpha\nbeta post\nl4\n",
            .line_numbers = true,
        };
        const ml_line = iter_ml.next() orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u64, 2), ml_line.number);
        try std.testing.expectEqualStrings("pre alpha\nbeta post", ml_line.bytes);
        try std.testing.expect(iter_ml.next() == null);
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

test "Domain 1: whole_word Unicode vs ASCII, half-boundaries (-2 vs (-2)), whole_line CRLF/empty, exact fixture counts" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var expected = try helpers.ExpectedCounts.load(gpa, io);
    defer expected.deinit();

    const sample =
        "caf\u{00E9} latte\n" ++
        "caf alone\n" ++
        "na\u{00EF}ve\n" ++
        "\u{4E2D}\u{6587}foo\u{8BCD}\n" ++
        "(foo) foo_bar\n";

    var f_caf = try wg.Finder.init("caf", .{});
    {
        var s_uni = helpers.CountEventSink{};
        const r_uni = try wg.searchSourceSlice(helpers.CountEventSink, &s_uni, "w", sample, &f_caf, .{
            .whole_word = true,
            .whole_word_unicode = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_uni.matched_lines);

        var s_asc = helpers.CountEventSink{};
        const r_asc = try wg.searchSourceSlice(helpers.CountEventSink, &s_asc, "w", sample, &f_caf, .{
            .whole_word = true,
            .whole_word_unicode = false,
        });
        try std.testing.expectEqual(@as(u64, 2), r_asc.matched_lines);
    }

    var f_foo = try wg.Finder.init("foo", .{});
    {
        var s_uni = helpers.CountEventSink{};
        const r_uni = try wg.searchSourceSlice(helpers.CountEventSink, &s_uni, "w", sample, &f_foo, .{
            .whole_word = true,
            .whole_word_unicode = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_uni.matched_lines);

        var s_asc = helpers.CountEventSink{};
        const r_asc = try wg.searchSourceSlice(helpers.CountEventSink, &s_asc, "w", sample, &f_foo, .{
            .whole_word = true,
            .whole_word_unicode = false,
        });
        try std.testing.expectEqual(@as(u64, 2), r_asc.matched_lines);
    }

    // Half-boundary semantics: `-2` matches `(-2)` and `-2`, NOT `x-2` or `-2y`
    {
        const half_doc = "(-2)\n-2\nx-2\n-2y\nx-2y\n(-2) -2\n";
        var f_neg2 = try wg.Finder.init("-2", .{});
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "hb", half_doc, &f_neg2, .{
            .whole_word = true,
            .whole_word_unicode = true,
        });
        try std.testing.expectEqual(@as(u64, 3), r.matched_lines); // lines 1, 2, 6
        try std.testing.expectEqual(@as(u64, 4), r.matches);
        try std.testing.expectEqual(@as(u64, 1), rec.match_lines.items[0].line_number);
        try std.testing.expectEqual(@as(u64, 2), rec.match_lines.items[1].line_number);
        try std.testing.expectEqual(@as(u64, 6), rec.match_lines.items[2].line_number);
    }

    // whole_line with CRLF & empty lines, and precedence over whole_word
    {
        const crlf_doc = "caf alone\r\n\r\ncaf alone extra\r\n\ncaf alone";
        var f_line = try wg.Finder.init("caf alone", .{});
        var rec_wl = helpers.EventRecorder.init(gpa);
        defer rec_wl.deinit();
        const r_wl = try wg.searchSourceSlice(helpers.EventRecorder, &rec_wl, "wl", crlf_doc, &f_line, .{
            .whole_line = true,
            .whole_word = true,
        });
        try std.testing.expectEqual(@as(u64, 2), r_wl.matched_lines); // line 1 (CRLF) & line 5 (no trailing NL)
        try std.testing.expectEqual(@as(u64, 1), rec_wl.match_lines.items[0].line_number);
        try std.testing.expectEqual(@as(u64, 5), rec_wl.match_lines.items[1].line_number);

        var f_empty = try wg.Finder.init("", .{});
        var rec_emp = helpers.EventRecorder.init(gpa);
        defer rec_emp.deinit();
        const r_emp = try wg.searchSourceSlice(helpers.EventRecorder, &rec_emp, "we", crlf_doc, &f_empty, .{
            .whole_line = true,
        });
        try std.testing.expectEqual(@as(u64, 2), r_emp.matched_lines); // line 2 (\r\n) & line 4 (\n)
        try std.testing.expectEqual(@as(u64, 2), rec_emp.match_lines.items[0].line_number);
        try std.testing.expectEqual(@as(u64, 4), rec_emp.match_lines.items[1].line_number);
    }

    // Exact whole_word counts on utf8_multilingual.txt (no loose `>=`)
    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);

    var f_fix_caf = try wg.Finder.init("caf", .{});
    var su = helpers.CountEventSink{};
    var sa = helpers.CountEventSink{};
    const ru = try wg.searchSourceSlice(helpers.CountEventSink, &su, "f", utf8_fix, &f_fix_caf, .{
        .whole_word = true,
        .whole_word_unicode = true,
    });
    const ra = try wg.searchSourceSlice(helpers.CountEventSink, &sa, "f", utf8_fix, &f_fix_caf, .{
        .whole_word = true,
        .whole_word_unicode = false,
    });
    // utf8_multilingual.txt has 4 occurrences of "café" (and 1 decomposed "café"), 0 standalone "caf":
    // Unicode -w rejects all 4 "café" (0 matches); ASCII -w matches all 4 "café" (0xC3 is non-ASCII-word)!
    try std.testing.expectEqual(@as(u64, 0), ru.matches);
    try expected.expectFixtureCount("encodings", "utf8_multilingual.txt", "caf\u{00E9}", ra.matches);
}

test "Domain 2: Multi dispatch (ByteSet, RarePair, Teddy, AC 64..1024, Mixed), initFromText, Unicode variants & multiline" {
    const gpa = std.testing.allocator;

    // 1. ByteSet (sensitive & case-insensitive)
    {
        const pats = [_][]const u8{ "Q", "Z" };
        var m = try wg.Multi.init(gpa, &pats, .{});
        defer m.deinit();
        try std.testing.expectEqualStrings("bytes", m.engineName());
        const hit = m.find("abcZdefQ", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hit.start);
        try std.testing.expectEqual(@as(?u32, 1), hit.pattern_id);

        var mi = try wg.Multi.init(gpa, &pats, .{ .case = .insensitive });
        defer mi.deinit();
        try std.testing.expectEqualStrings("bytes", mi.engineName());
        const hiti = mi.find("abczdefq", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hiti.start);
        try std.testing.expectEqual(@as(?u32, 1), hiti.pattern_id);
    }

    // 2. RarePair (sensitive & case-insensitive)
    {
        const pats = [_][]const u8{ "NEEDLE_ALPHA", "NEEDLE_OMEGA" };
        var m = try wg.Multi.init(gpa, &pats, .{});
        defer m.deinit();
        try std.testing.expectEqualStrings("pairs", m.engineName());
        const hit = m.find("...NEEDLE_OMEGA...NEEDLE_ALPHA...", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hit.start);
        try std.testing.expectEqual(@as(?u32, 1), hit.pattern_id);

        var mi = try wg.Multi.init(gpa, &pats, .{ .case = .insensitive });
        defer mi.deinit();
        const hiti = mi.find("...needle_omega...needle_alpha...", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 3), hiti.start);
        try std.testing.expectEqual(@as(?u32, 1), hiti.pattern_id);
    }

    // 3. Teddy tier (17 distinct digrams, sensitive & -i)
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
        for ([_]wg.CaseMode{ .sensitive, .insensitive }) |cm| {
            var m = try wg.Multi.init(gpa, &pats17, .{ .case = cm });
            defer m.deinit();
            const eng = m.engineName();
            try std.testing.expect(std.mem.eql(u8, eng, "teddy") or std.mem.eql(u8, eng, "ac"));

            var hay_buf: [64]u8 = undefined;
            const hay = try std.fmt.bufPrint(&hay_buf, "0000000{s}999999{s}", .{
                if (cm == .insensitive) "an" else pats17[13],
                pats17[0],
            });
            const hit = m.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(@as(usize, 7), hit.start);
            try std.testing.expectEqual(@as(?u32, 13), hit.pattern_id);
        }
    }

    // 4. Aho-Corasick tier & high-cardinality stress: 64, 128, 512, 1024 patterns + 1025 PatternCountExceeded
    for ([_]usize{ 64, 128, 512, 1024 }) |count| {
        var pat_bufs = try gpa.alloc([4]u8, count);
        defer gpa.free(pat_bufs);
        var pat_slices = try gpa.alloc([]const u8, count);
        defer gpa.free(pat_slices);
        for (0..count) |i| {
            // Distinct 4-byte ASCII tokens guaranteeing >16 pair rules -> "ac"
            pat_bufs[i] = .{
                'A' + @as(u8, @intCast((i / 64) % 26)),
                'a' + @as(u8, @intCast((i / 4) % 16)),
                '0' + @as(u8, @intCast(i % 4)),
                'g' + @as(u8, @intCast((i * 3) % 19)),
            };
            pat_slices[i] = &pat_bufs[i];
        }
        var m = try wg.Multi.init(gpa, pat_slices, .{});
        defer m.deinit();
        try std.testing.expectEqualStrings("ac", m.engineName());

        var hay_buf: [128]u8 = undefined;
        const target_id = count - 3;
        const hay = try std.fmt.bufPrint(&hay_buf, "____ ____ {s} ____", .{pat_slices[target_id]});
        const hit = m.find(hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, @intCast(target_id)), hit.pattern_id);

        // Also test case-insensitive AC on 64 patterns
        if (count == 64) {
            var mi = try wg.Multi.init(gpa, pat_slices, .{ .case = .insensitive });
            defer mi.deinit();
            try std.testing.expectEqualStrings("ac", mi.engineName());
            var low_pat: [4]u8 = undefined;
            for (pat_slices[target_id], &low_pat) |c, *dst| dst.* = std.ascii.toLower(c);
            const hay_i = try std.fmt.bufPrint(&hay_buf, "____ ____ {s} ____", .{&low_pat});
            const hi = mi.find(hay_i, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(@as(?u32, @intCast(target_id)), hi.pattern_id);
        }
    }

    // Hard cap: 1025 patterns exceeds default_max_pattern_count (1024)
    {
        var pat_bufs = try gpa.alloc([4]u8, 1025);
        defer gpa.free(pat_bufs);
        var pat_slices = try gpa.alloc([]const u8, 1025);
        defer gpa.free(pat_slices);
        for (0..1025) |i| {
            pat_bufs[i] = .{ 'a', 'b', @intCast('0' + (i % 10)), @intCast('A' + (i / 10 % 26)) };
            pat_slices[i] = &pat_bufs[i];
        }
        try std.testing.expectError(error.PatternCountExceeded, wg.Multi.init(gpa, pat_slices, .{}));
    }

    // 5. Multi.initFromText (LF, CRLF, no trailing newline, limit enforcement)
    {
        const text = "ALPHA_ONE\r\nBETA_TWO\nGAMMA_THREE";
        var m = try wg.Multi.initFromText(gpa, text, .{});
        defer m.deinit();
        try std.testing.expectEqual(@as(usize, 3), m.patterns.len);
        const h0 = m.find("xx ALPHA_ONE yy", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 0), h0.pattern_id);
        const h1 = m.find("xx BETA_TWO yy", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 1), h1.pattern_id);
        const h2 = m.find("xx GAMMA_THREE yy", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 2), h2.pattern_id);

        try std.testing.expectError(
            error.PatternCountExceeded,
            wg.Multi.initFromText(gpa, text, .{ .max_pattern_count = 2 }),
        );
        try std.testing.expectError(
            error.PatternBytesExceeded,
            wg.Multi.initFromText(gpa, text, .{ .max_pattern_bytes = 10 }),
        );
    }

    // 6. Multi Unicode case-folding + max_unicode_variants cap (expanded vs fallback parity)
    {
        // "ksks" has 2^4 = 16 cross-ASCII Unicode variants (k/K, s/ſ)
        const uni_pats = [_][]const u8{ "kelvin", "stra\u{00DF}e", "ksks" };
        const uni_hay = "1: \u{212A}elvin\n2: STRA\u{1E9E}E\n3: \u{212A}\u{017F}k\u{017F}\n";

        var m_expanded = try wg.Multi.init(gpa, &uni_pats, .{
            .case = .insensitive,
            .unicode_case = true,
            .max_unicode_variants = 64,
        });
        defer m_expanded.deinit();

        // Low max_unicode_variants = 2 forces fallback path while preserving identical matches
        var m_fallback = try wg.Multi.init(gpa, &uni_pats, .{
            .case = .insensitive,
            .unicode_case = true,
            .max_unicode_variants = 2,
        });
        defer m_fallback.deinit();

        var rec_exp = helpers.EventRecorder.init(gpa);
        defer rec_exp.deinit();
        var rec_fb = helpers.EventRecorder.init(gpa);
        defer rec_fb.deinit();

        const r_exp = try wg.searchSourceSlice(helpers.EventRecorder, &rec_exp, "u", uni_hay, &m_expanded, .{});
        const r_fb = try wg.searchSourceSlice(helpers.EventRecorder, &rec_fb, "u", uni_hay, &m_fallback, .{});
        try std.testing.expectEqual(@as(u64, 3), r_exp.matched_lines);
        try std.testing.expectEqual(@as(u64, 3), r_fb.matched_lines);
        try helpers.EventRecorder.expectEqualMatches(&rec_exp, &rec_fb);
    }

    // 7. Multi multiline = true vs PatternHasNewline
    {
        const ml_pats = [_][]const u8{ "foo\nbar", "baz\nqux" };
        try std.testing.expectError(error.PatternHasNewline, wg.Multi.init(gpa, &ml_pats, .{}));

        var m_ml = try wg.Multi.init(gpa, &ml_pats, .{ .multiline = true });
        defer m_ml.deinit();
        try std.testing.expect(m_ml.isMultiline());
        const ml_hay = "head\nbaz\nqux\nmid\nfoo\nbar\ntail\n";
        const h1 = m_ml.find(ml_hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 1), h1.pattern_id);
        try std.testing.expectEqualStrings("baz\nqux", ml_hay[h1.start..h1.end]);
        const h2 = m_ml.find(ml_hay, h1.end, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 0), h2.pattern_id);
        try std.testing.expectEqualStrings("foo\nbar", ml_hay[h2.start..h2.end]);
    }

    // 8. Mixed per-pattern smart-case, duplicate patterns, overlapping prefixes, empty pattern
    {
        const mixed_pats = [_][]const u8{ "lowercase", "UPPERCASE" };
        var m_mixed = try wg.Multi.init(gpa, &mixed_pats, .{ .case = .smart });
        defer m_mixed.deinit();
        try std.testing.expectEqualStrings("mixed", m_mixed.engineName());
        try std.testing.expect(m_mixed.find("LoWeRcAsE", 0, .earliest) != null);
        try std.testing.expect(m_mixed.find("uppercase", 0, .earliest) == null);
        try std.testing.expect(m_mixed.find("UPPERCASE", 0, .earliest) != null);

        // Duplicate patterns: smaller pattern_id wins
        const dup_pats = [_][]const u8{ "SAME_TOKEN", "SAME_TOKEN", "OTHER" };
        var m_dup = try wg.Multi.init(gpa, &dup_pats, .{});
        defer m_dup.deinit();
        const hd = m_dup.find("xx SAME_TOKEN yy", 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 0), hd.pattern_id);

        // Empty pattern included in set: matches zero-width at start
        const emp_pats = [_][]const u8{ "foo", "" };
        var m_emp = try wg.Multi.init(gpa, &emp_pats, .{});
        defer m_emp.deinit();
        const he = m_emp.find("zzz", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(usize, 0), he.start);
        try std.testing.expectEqual(@as(usize, 0), he.end);
        try std.testing.expectEqual(@as(?u32, 1), he.pattern_id);
    }
}

test "Domain 2: Multi 4-tier brute-force differential oracle & expected_counts.json parity on prefilter_fp_trap.txt" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var expected = try helpers.ExpectedCounts.load(gpa, io);
    defer expected.deinit();

    // 1. Differential oracle across ALL 4 Multi engine tiers in both .earliest and .leftmost_first
    const hay_diff =
        "00 foobar foo bar Q Z Aa Ab Aq Ba Bb Ca Cb Zz00 " ++
        "prefix_foobar_suffix AbAqBaBbCaCb aabbccdd foobaz barfoo\n";

    // Tier A: ByteSet
    const tier_bytes = [_][]const u8{ "Q", "Z", "f", "b" };
    // Tier B: RarePair (overlapping prefixes + tie-breaking)
    const tier_pairs = [_][]const u8{ "foobar", "foo", "bar", "foobaz" };
    // Tier C: 17 distinct digrams -> Teddy (or AC if -Dteddy=off)
    var buf17: [17][2]u8 = undefined;
    var tier_teddy: [17][]const u8 = undefined;
    for (0..17) |i| {
        buf17[i] = .{ 'A' + @as(u8, @intCast(i / 16)), 'a' + @as(u8, @intCast(i % 16)) };
        tier_teddy[i] = &buf17[i];
    }
    // Tier D: 64 distinct digrams -> AhoCorasick
    var buf64: [64][2]u8 = undefined;
    var tier_ac: [64][]const u8 = undefined;
    for (0..64) |i| {
        buf64[i] = .{ 'A' + @as(u8, @intCast(i / 16)), 'a' + @as(u8, @intCast(i % 16)) };
        tier_ac[i] = &buf64[i];
    }

    const tiers = [_]struct { pats: []const []const u8, expect_eng: ?[]const u8 }{
        .{ .pats = &tier_bytes, .expect_eng = "bytes" },
        .{ .pats = &tier_pairs, .expect_eng = "pairs" },
        .{ .pats = &tier_teddy, .expect_eng = null }, // "teddy" or "ac"
        .{ .pats = &tier_ac, .expect_eng = "ac" },
    };

    for (tiers) |tier| {
        var m = try wg.Multi.init(gpa, tier.pats, .{});
        defer m.deinit();
        if (tier.expect_eng) |eng| {
            try std.testing.expectEqualStrings(eng, m.engineName());
        }
        for ([_]wg.MatchMode{ .earliest, .leftmost_first }) |mode| {
            var pos: usize = 0;
            while (pos <= hay_diff.len) {
                const got = m.find(hay_diff, pos, mode);
                const ref = bruteForceMultiFind(tier.pats, hay_diff, pos, mode, false);
                try std.testing.expectEqual(ref, got);
                if (got) |hit| {
                    pos = if (hit.end > hit.start) hit.end else hit.end + 1;
                } else {
                    break;
                }
            }
        }
    }

    // 2. Exact ground-truth checks on corpus/fixtures/adversarial/prefilter_fp_trap.txt
    const trap = try helpers.readFixture(gpa, io, "corpus/fixtures/adversarial/prefilter_fp_trap.txt");
    defer gpa.free(trap);

    {
        var f_all = try wg.Finder.init("", .{});
        var s_all = helpers.CountEventSink{};
        const r_all = try wg.searchSourceSlice(helpers.CountEventSink, &s_all, "trap", trap, &f_all, .{});
        try expected.expectFixtureLineCount("adversarial", "prefilter_fp_trap.txt", r_all.matched_lines);

        for ([_][]const u8{ "ERROR_CRITICAL_PANIC", "SHERLOCK_HOLMES_TRUE" }) |needle| {
            var fned = try wg.Finder.init(needle, .{});
            var sn = helpers.CountEventSink{};
            const rn = try wg.searchSourceSlice(helpers.CountEventSink, &sn, "trap", trap, &fned, .{});
            try expected.expectFixtureCount("adversarial", "prefilter_fp_trap.txt", needle, rn.matches);
        }
    }

    // 3. Ghost-byte / prefilter-trap 16-pattern set parity against brute-force line & span oracle
    const ghost_pats = [_][]const u8{
        "DEA_HIT",              "DFB_HIT",        "DEB_REAL",       "ERROR_CRITICAL_PANIC",
        "SHERLOCK_HOLMES_TRUE", "FATAL_ABORT",    "AKIAIOSFODNN",   "ghp_secret01",
        "sk_live_0001",         "PREFIX_MATCH_A", "PREFIX_MATCH_B", "PREFIX_MATCH_C",
        "GHOST_ALPHA",          "GHOST_BRAVO",    "NEEDLE_EXACT",   "CALIBRATED_HIT",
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

    // Brute-force oracle: exact matching lines and exact first-match span per line
    var expected_lines: u64 = 0;
    var line_it = std.mem.splitScalar(u8, trap, '\n');
    while (line_it.next()) |raw_line| {
        if (raw_line.len == 0 and line_it.index == null) break;
        const line = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        if (bruteForceMultiFind(&ghost_pats, line, 0, .leftmost_first, false) != null) {
            expected_lines += 1;
        }
    }

    try std.testing.expectEqual(expected_lines, res.matched_lines);
    try std.testing.expectEqual(expected_lines, rec.match_lines.items.len);
    // Must contain at least the 5 calibrated lines (2 ERROR_CRITICAL_PANIC + 3 SHERLOCK_HOLMES_TRUE)
    try std.testing.expect(expected_lines >= 5);

    for (rec.match_lines.items) |ev| {
        const ref_first = bruteForceMultiFind(&ghost_pats, ev.bytes, 0, .leftmost_first, false) orelse return error.ExpectedMatch;
        try std.testing.expect(ev.spans.len >= 1);
        try std.testing.expectEqual(ref_first.start, ev.spans[0].start);
        try std.testing.expectEqual(ref_first.end, ev.spans[0].end);
        try std.testing.expectEqual(ref_first.pattern_id, ev.spans[0].pattern_id);
        for (ev.spans) |sp| {
            const pid = sp.pattern_id orelse return error.MissingPatternId;
            try std.testing.expect(pid < ghost_pats.len);
            try std.testing.expectEqualStrings(ghost_pats[pid], ev.bytes[sp.start..sp.end]);
        }
    }
}
