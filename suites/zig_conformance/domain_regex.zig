//! Conformance Tests: Domain 3 (`Regex`, `RegexSet`, Captures, Multiline, Context, Filters,
//! ReDoS Linear-Time Guard with Exact Ground-Truth Counts, `RegexOptions` Caps, and Complete
//! `CompileDiagnostic` Matrix).

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

test "Domain 3/anchors: ^/$/\\A/\\z/\\Z, \\b/\\B Unicode vs ASCII, and \\Q...\\E + escapes" {
    const gpa = std.testing.allocator;

    // 1. Anchors: ^, $, \A, \z, \Z (trailing newline vs EOF)
    {
        const text = "alpha\nbeta\n";
        var re_bol = try wg.Regex.init(gpa, "^beta$", .{ .multiline = true });
        defer re_bol.deinit();
        const m_bol = re_bol.find(text, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("beta", text[m_bol.start..m_bol.end]);

        var re_a_hit = try wg.Regex.init(gpa, "\\Aalpha", .{ .multiline = true });
        defer re_a_hit.deinit();
        try std.testing.expect(re_a_hit.find(text, 0, .earliest) != null);

        var re_a_miss = try wg.Regex.init(gpa, "\\Abeta", .{ .multiline = true });
        defer re_a_miss.deinit();
        try std.testing.expect(re_a_miss.find(text, 0, .earliest) == null);

        // \z matches ONLY strict end-of-input; \Z matches end-of-input or before final '\n'
        var re_z_strict = try wg.Regex.init(gpa, "beta\\z", .{ .multiline = true });
        defer re_z_strict.deinit();
        try std.testing.expect(re_z_strict.find("alpha\nbeta\n", 0, .earliest) == null);
        try std.testing.expect(re_z_strict.find("alpha\nbeta", 0, .earliest) != null);

        var re_Z_nl = try wg.Regex.init(gpa, "beta\\Z", .{ .multiline = true });
        defer re_Z_nl.deinit();
        try std.testing.expect(re_Z_nl.find("alpha\nbeta\n", 0, .earliest) != null);
        try std.testing.expect(re_Z_nl.find("alpha\nbeta", 0, .earliest) != null);
    }

    // 2. \b AND \B under Unicode UTS #18 vs ASCII word boundaries
    {
        const text = "caf\u{00E9} caf\n";
        var re_b_uni = try wg.Regex.init(gpa, "\\bcaf\\b", .{ .unicode_word_boundary = true });
        defer re_b_uni.deinit();
        var re_b_asc = try wg.Regex.init(gpa, "\\bcaf\\b", .{ .unicode_word_boundary = false });
        defer re_b_asc.deinit();
        var re_B_uni = try wg.Regex.init(gpa, "\\bcaf\\B", .{ .unicode_word_boundary = true });
        defer re_B_uni.deinit();
        var re_B_asc = try wg.Regex.init(gpa, "\\bcaf\\B", .{ .unicode_word_boundary = false });
        defer re_B_asc.deinit();

        var s1 = helpers.CountEventSink{};
        var s2 = helpers.CountEventSink{};
        var s3 = helpers.CountEventSink{};
        var s4 = helpers.CountEventSink{};
        try std.testing.expectEqual(@as(u64, 1), (try wg.searchSourceSlice(helpers.CountEventSink, &s1, "b", text, &re_b_uni, .{})).matches);
        try std.testing.expectEqual(@as(u64, 2), (try wg.searchSourceSlice(helpers.CountEventSink, &s2, "b", text, &re_b_asc, .{})).matches);
        try std.testing.expectEqual(@as(u64, 1), (try wg.searchSourceSlice(helpers.CountEventSink, &s3, "B", text, &re_B_uni, .{})).matches);
        try std.testing.expectEqual(@as(u64, 0), (try wg.searchSourceSlice(helpers.CountEventSink, &s4, "B", text, &re_B_asc, .{})).matches);
    }

    // 3. \Q...\E literal quoting and \xHH, \uHHHH, \u{...}, \a, \f, \v escapes
    {
        var re_q = try wg.Regex.init(gpa, "\\Qa+b*(c)[0]?\\E", .{});
        defer re_q.deinit();
        const m_q = re_q.find("prefix a+b*(c)[0]? suffix", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("a+b*(c)[0]?", "prefix a+b*(c)[0]? suffix"[m_q.start..m_q.end]);
        try std.testing.expect(re_q.find("prefix aaaab suffix", 0, .earliest) == null);

        var re_esc = try wg.Regex.init(gpa, "\\x41\\u0394\\u{1F600}\\a\\f\\v", .{});
        defer re_esc.deinit();
        const esc_hay = "pre A\u{0394}\u{1F600}\x07\x0c\x0b post";
        const m_esc = re_esc.find(esc_hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("A\u{0394}\u{1F600}\x07\x0c\x0b", esc_hay[m_esc.start..m_esc.end]);
    }
}

test "Domain 3/flags-lazy: inline flags (?imsUux)/(?-u) and lazy quantifiers (*?, +?, ??, {m,n}?)" {
    const gpa = std.testing.allocator;

    // 1. Inline flags: (?i)/(?-i), (?m), (?s), (?U) ungreedy swap, (?x) extended comments, (?-u) vs (?u)
    {
        var re_i = try wg.Regex.init(gpa, "(?i:err)_ONLY", .{});
        defer re_i.deinit();
        try std.testing.expect(re_i.find("ErR_ONLY", 0, .earliest) != null);
        try std.testing.expect(re_i.find("ErR_only", 0, .earliest) == null);

        var re_ms = try wg.Regex.init(gpa, "(?ms)^BEGIN.+?END$", .{ .multiline = true });
        defer re_ms.deinit();
        const ms_doc = "hdr\nBEGIN\nline2\nEND\ntail\n";
        const m_ms = re_ms.find(ms_doc, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("BEGIN\nline2\nEND", ms_doc[m_ms.start..m_ms.end]);

        var re_ungreedy = try wg.Regex.init(gpa, "(?U)<.+>", .{});
        defer re_ungreedy.deinit();
        const tags = "<a><b><c>";
        const m_u = re_ungreedy.find(tags, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("<a>", tags[m_u.start..m_u.end]);

        var re_x = try wg.Regex.init(gpa, "(?x) foo   # comment\n  [0-9]{3} ", .{ .multiline = true });
        defer re_x.deinit();
        const m_x = re_x.find("xx foo123 yy", 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("foo123", "xx foo123 yy"[m_x.start..m_x.end]);

        var re_neg_u = try wg.Regex.init(gpa, "(?-u)\\bcaf\\b", .{ .unicode_word_boundary = true });
        defer re_neg_u.deinit();
        var s_nu = helpers.CountEventSink{};
        try std.testing.expectEqual(@as(u64, 2), (try wg.searchSourceSlice(helpers.CountEventSink, &s_nu, "nu", "caf\u{00E9} caf\n", &re_neg_u, .{})).matches);
    }

    // 2. Lazy quantifiers (*?, +?, ??, {1,4}?) vs greedy in .leftmost_first
    {
        const s = "\"one\" and \"two\"";
        var re_greedy = try wg.Regex.init(gpa, "\".+\"", .{});
        defer re_greedy.deinit();
        var re_lazy_plus = try wg.Regex.init(gpa, "\".+?\"", .{});
        defer re_lazy_plus.deinit();
        var re_lazy_star = try wg.Regex.init(gpa, "\".*?\"", .{});
        defer re_lazy_star.deinit();
        var re_lazy_opt = try wg.Regex.init(gpa, "ab??c", .{});
        defer re_lazy_opt.deinit();
        var re_lazy_rep = try wg.Regex.init(gpa, "a{1,4}?", .{});
        defer re_lazy_rep.deinit();

        const mg = re_greedy.find(s, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\"one\" and \"two\"", s[mg.start..mg.end]);

        const mlp = re_lazy_plus.find(s, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\"one\"", s[mlp.start..mlp.end]);

        const mls = re_lazy_star.find(s, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\"one\"", s[mls.start..mls.end]);

        const mlo = re_lazy_opt.find("ac abc", 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("ac", "ac abc"[mlo.start..mlo.end]);

        const mlr = re_lazy_rep.find("aaaa", 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("a", "aaaa"[mlr.start..mlr.end]);
    }
}

test "Domain 3/classes: all 14 POSIX classes, Unicode \\p{...}/\\P{...}, unicode_classes & exact script_counts" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var expected = try helpers.ExpectedCounts.load(gpa, io);
    defer expected.deinit();

    // 1. All 14 POSIX classes
    const posix_cases = [_]struct { pat: []const u8, hit: []const u8, miss: []const u8 }{
        .{ .pat = "[[:alnum:]]+", .hit = "aZ09", .miss = "---" },
        .{ .pat = "[[:alpha:]]+", .hit = "Hello", .miss = "12345" },
        .{ .pat = "[[:ascii:]]+", .hit = "ok", .miss = "\u{4E2D}\u{6587}" },
        .{ .pat = "[[:blank:]]+", .hit = "a \tb", .miss = "abc" },
        .{ .pat = "[[:cntrl:]]+", .hit = "a\x07b", .miss = "abc" },
        .{ .pat = "[[:digit:]]+", .hit = "x42y", .miss = "xyz" },
        .{ .pat = "[[:graph:]]+", .hit = " !~ ", .miss = "   \t" },
        .{ .pat = "[[:lower:]]+", .hit = "ABcD", .miss = "ABCD" },
        .{ .pat = "[[:print:]]+", .hit = " ", .miss = "\x01\x02" },
        .{ .pat = "[[:punct:]]+", .hit = "a!@#b", .miss = "abc123" },
        .{ .pat = "[[:space:]]+", .hit = "a\tb", .miss = "abc" },
        .{ .pat = "[[:upper:]]+", .hit = "abCd", .miss = "abcd" },
        .{ .pat = "[[:word:]]+", .hit = "!_a9!", .miss = "!@#$" },
        .{ .pat = "[[:xdigit:]]{6}", .hit = "0xdeadbe", .miss = "ghijkl" },
    };

    var scratch = wg.RegexScratch.init(gpa);
    defer scratch.deinit();

    for (posix_cases) |pc| {
        var re = try wg.Regex.init(gpa, pc.pat, .{});
        defer re.deinit();
        const m1 = re.find(pc.hit, 0, .earliest) orelse return error.ExpectedMatch;
        const m2 = re.findWithScratch(pc.hit, 0, .earliest, &scratch) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(m1.start, m2.start);
        try std.testing.expectEqual(m1.end, m2.end);
        try std.testing.expect(re.find(pc.miss, 0, .earliest) == null);
    }

    // 2. Unicode \p{...} and negated \P{...} classes across scripts and general categories
    const uni_doc = "Abc 123 !@ \u{20AC} \u{4E2D}\u{6587} \u{3042}\u{3044} \u{30A2}\u{30A4} \u{0394}\u{03B4} \u{041F}\u{0440}\n";
    const uni_props = [_]struct { pat: []const u8, expect_slice: []const u8 }{
        .{ .pat = "\\p{Lu}+", .expect_slice = "A" },
        .{ .pat = "\\p{Ll}+", .expect_slice = "bc" },
        .{ .pat = "\\p{Nd}+", .expect_slice = "123" },
        .{ .pat = "\\p{P}+", .expect_slice = "!@" },
        .{ .pat = "\\p{Sc}+", .expect_slice = "\u{20AC}" },
        .{ .pat = "\\p{Z}+", .expect_slice = " " },
        .{ .pat = "\\p{Han}+", .expect_slice = "\u{4E2D}\u{6587}" },
        .{ .pat = "\\p{Hiragana}+", .expect_slice = "\u{3042}\u{3044}" },
        .{ .pat = "\\p{Katakana}+", .expect_slice = "\u{30A2}\u{30A4}" },
        .{ .pat = "\\p{Greek}+", .expect_slice = "\u{0394}\u{03B4}" },
        .{ .pat = "\\p{Cyrillic}+", .expect_slice = "\u{041F}\u{0440}" },
        .{ .pat = "\\p{Latin}+", .expect_slice = "Abc" },
        .{ .pat = "\\P{ASCII}+", .expect_slice = "\u{20AC}" },
    };
    for (uni_props) |up| {
        var re = try wg.Regex.init(gpa, up.pat, .{});
        defer re.deinit();
        const m = re.find(uni_doc, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings(up.expect_slice, uni_doc[m.start..m.end]);
    }

    // 3. unicode_classes = false (ASCII \d/\w/\s) vs unicode_classes = true (Unicode \d/\w/\s)
    {
        const sample_uc = "caf\u{00E9} \u{0661}\u{0662}\u{0663}\u{00A0}end";
        var re_d_asc = try wg.Regex.init(gpa, "\\d+", .{ .unicode_classes = false });
        defer re_d_asc.deinit();
        var re_d_uni = try wg.Regex.init(gpa, "\\d+", .{ .unicode_classes = true });
        defer re_d_uni.deinit();
        try std.testing.expect(re_d_asc.find(sample_uc, 0, .earliest) == null);
        const md = re_d_uni.find(sample_uc, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("\u{0661}\u{0662}\u{0663}", sample_uc[md.start..md.end]);

        var re_w_asc = try wg.Regex.init(gpa, "\\w+", .{ .unicode_classes = false });
        defer re_w_asc.deinit();
        var re_w_uni = try wg.Regex.init(gpa, "\\w+", .{ .unicode_classes = true });
        defer re_w_uni.deinit();
        const mwa = re_w_asc.find(sample_uc, 0, .leftmost_first) orelse return error.ExpectedMatch;
        const mwu = re_w_uni.find(sample_uc, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("caf", sample_uc[mwa.start..mwa.end]);
        try std.testing.expectEqualStrings("caf\u{00E9}", sample_uc[mwu.start..mwu.end]);

        var re_s_asc = try wg.Regex.init(gpa, "\\s+end", .{ .unicode_classes = false });
        defer re_s_asc.deinit();
        var re_s_uni = try wg.Regex.init(gpa, "\\s+end", .{ .unicode_classes = true });
        defer re_s_uni.deinit();
        try std.testing.expect(re_s_asc.find(sample_uc, 0, .earliest) == null);
        try std.testing.expect(re_s_uni.find(sample_uc, 0, .earliest) != null);
    }

    // 4. Exact Python-precomputed script_counts on utf8_multilingual.txt (matches, matched_lines, line_numbers)
    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);

    for ([_][]const u8{ "\\p{Han}+", "\\p{Cyrillic}+", "\\p{Greek}+" }) |script_pat| {
        var re_sc = try wg.Regex.init(gpa, script_pat, .{});
        defer re_sc.deinit();
        var rec_sc = helpers.EventRecorder.init(gpa);
        defer rec_sc.deinit();
        const r_sc = try wg.searchSourceSlice(helpers.EventRecorder, &rec_sc, "utf8", utf8_fix, &re_sc, .{
            .match_mode = .leftmost_first,
        });
        try expected.expectFixturePatternRecord(gpa, "encodings", "utf8_multilingual.txt", "script_counts", script_pat, r_sc, &rec_sc);
    }

    var re_marker = try wg.Regex.init(gpa, "SHERLOCK_[A-Z0-9]+_NEEDLE", .{});
    defer re_marker.deinit();
    var s_mk = helpers.CountEventSink{};
    const r_mk = try wg.searchSourceSlice(helpers.CountEventSink, &s_mk, "utf8", utf8_fix, &re_marker, .{});
    try expected.expectFixtureCount("encodings", "utf8_multilingual.txt", "SHERLOCK_UTF8_NEEDLE", r_mk.matches);
}

test "Domain 3/RegexSet: small set (8 patterns) and >32-pattern LazySetDfa differential oracle" {
    const gpa = std.testing.allocator;

    // 1. Small set (8 patterns): isMatch, find, matches ascending IDs, exact span verification
    {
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
        try std.testing.expectEqual(@as(usize, 8), rs.len());
        try std.testing.expect(!rs.isEmpty());

        const line = "ERROR 502 user:alice token=deadbeef shard_09 timeout=150ms \u{6D4B}\u{8BD5}\n";
        try std.testing.expect(rs.isMatch(line));

        const first_early = rs.find(line, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 0), first_early.pattern_id);
        try std.testing.expectEqualStrings("ERROR 5", line[first_early.start..first_early.end]);

        const first_left = rs.find(line, 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(@as(?u32, 0), first_left.pattern_id);
        try std.testing.expectEqualStrings("ERROR 502", line[first_left.start..first_left.end]);

        var ids: [16]u32 = undefined;
        const n = rs.matches(line, &ids);
        try std.testing.expectEqual(@as(usize, 6), n);
        try std.testing.expectEqualSlices(u32, &.{ 0, 2, 3, 4, 5, 6 }, ids[0..n]);

        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const res = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "rs", line, &rs, .{
            .match_mode = .leftmost_first,
        });
        try std.testing.expectEqual(@as(u64, 1), res.matched_lines);
        try std.testing.expectEqual(@as(u64, 6), res.matches);
        const spans = rec.match_lines.items[0].spans;
        try std.testing.expectEqual(@as(usize, 6), spans.len);
        const want_slices = [_]struct { pid: u32, text: []const u8 }{
            .{ .pid = 0, .text = "ERROR 502" },
            .{ .pid = 3, .text = "user:alice" },
            .{ .pid = 2, .text = "token=deadbeef" },
            .{ .pid = 5, .text = "shard_09" },
            .{ .pid = 6, .text = "timeout=150ms" },
            .{ .pid = 4, .text = "\u{6D4B}\u{8BD5}" },
        };
        for (want_slices, spans) |w, sp| {
            try std.testing.expectEqual(@as(?u32, w.pid), sp.pattern_id);
            try std.testing.expectEqualStrings(w.text, rec.match_lines.items[0].bytes[sp.start..sp.end]);
        }
    }

    // 2. Large set (40 patterns > 32 -> exercises LazySetDfa) + exact expected IDs & differential oracle
    {
        const n_pats: usize = 40;
        var pat_bufs: [n_pats][32]u8 = undefined;
        var pat_slices: [n_pats][]const u8 = undefined;
        var individual: [n_pats]wg.Regex = undefined;
        var built: usize = 0;
        defer for (0..built) |k| individual[k].deinit();

        for (0..n_pats) |i| {
            pat_slices[i] = if (i % 4 == 0)
                try std.fmt.bufPrint(&pat_bufs[i], "RULE_{d:0>2}_[0-9]{{3}}", .{i})
            else if (i % 4 == 1)
                try std.fmt.bufPrint(&pat_bufs[i], "svc_{d:0>2}:[a-z]+", .{i})
            else if (i % 4 == 2)
                try std.fmt.bufPrint(&pat_bufs[i], "^HDR_{d:0>2}\\b", .{i})
            else
                try std.fmt.bufPrint(&pat_bufs[i], "tag{d:0>2}=[0-9a-f]{{4}}", .{i});
            individual[i] = try wg.Regex.init(gpa, pat_slices[i], .{});
            built += 1;
        }

        var rs40 = try wg.RegexSet.init(gpa, &pat_slices, .{});
        defer rs40.deinit();
        try std.testing.expectEqual(n_pats, rs40.len());

        const expected_cases = [_]struct { line: []const u8, want_ids: []const u32 }{
            .{ .line = "no hits on this normal line", .want_ids = &.{} },
            .{ .line = "HDR_02 leading anchor with RULE_00_123 and tag39=beef", .want_ids = &.{ 0, 2, 39 } },
            .{ .line = "mid HDR_02 not anchored but svc_17:auth and RULE_36_999", .want_ids = &.{ 17, 36 } },
            .{ .line = "svc_01:ok svc_05:fail tag03=00ff tag35=cafe RULE_20_000", .want_ids = &.{ 1, 3, 5, 20, 35 } },
            .{ .line = "HDR_38 only at bol with tag07=1234", .want_ids = &.{ 7, 38 } },
        };

        var got_ids: [n_pats]u32 = undefined;
        var ref_ids: [n_pats]u32 = undefined;
        for (expected_cases) |ec| {
            var ref_n: usize = 0;
            for (0..n_pats) |i| {
                if (individual[i].find(ec.line, 0, .earliest) != null) {
                    ref_ids[ref_n] = @intCast(i);
                    ref_n += 1;
                }
            }
            const got_n = rs40.matches(ec.line, &got_ids);
            try std.testing.expectEqualSlices(u32, ec.want_ids, got_ids[0..got_n]);
            try std.testing.expectEqualSlices(u32, ec.want_ids, ref_ids[0..ref_n]);
            try std.testing.expectEqual(ec.want_ids.len > 0, rs40.isMatch(ec.line));
            try std.testing.expectEqual(ec.want_ids.len > 0, rs40.find(ec.line, 0, .earliest) != null);
        }
    }
}

test "Domain 3/multiline: exact expected_counts.json matches & line_numbers on multiline_blocks.txt" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var expected = try helpers.ExpectedCounts.load(gpa, io);
    defer expected.deinit();

    const ml_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/adversarial/multiline_blocks.txt");
    defer gpa.free(ml_fix);

    // Exact literal & line counts
    {
        var f_all = try wg.Finder.init("", .{});
        var s_all = helpers.CountEventSink{};
        const r_all = try wg.searchSourceSlice(helpers.CountEventSink, &s_all, "ml", ml_fix, &f_all, .{});
        try expected.expectFixtureLineCount("adversarial", "multiline_blocks.txt", r_all.matched_lines);

        for ([_][]const u8{ "IllegalStateException", "SearchWindow", "Traceback (most recent call last):" }) |needle| {
            var fned = try wg.Finder.init(needle, .{});
            var sn = helpers.CountEventSink{};
            const rn = try wg.searchSourceSlice(helpers.CountEventSink, &sn, "ml", ml_fix, &fned, .{});
            try expected.expectFixtureCount("adversarial", "multiline_blocks.txt", needle, rn.matches);
        }
    }

    // Exact Python-precomputed regex_matches (matches, matched_lines, line_numbers) for all 4 multiline patterns
    const ml_patterns = [_]struct { pat: []const u8, dot_all: bool, expect_cross_line: bool }{
        .{ .pat = "[A-Za-z_][A-Za-z0-9_ ]*\\{\\n[^\\}]*\\}", .dot_all = false, .expect_cross_line = true },
        .{ .pat = "(?s)struct\\s+\\w+\\s*\\{.*?\\}", .dot_all = false, .expect_cross_line = true },
        .{ .pat = "Traceback.+IllegalStateException", .dot_all = false, .expect_cross_line = false },
        .{ .pat = "(?s)Traceback.+IllegalStateException", .dot_all = false, .expect_cross_line = true },
    };

    for (ml_patterns) |mp| {
        var re_ml = try wg.Regex.init(gpa, mp.pat, .{
            .multiline = true,
            .dot_all = mp.dot_all,
        });
        defer re_ml.deinit();

        var rec_ml = helpers.EventRecorder.init(gpa);
        defer rec_ml.deinit();
        const res_ml = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ml, "ml", ml_fix, &re_ml, .{
            .multiline = true,
            .match_mode = .leftmost_first,
        });

        try expected.expectFixturePatternRecord(
            gpa,
            "adversarial",
            "multiline_blocks.txt",
            "regex_matches",
            mp.pat,
            res_ml,
            &rec_ml,
        );

        if (mp.expect_cross_line) {
            var saw_cross_line = false;
            for (rec_ml.match_lines.items) |ev| {
                if (std.mem.findScalar(u8, ev.bytes, '\n') != null) {
                    saw_cross_line = true;
                    break;
                }
            }
            try std.testing.expect(saw_cross_line);
        }
    }
}

test "Domain 3/captures: named (?P<name>/ (?<name>), optional groups, replacement & full 32 capture groups" {
    const gpa = std.testing.allocator;

    // 1. Named captures (?P<name>...) & (?<name>...), optional unmatched group, & replacement
    {
        var re_named = try wg.Regex.init(gpa, "(?P<level>ERROR|WARN):\\s+(?<svc>[a-z_]+)\\s+(opt=(?P<opt>[a-z]+)\\s+)?code=(?P<code>[0-9]+)", .{});
        defer re_named.deinit();
        try std.testing.expectEqual(@as(?usize, 1), re_named.groupIndexByName("level"));
        try std.testing.expectEqual(@as(?usize, 2), re_named.groupIndexByName("svc"));
        try std.testing.expectEqual(@as(?usize, 4), re_named.groupIndexByName("opt"));
        try std.testing.expectEqual(@as(?usize, 5), re_named.groupIndexByName("code"));
        try std.testing.expectEqual(@as(?usize, null), re_named.groupIndexByName("nonexistent"));

        const hay = "ts=1 ERROR: auth_svc code=401 retry\n";
        const caps = re_named.findCaptures(hay, 0, .earliest) orelse return error.ExpectedMatch;
        try std.testing.expectEqualStrings("ERROR: auth_svc code=401", hay[caps.fullMatch().start..caps.fullMatch().end]);
        const g_svc = caps.byName(&re_named, "svc") orelse return error.ExpectedGroup;
        try std.testing.expectEqualStrings("auth_svc", hay[g_svc.start..g_svc.end]);
        try std.testing.expect(caps.byName(&re_named, "opt") == null);
        try std.testing.expectEqualStrings("401", caps.slice(hay, 5).?);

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

    // 2. Full 32 capture groups ($1..$32)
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

test "Domain 3/context: invert, max_count, asymmetric/symmetric context ordering, caps & after-context promotion" {
    const gpa = std.testing.allocator;

    const doc =
        "line 1 ok\n" ++
        "line 2 HIT_A svc=Auth code=500\n" ++
        "line 3 ok\n" ++
        "line 4 ok\n" ++
        "line 5 ok\n" ++
        "line 6 ok\n" ++
        "line 7 HIT_B svc=auth code=200\n" ++
        "line 8 ok\n" ++
        "line 9 HIT_C svc=cache code=503\n" ++
        "line 10 ok\n";

    var re = try wg.Regex.init(gpa, "HIT_[A-Z]", .{});
    defer re.deinit();

    // 1. invert = true & max_count = 2
    {
        var s = helpers.CountEventSink{};
        const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "inv", doc, &re, .{ .invert = true });
        try std.testing.expectEqual(@as(u64, 7), r.matched_lines);

        var sm = helpers.CountEventSink{};
        const rm = try wg.searchSourceSlice(helpers.CountEventSink, &sm, "mc", doc, &re, .{ .max_count = 2 });
        try std.testing.expectEqual(@as(u64, 2), rm.matched_lines);
        try std.testing.expectEqual(wg.Outcome.stopped, rm.outcome);
    }

    // 2. Asymmetric -B 1 -A 1 context & ordered event sequence + symmetric context = 2 + caps
    {
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "ctx", doc, &re, .{
            .before = 1,
            .after = 1,
        });
        try std.testing.expectEqual(@as(u64, 3), r.matched_lines);
        try std.testing.expectEqual(@as(u64, 1), rec.context_breaks);
        try std.testing.expectEqual(@as(usize, 5), rec.context_lines.items.len);
        // Verify exact interleaving: begin, c(1), m(2), c(3), break, c(6), m(7), c(8), m(9), c(10), end, summary
        try std.testing.expectEqual(@as(usize, 12), rec.events.items.len);
        try std.testing.expectEqual(std.meta.Tag(helpers.RecordedEvent).context_break, std.meta.activeTag(rec.events.items[4]));

        var rec_sym = helpers.EventRecorder.init(gpa);
        defer rec_sym.deinit();
        const r_sym = try wg.searchSourceSlice(helpers.EventRecorder, &rec_sym, "sym", doc, &re, .{
            .context = 2,
        });
        try std.testing.expectEqual(@as(u64, 3), r_sym.matched_lines);
        try std.testing.expectEqual(@as(usize, 7), rec_sym.context_lines.items.len);
        try std.testing.expectEqual(@as(u64, 0), rec_sym.context_breaks);

        var s_cap = helpers.CountEventSink{};
        try std.testing.expectError(
            error.ContextLinesExceeded,
            wg.searchSourceSlice(helpers.CountEventSink, &s_cap, "cap1", doc, &re, .{
                .context = 3,
                .max_context_lines = 2,
            }),
        );
        try std.testing.expectError(
            error.ContextLinesExceeded,
            wg.searchSourceSlice(helpers.CountEventSink, &s_cap, "cap2", doc, &re, .{
                .after = wg.SearchConfig.context_lines_hard_cap + 1,
            }),
        );
    }

    // 3. -A after-context match promotion with max_count = 1
    {
        const promo_doc = "a\nHIT_1\nmid\nHIT_2\ntail\n";
        var re_h = try wg.Regex.init(gpa, "HIT_[0-9]", .{});
        defer re_h.deinit();
        var rec_p = helpers.EventRecorder.init(gpa);
        defer rec_p.deinit();
        const r_p = try wg.searchSourceSlice(helpers.EventRecorder, &rec_p, "promo", promo_doc, &re_h, .{
            .max_count = 1,
            .after = 2,
        });
        try std.testing.expectEqual(wg.Outcome.stopped, r_p.outcome);
        try std.testing.expectEqual(@as(usize, 2), rec_p.match_lines.items.len);
        try std.testing.expectEqual(@as(u64, 2), rec_p.match_lines.items[0].line_number);
        try std.testing.expectEqual(@as(u64, 4), rec_p.match_lines.items[1].line_number);
    }
}

test "Domain 3/filters: contains/excludes literal & regex, passthru, exists, files_without_match, stop_on_nonmatch & line_filter" {
    const gpa = std.testing.allocator;

    const doc =
        "line 1 ok\n" ++
        "line 2 HIT_A svc=Auth code=500\n" ++
        "line 3 ok\n" ++
        "line 4 ok\n" ++
        "line 5 ok\n" ++
        "line 6 ok\n" ++
        "line 7 HIT_B svc=auth code=200\n" ++
        "line 8 ok\n" ++
        "line 9 HIT_C svc=cache code=503\n" ++
        "line 10 ok\n";

    var re = try wg.Regex.init(gpa, "HIT_[A-Z]", .{});
    defer re.deinit();

    // 1. contains / excludes (exact, filter_case_insensitive, filter_smart_case) + contains_regexes / excludes_regexes
    {
        var rec1 = helpers.EventRecorder.init(gpa);
        defer rec1.deinit();
        const r1 = try wg.searchSourceSlice(helpers.EventRecorder, &rec1, "f1", doc, &re, .{
            .contains = &.{"svc=Auth"},
        });
        try std.testing.expectEqual(@as(u64, 1), r1.matched_lines);
        try std.testing.expectEqual(@as(u64, 2), rec1.match_lines.items[0].line_number);

        var rec2 = helpers.EventRecorder.init(gpa);
        defer rec2.deinit();
        const r2 = try wg.searchSourceSlice(helpers.EventRecorder, &rec2, "f2", doc, &re, .{
            .contains = &.{"svc=auth"},
            .excludes = &.{"CODE=200"},
            .filter_case_insensitive = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r2.matched_lines);
        try std.testing.expectEqual(@as(u64, 2), rec2.match_lines.items[0].line_number);

        var s_sc1 = helpers.CountEventSink{};
        const r_sc1 = try wg.searchSourceSlice(helpers.CountEventSink, &s_sc1, "sc1", doc, &re, .{
            .contains = &.{"svc=auth"},
            .filter_smart_case = true,
        });
        try std.testing.expectEqual(@as(u64, 2), r_sc1.matched_lines);

        var s_sc2 = helpers.CountEventSink{};
        const r_sc2 = try wg.searchSourceSlice(helpers.CountEventSink, &s_sc2, "sc2", doc, &re, .{
            .contains = &.{"svc=Auth"},
            .filter_smart_case = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_sc2.matched_lines);

        var re_5xx = try wg.Regex.init(gpa, "code=5[0-9]{2}", .{});
        defer re_5xx.deinit();
        var re_cache = try wg.Regex.init(gpa, "svc=cache", .{});
        defer re_cache.deinit();
        const cre = [_]wg.Regex{re_5xx};
        const ere = [_]wg.Regex{re_cache};
        var rec_re = helpers.EventRecorder.init(gpa);
        defer rec_re.deinit();
        const r_re = try wg.searchSourceSlice(helpers.EventRecorder, &rec_re, "fre", doc, &re, .{
            .contains_regexes = &cre,
            .excludes_regexes = &ere,
        });
        try std.testing.expectEqual(@as(u64, 1), r_re.matched_lines);
        try std.testing.expectEqual(@as(u64, 2), rec_re.match_lines.items[0].line_number);
    }

    // 2. passthru, exists, files_without_match, stop_on_nonmatch, pre-quota line_filter
    {
        var rec_pt = helpers.EventRecorder.init(gpa);
        defer rec_pt.deinit();
        const r_pt = try wg.searchSourceSlice(helpers.EventRecorder, &rec_pt, "pt", doc, &re, .{
            .passthru = true,
        });
        try std.testing.expectEqual(@as(u64, 3), r_pt.matched_lines);
        try std.testing.expectEqual(@as(usize, 3), rec_pt.match_lines.items.len);
        try std.testing.expectEqual(@as(usize, 7), rec_pt.context_lines.items.len);

        var rec_ex = helpers.EventRecorder.init(gpa);
        defer rec_ex.deinit();
        const r_ex = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ex, "ex", doc, &re, .{
            .exists = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_ex.matched_lines);

        var rec_fwm = helpers.EventRecorder.init(gpa);
        defer rec_fwm.deinit();
        const r_fwm = try wg.searchSourceSlice(helpers.EventRecorder, &rec_fwm, "fwm", doc, &re, .{
            .files_without_match = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_fwm.matched_lines);
        try std.testing.expectEqual(@as(usize, 0), rec_fwm.match_lines.items.len);

        const ordered_doc = "hdr\nHIT_1\nHIT_2\nBREAK\nHIT_3\n";
        var re_h = try wg.Regex.init(gpa, "HIT_[0-9]", .{});
        defer re_h.deinit();
        var rec_son = helpers.EventRecorder.init(gpa);
        defer rec_son.deinit();
        const r_son = try wg.searchSourceSlice(helpers.EventRecorder, &rec_son, "son", ordered_doc, &re_h, .{
            .stop_on_nonmatch = true,
        });
        try std.testing.expectEqual(@as(u64, 2), r_son.matched_lines);
        try std.testing.expectEqual(wg.Outcome.stopped, r_son.outcome);

        const Filter = struct {
            fn keep(_: ?*anyopaque, cand: wg.LineFilterCandidate) bool {
                return std.mem.find(u8, cand.bytes, "HIT_A") == null;
            }
        };
        var rec_lf = helpers.EventRecorder.init(gpa);
        defer rec_lf.deinit();
        const r_lf = try wg.searchSourceSlice(helpers.EventRecorder, &rec_lf, "lf", doc, &re, .{
            .max_count = 1,
            .line_filter = Filter.keep,
        });
        try std.testing.expectEqual(@as(u64, 1), r_lf.matched_lines);
        try std.testing.expectEqual(@as(u64, 7), rec_lf.match_lines.items[0].line_number);
    }
}

test "Domain 3/redos: linear-time guard & exact expected_counts.json matches/line_numbers on redos_traps & redos_extended" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var expected = try helpers.ExpectedCounts.load(gpa, io);
    defer expected.deinit();

    const evil_patterns = [_][]const u8{
        "(a+)+b",
        "(a|aa)+b",
        "a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaa",
        "([a-zA-Z]+)*$",
        "\\s+\\s+\\s+!$",
    };

    const redos_fixtures = [_]struct {
        name: []const u8,
        path: []const u8,
        sentinel: []const u8,
    }{
        .{
            .name = "redos_traps.txt",
            .path = "corpus/fixtures/adversarial/redos_traps.txt",
            .sentinel = "REDOS_SENTINEL_MATCH",
        },
        .{
            .name = "redos_extended.txt",
            .path = "corpus/fixtures/adversarial/redos_extended.txt",
            .sentinel = "REDOS_EXT_SENTINEL",
        },
    };

    for (redos_fixtures) |rf| {
        const data = try helpers.readFixture(gpa, io, rf.path);
        defer gpa.free(data);

        // Exact line count & literal sentinel count
        var f_all = try wg.Finder.init("", .{});
        var s_all = helpers.CountEventSink{};
        const r_all = try wg.searchSourceSlice(helpers.CountEventSink, &s_all, rf.name, data, &f_all, .{});
        try expected.expectFixtureLineCount("adversarial", rf.name, r_all.matched_lines);

        var f_sent = try wg.Finder.init(rf.sentinel, .{});
        var s_sent = helpers.CountEventSink{};
        const r_sent = try wg.searchSourceSlice(helpers.CountEventSink, &s_sent, rf.name, data, &f_sent, .{});
        try expected.expectFixtureCount("adversarial", rf.name, rf.sentinel, r_sent.matches);

        // Linear-time guard + EXACT Python-precomputed matches, matched_lines, and line_numbers
        const t0 = std.Io.Timestamp.now(io, .awake);
        for (evil_patterns) |pat| {
            var re = try wg.Regex.init(gpa, pat, .{});
            defer re.deinit();
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, rf.name, data, &re, .{
                .allocator = gpa,
                .match_mode = .leftmost_first,
                .max_source_bytes = 64 * 1024 * 1024,
                .max_request_bytes = 64 * 1024 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r.outcome);
            if (std.mem.eql(u8, pat, "([a-zA-Z]+)*$")) {
                // In libwebgrep (matching ripgrep), a `$`-anchored match ending at `content_end`
                // does not emit a second zero-width match at EOL (unlike Python `re.finditer`).
                // Enforce exact `matched_lines`, exact `line_numbers` from expected_counts.json,
                // and exact 1 match per matching line (`r.matches == exp_lines`).
                const exp_lines = try expected.getU64(&.{ "adversarial", rf.name, "regex_matches", pat, "matched_lines" });
                const exp_line_nums = try expected.getU64Slice(gpa, &.{ "adversarial", rf.name, "regex_matches", pat, "line_numbers" });
                defer gpa.free(exp_line_nums);
                try std.testing.expectEqual(exp_lines, r.matched_lines);
                try std.testing.expectEqual(exp_lines, r.matches);
                try std.testing.expectEqual(exp_line_nums.len, rec.match_lines.items.len);
                for (exp_line_nums, rec.match_lines.items) |want_ln, got_line| {
                    try std.testing.expectEqual(want_ln, got_line.line_number);
                }
            } else {
                try expected.expectFixturePatternRecord(gpa, "adversarial", rf.name, "regex_matches", pat, r, &rec);
            }
        }
        const elapsed_ns = t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds;
        try std.testing.expect(elapsed_ns < 2 * std.time.ns_per_s);
    }
}

test "Domain 3/diagnostics: max_dfa_states bailout parity & complete CompileDiagnostic matrix" {
    const gpa = std.testing.allocator;

    // 1. max_dfa_states = 4 forces DFA flush/bailout to NFA while keeping exact results
    {
        const pat = "[a-z]+[0-9]{2}_[A-Z]{2,4}";
        const hay = "noise abc12_XY more def34_WXYZ tail";
        var re_normal = try wg.Regex.init(gpa, pat, .{ .max_dfa_states = 256 });
        defer re_normal.deinit();
        var re_tiny_dfa = try wg.Regex.init(gpa, pat, .{ .max_dfa_states = 4, .aot_dfa_max_insts = 0 });
        defer re_tiny_dfa.deinit();

        var rec_n = helpers.EventRecorder.init(gpa);
        defer rec_n.deinit();
        var rec_t = helpers.EventRecorder.init(gpa);
        defer rec_t.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_n, "dfa", hay, &re_normal, .{});
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_t, "dfa", hay, &re_tiny_dfa, .{});
        try std.testing.expectEqual(@as(usize, 1), rec_n.match_lines.items.len);
        try std.testing.expectEqual(@as(usize, 2), rec_n.match_lines.items[0].spans.len);
        try helpers.EventRecorder.expectEqualMatches(&rec_n, &rec_t);
    }

    // 2. Comprehensive CompileDiagnostic matrix covering every reachable DiagnosticCode
    const DiagCase = struct {
        pat: []const u8,
        opts: wg.RegexOptions = .{},
        expect_err: wg.regex.Error,
        expect_code: wg.DiagnosticCode,
    };
    const diag_cases = [_]DiagCase{
        .{ .pat = "abc(def[0-9]+", .expect_err = error.RegexSyntax, .expect_code = .unclosed_group },
        .{ .pat = "abc)def", .expect_err = error.RegexSyntax, .expect_code = .unmatched_close_paren },
        .{ .pat = "abc[a-z", .expect_err = error.RegexSyntax, .expect_code = .unclosed_char_class },
        .{ .pat = "bad_[z-a]_range", .expect_err = error.RegexSyntax, .expect_code = .invalid_char_range },
        .{ .pat = "*abc", .expect_err = error.RegexSyntax, .expect_code = .dangling_quantifier },
        .{ .pat = "a{5,2}", .expect_err = error.RegexSyntax, .expect_code = .invalid_repeat_bounds },
        .{ .pat = "a{3", .expect_err = error.RegexSyntax, .expect_code = .unclosed_repeat_braces },
        .{ .pat = "\\xZZ", .expect_err = error.RegexSyntax, .expect_code = .invalid_escape },
        .{ .pat = "\\p{NotAProperty}", .expect_err = error.RegexSyntax, .expect_code = .unknown_unicode_property },
        .{ .pat = "\\p{Han", .expect_err = error.RegexSyntax, .expect_code = .unclosed_unicode_property },
        .{ .pat = "(?z)abc", .expect_err = error.RegexSyntax, .expect_code = .invalid_inline_flags },
        .{ .pat = "(?P<123>a)", .expect_err = error.RegexSyntax, .expect_code = .invalid_group_name },
        .{ .pat = "(?P<dup>a)(?P<dup>b)", .expect_err = error.RegexSyntax, .expect_code = .duplicate_group_name },
        .{ .pat = "[[:bogus:]]", .expect_err = error.RegexSyntax, .expect_code = .invalid_posix_class },
        .{ .pat = "abc\\", .expect_err = error.RegexSyntax, .expect_code = .trailing_backslash },
        .{ .pat = "\xFF\xFE", .expect_err = error.RegexSyntax, .expect_code = .invalid_utf8 },
        .{ .pat = "((((a))))", .opts = .{ .max_recursion_depth = 3 }, .expect_err = error.RegexTooLarge, .expect_code = .recursion_depth_exceeded },
        .{ .pat = "a{20}", .opts = .{ .max_repeat = 5 }, .expect_err = error.RegexTooLarge, .expect_code = .instruction_limit_exceeded },
        .{ .pat = "abcdefghij", .opts = .{ .max_inst = 4 }, .expect_err = error.RegexTooLarge, .expect_code = .instruction_limit_exceeded },
        .{ .pat = "abc", .opts = .{ .max_multiline_window = 0 }, .expect_err = error.RegexTooLarge, .expect_code = .multiline_window_exceeded },
        .{ .pat = "foo\nbar", .opts = .{ .multiline = false }, .expect_err = error.PatternHasNewline, .expect_code = .pattern_has_newline },
        .{ .pat = "abcdef", .opts = .{ .max_pattern_bytes = 3 }, .expect_err = error.PatternBytesExceeded, .expect_code = .pattern_bytes_exceeded },
    };

    for (diag_cases) |dc| {
        var diag: wg.CompileDiagnostic = .{};
        try std.testing.expectError(
            dc.expect_err,
            wg.Regex.initDiagnostic(gpa, dc.pat, dc.opts, &diag),
        );
        try std.testing.expectEqual(dc.expect_code, diag.code);
        try std.testing.expect(diag.message.len > 0);
        try std.testing.expect(diag.line >= 1);
        try std.testing.expect(diag.column >= 1);
    }

    // RegexSet diagnostics: pattern_index attribution + pattern_count_exceeded + pattern_bytes_exceeded
    {
        var diag: wg.CompileDiagnostic = .{};
        const bad_set = [_][]const u8{ "valid_pat", "also_valid", "bad_[z-a]_range" };
        try std.testing.expectError(
            error.RegexSyntax,
            wg.RegexSet.initDiagnostic(gpa, &bad_set, .{}, &diag),
        );
        try std.testing.expectEqual(@as(?usize, 2), diag.pattern_index);
        try std.testing.expectEqual(wg.DiagnosticCode.invalid_char_range, diag.code);

        const set3 = [_][]const u8{ "a", "b", "c" };
        try std.testing.expectError(
            error.PatternCountExceeded,
            wg.RegexSet.initDiagnostic(gpa, &set3, .{ .max_pattern_count = 2 }, &diag),
        );
        try std.testing.expectEqual(wg.DiagnosticCode.pattern_count_exceeded, diag.code);

        try std.testing.expectError(
            error.PatternBytesExceeded,
            wg.RegexSet.initDiagnostic(gpa, &set3, .{ .max_pattern_bytes = 2 }, &diag),
        );
        try std.testing.expectEqual(wg.DiagnosticCode.pattern_bytes_exceeded, diag.code);
    }
}
