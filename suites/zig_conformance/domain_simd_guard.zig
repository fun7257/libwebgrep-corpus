//! Hardware Guard-Page (`PROT_NONE`) & 64-Byte Alignment SIMD Bounds Verification Suite.
//!
//! Uses `helpers.GuardBuffer` (`[PROT_NONE][PROT_READ|PROT_WRITE][PROT_NONE]`) to place
//! haystacks and patterns both right-flushed (ending at the exact byte before trailing `PROT_NONE`)
//! and left-flushed (starting at the exact byte after leading `PROT_NONE`), plus explicit
//! `align(64) + 0..63` base pointer alignment sweeps.
//!
//! Any 1-byte SIMD vector over-read or lookbehind under-read immediately triggers hardware `SIGSEGV`.

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

const max_sweep_len: usize = 257;

fn scalarFind(hay: []const u8, start: usize, needle: u8) ?usize {
    if (start >= hay.len) return null;
    for (hay[start..], start..) |b, i| {
        if (b == needle) return i;
    }
    return null;
}

fn scalarFindEither(hay: []const u8, start: usize, a: u8, b: u8) ?usize {
    if (start >= hay.len) return null;
    for (hay[start..], start..) |ch, i| {
        if (ch == a or ch == b) return i;
    }
    return null;
}

const MemchrAnyResult = @TypeOf(wg.memchr.findAny(16, "", 0, 0, 0, 0));

fn scalarFindAny(hay: []const u8, start: usize, a: u8, b: u8, c: u8) MemchrAnyResult {
    if (start >= hay.len) return null;
    for (hay[start..], start..) |ch, i| {
        if (ch == a or ch == b or ch == c) return .{ .index = i, .byte = ch };
    }
    return null;
}

fn scalarFindLast(hay: []const u8, start: usize, end: usize, needle: u8) ?usize {
    const lim = @min(end, hay.len);
    if (start >= lim) return null;
    var i = lim;
    while (i > start) {
        i -= 1;
        if (hay[i] == needle) return i;
    }
    return null;
}

fn scalarCount(hay: []const u8, start: usize, end: usize, needle: u8) usize {
    const lim = @min(end, hay.len);
    if (start >= lim) return 0;
    var n: usize = 0;
    for (hay[start..lim]) |b| {
        if (b == needle) n += 1;
    }
    return n;
}

fn scalarFindSepOrNul(hay: []const u8, start: usize, sep: u8) wg.memchr.SepOrNul {
    if (start >= hay.len) return .{ .pos = null, .is_nul = false };
    for (hay[start..], start..) |b, i| {
        if (b == sep or b == 0) {
            return .{ .pos = i, .is_nul = (b == 0) };
        }
    }
    return .{ .pos = null, .is_nul = false };
}

fn verifyMemchrSlice(comptime W: comptime_int, slice: []const u8) !void {
    // 1. All-miss scan (forces kernel to scan all the way to both edges)
    try std.testing.expectEqual(scalarFind(slice, 0, 'Q'), wg.memchr.find(W, slice, 0, 'Q'));
    try std.testing.expectEqual(scalarFindEither(slice, 0, 'Q', 'Z'), wg.memchr.findEither(W, slice, 0, 'Q', 'Z'));
    try std.testing.expectEqual(scalarFindAny(slice, 0, 'Q', 'Z', 'W'), wg.memchr.findAny(W, slice, 0, 'Q', 'Z', 'W'));
    try std.testing.expectEqual(scalarFindLast(slice, 0, slice.len, 'Q'), wg.memchr.findLast(W, slice, 0, slice.len, 'Q'));
    try std.testing.expectEqual(scalarCount(slice, 0, slice.len, 'Q'), wg.memchr.count(W, slice, 0, slice.len, 'Q'));

    const s_nl = scalarFindSepOrNul(slice, 0, '\n');
    const g_nl = wg.memchr.findSepOrNul(W, slice, 0, '\n');
    try std.testing.expectEqual(s_nl.pos, g_nl.pos);
    try std.testing.expectEqual(s_nl.is_nul, g_nl.is_nul);

    const s_z = scalarFindSepOrNul(slice, 0, 0);
    const g_z = wg.memchr.findSepOrNul(W, slice, 0, 0);
    try std.testing.expectEqual(s_z.pos, g_z.pos);
    try std.testing.expectEqual(s_z.is_nul, g_z.is_nul);

    // 2. Hit probes at start, middle, and final byte
    for ([_]u8{ 'X', 'Y', '\n', 0 }) |ch| {
        try std.testing.expectEqual(scalarFind(slice, 0, ch), wg.memchr.find(W, slice, 0, ch));
        try std.testing.expectEqual(scalarFindLast(slice, 0, slice.len, ch), wg.memchr.findLast(W, slice, 0, slice.len, ch));
        try std.testing.expectEqual(scalarCount(slice, 0, slice.len, ch), wg.memchr.count(W, slice, 0, slice.len, ch));
    }
    try std.testing.expectEqual(scalarFindEither(slice, 0, 'X', 'Y'), wg.memchr.findEither(W, slice, 0, 'X', 'Y'));
    try std.testing.expectEqual(scalarFindAny(slice, 0, 'X', 'Y', '\n'), wg.memchr.findAny(W, slice, 0, 'X', 'Y', '\n'));
}

test "SIMD guard/memchr: W=16,32,64 right/left PROT_NONE sweep len=0..257 & align(64)+0..63" {
    const gpa = std.testing.allocator;
    var gb = try helpers.GuardBuffer.init(gpa);
    defer gb.deinit();

    var src_buf: [max_sweep_len]u8 = undefined;

    // Sweep every haystack length 0..257 right-flushed AND left-flushed
    for (0..max_sweep_len + 1) |len| {
        const src = src_buf[0..len];
        // Case A: pure miss ('.')
        @memset(src, '.');
        inline for (.{ 16, 32, 64 }) |W| {
            try verifyMemchrSlice(W, gb.writeRightFlushed(src));
            try verifyMemchrSlice(W, gb.writeLeftFlushed(src));
        }

        // Case B: hits placed right at byte 0 and byte len-1 (and middle)
        if (len > 0) {
            src[0] = 'X';
            src[len - 1] = 'Y';
            if (len >= 3) src[len / 2] = '\n';
            if (len >= 5) src[len - 2] = 0;
            inline for (.{ 16, 32, 64 }) |W| {
                try verifyMemchrSlice(W, gb.writeRightFlushed(src));
                try verifyMemchrSlice(W, gb.writeLeftFlushed(src));
            }
        }
    }

    // Explicit base pointer alignment sweep: align(64) + 0..63
    const align_lens = [_]usize{ 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 257 };
    for (align_lens) |len| {
        const src = src_buf[0..len];
        @memset(src, '.');
        if (len > 0) src[len - 1] = 'X';
        for (0..64) |align_off| {
            const aligned = gb.writeAtOffset(align_off, src);
            try std.testing.expectEqual(align_off, @intFromPtr(aligned.ptr) % 64);
            inline for (.{ 16, 32, 64 }) |W| {
                try verifyMemchrSlice(W, aligned);
            }
        }
    }
}

test "SIMD guard/Finder: sensitive/insensitive/smart len=0..257, pat=1..65, align(64)+0..63, findWatched & whole_word edges" {
    const gpa = std.testing.allocator;
    var gb_hay = try helpers.GuardBuffer.init(gpa);
    defer gb_hay.deinit();
    var gb_pat = try helpers.GuardBuffer.init(gpa);
    defer gb_pat.deinit();

    // 1. Haystack length sweep 0..257 (right-flushed & left-flushed) across sensitive, insensitive, smart + findWatched
    const sample_pats = [_]struct { pat: []const u8, case: wg.CaseMode }{
        .{ .pat = "Z", .case = .sensitive },
        .{ .pat = "Ab", .case = .sensitive },
        .{ .pat = "Ab", .case = .insensitive },
        .{ .pat = "needle_k", .case = .smart },
        .{ .pat = "NEEDLE_16BYTES_X", .case = .sensitive },
        .{ .pat = "needle_16bytes_x", .case = .insensitive },
        .{ .pat = "LONG_PATTERN_33_BYTES_FOR_AVX2_ZZ", .case = .sensitive },
    };

    var src_buf: [max_sweep_len]u8 = undefined;
    for (sample_pats) |sp| {
        const pat_guarded = gb_pat.writeRightFlushed(sp.pat);
        var f = try wg.Finder.init(pat_guarded, .{ .case = sp.case });
        for (0..max_sweep_len + 1) |len| {
            const src = src_buf[0..len];
            // Miss scan to guard edges
            @memset(src, 'm');
            const r_miss = gb_hay.writeRightFlushed(src);
            const l_miss = gb_hay.writeLeftFlushed(src);
            try std.testing.expect(f.find(r_miss, 0, .earliest) == null);
            try std.testing.expect(f.find(l_miss, 0, .earliest) == null);
            var nul_r: ?usize = null;
            var nul_l: ?usize = null;
            try std.testing.expect(f.findWatched(r_miss, 0, &nul_r) == null);
            try std.testing.expect(f.findWatched(l_miss, 0, &nul_l) == null);
            try std.testing.expect(nul_r == null and nul_l == null);

            // Hit placed at exact start (byte 0) and exact end (len - pat.len)
            if (len >= sp.pat.len) {
                @memcpy(src[len - sp.pat.len .. len], sp.pat);
                const r_end = gb_hay.writeRightFlushed(src);
                const l_end = gb_hay.writeLeftFlushed(src);
                const hr = f.find(r_end, 0, .earliest) orelse return error.ExpectedMatch;
                const hl = f.find(l_end, 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(len - sp.pat.len, hr.start);
                try std.testing.expectEqual(len, hr.end);
                try std.testing.expectEqual(hr, hl);

                // Also hit at exact byte 0
                @memset(src, 'm');
                @memcpy(src[0..sp.pat.len], sp.pat);
                const r_beg = gb_hay.writeRightFlushed(src);
                const l_beg = gb_hay.writeLeftFlushed(src);
                const hrb = f.find(r_beg, 0, .earliest) orelse return error.ExpectedMatch;
                const hlb = f.find(l_beg, 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(@as(usize, 0), hrb.start);
                try std.testing.expectEqual(sp.pat.len, hrb.end);
                try std.testing.expectEqual(hrb, hlb);
            }
        }
    }

    // 2. Pattern length sweep 1..65 (both right-flushed pattern & right/left-flushed haystacks)
    var pat_src: [65]u8 = undefined;
    for (0..65) |i| {
        pat_src[i] = 'A' + @as(u8, @intCast((i * 7 + 3) % 26));
    }
    for (1..66) |plen| {
        const pat_rf = gb_pat.writeRightFlushed(pat_src[0..plen]);
        var f_s = try wg.Finder.init(pat_rf, .{ .case = .sensitive });
        var f_i = try wg.Finder.init(pat_rf, .{ .case = .insensitive });

        for ([_]usize{ 0, plen - 1, plen, plen + 1, plen + 16, plen + 32, plen + 64, 193 }) |hlen| {
            const hbuf = src_buf[0..hlen];
            @memset(hbuf, '.');
            if (hlen >= plen) {
                @memcpy(hbuf[hlen - plen .. hlen], pat_src[0..plen]);
                const hr = f_s.find(gb_hay.writeRightFlushed(hbuf), 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(hlen - plen, hr.start);
                try std.testing.expectEqual(hlen, hr.end);

                const hl = f_i.find(gb_hay.writeLeftFlushed(hbuf), 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(hlen - plen, hl.start);
                try std.testing.expectEqual(hlen, hl.end);
            } else {
                try std.testing.expect(f_s.find(gb_hay.writeRightFlushed(hbuf), 0, .earliest) == null);
                try std.testing.expect(f_i.find(gb_hay.writeLeftFlushed(hbuf), 0, .earliest) == null);
            }
        }
    }

    // 3. Base pointer alignment sweep align(64) + 0..63
    {
        var f_al = try wg.Finder.init("ALIGN_TARGET_17B!", .{ .case = .sensitive });
        var f_ali = try wg.Finder.init("align_target_17b!", .{ .case = .insensitive });
        const hay_len: usize = 160;
        const src = src_buf[0..hay_len];
        @memset(src, '_');
        @memcpy(src[hay_len - 17 .. hay_len], "ALIGN_TARGET_17B!");
        for (0..64) |off| {
            const slice = gb_hay.writeAtOffset(off, src);
            try std.testing.expectEqual(off, @intFromPtr(slice.ptr) % 64);
            const m1 = f_al.find(slice, 0, .earliest) orelse return error.ExpectedMatch;
            const m2 = f_ali.find(slice, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(hay_len - 17, m1.start);
            try std.testing.expectEqual(m1, m2);
        }
    }

    // 4. whole_word lookbehind & lookahead directly against leading & trailing PROT_NONE edges
    {
        const edge_cases = [_]struct {
            pat: []const u8,
            hay: []const u8,
            expect_uni: u64,
            expect_asc: u64,
        }{
            // Exact match spans entire buffer: byte 0 touches leading PROT_NONE, end touches trailing PROT_NONE
            .{ .pat = "word", .hay = "word", .expect_uni = 1, .expect_asc = 1 },
            // Match at start only, non-word follower
            .{ .pat = "word", .hay = "word!", .expect_uni = 1, .expect_asc = 1 },
            // Match at end only, non-word leader
            .{ .pat = "word", .hay = "!word", .expect_uni = 1, .expect_asc = 1 },
            // Non-ASCII UTF-8 word char right at trailing PROT_NONE edge ("café")
            .{ .pat = "caf", .hay = "caf\u{00E9}", .expect_uni = 0, .expect_asc = 1 },
            // Non-ASCII UTF-8 word char right at leading PROT_NONE edge ("éword")
            .{ .pat = "word", .hay = "\u{00E9}word", .expect_uni = 0, .expect_asc = 1 },
            // 4-byte emoji (non-word) at both edges
            .{ .pat = "word", .hay = "\u{1F50D}word\u{1F50D}", .expect_uni = 1, .expect_asc = 1 },
            // Half-boundary token right at edges
            .{ .pat = "-2", .hay = "-2", .expect_uni = 1, .expect_asc = 1 },
            .{ .pat = "-2", .hay = "(-2)", .expect_uni = 1, .expect_asc = 1 },
        };

        for (edge_cases) |ec| {
            var f = try wg.Finder.init(ec.pat, .{});
            for ([_]bool{ true, false }) |right_flush| {
                const guarded = if (right_flush) gb_hay.writeRightFlushed(ec.hay) else gb_hay.writeLeftFlushed(ec.hay);
                var su = helpers.CountEventSink{};
                var sa = helpers.CountEventSink{};
                const ru = try wg.searchSourceSlice(helpers.CountEventSink, &su, "ww", guarded, &f, .{
                    .whole_word = true,
                    .whole_word_unicode = true,
                });
                const ra = try wg.searchSourceSlice(helpers.CountEventSink, &sa, "ww", guarded, &f, .{
                    .whole_word = true,
                    .whole_word_unicode = false,
                });
                try std.testing.expectEqual(ec.expect_uni, ru.matches);
                try std.testing.expectEqual(ec.expect_asc, ra.matches);
            }
        }
    }
}

test "SIMD guard/Multi: bytes, pairs, teddy (fp=1,2,3), ac right/left PROT_NONE len=0..257, align(64)+0..63, pat=1..65" {
    const gpa = std.testing.allocator;
    var gb = try helpers.GuardBuffer.init(gpa);
    defer gb.deinit();

    // Build pattern sets covering all Multi tiers + Teddy fingerprint lengths 1, 2, 3
    const pats_bytes = [_][]const u8{ "Q", "Z", "!" };
    const pats_pairs = [_][]const u8{ "PAIR_ALPHA_1", "PAIR_OMEGA_2" };
    // fp = 1: >4 patterns, shortest pattern length = 1 -> Teddy fp=1 (or pairs/ac if teddy=off)
    const pats_fp1 = [_][]const u8{ "Q", "ZX", "W12", "V345", "U6789", "T_LONG_TOKEN" };
    // fp = 2: 17 distinct 2-byte digrams -> Teddy fp=2 (or ac if teddy=off)
    var buf17: [17][2]u8 = undefined;
    var pats_fp2: [17][]const u8 = undefined;
    for (0..17) |i| {
        buf17[i] = .{ 'A' + @as(u8, @intCast(i / 16)), 'a' + @as(u8, @intCast(i % 16)) };
        pats_fp2[i] = &buf17[i];
    }
    // fp = 3: 8 patterns of length >= 5 -> Teddy fp=3 (or pairs if teddy=off)
    const pats_fp3 = [_][]const u8{
        "TEDDY_TOK_0", "TEDDY_TOK_1", "TEDDY_TOK_2", "TEDDY_TOK_3",
        "TEDDY_TOK_4", "TEDDY_TOK_5", "TEDDY_TOK_6", "TEDDY_TOK_7",
    };
    // AC: 36 distinct 4-byte patterns (>32 cap -> always "ac")
    var buf36: [36][4]u8 = undefined;
    var pats_ac: [36][]const u8 = undefined;
    for (0..36) |i| {
        buf36[i] = .{
            'K' + @as(u8, @intCast(i / 12)),
            'a' + @as(u8, @intCast(i % 12)),
            '0' + @as(u8, @intCast(i % 10)),
            'X',
        };
        pats_ac[i] = &buf36[i];
    }

    const EngineCase = struct {
        pats: []const []const u8,
        probe_idx: usize,
        case_mode: wg.CaseMode,
    };
    const cases = [_]EngineCase{
        .{ .pats = &pats_bytes, .probe_idx = 1, .case_mode = .sensitive },
        .{ .pats = &pats_pairs, .probe_idx = 1, .case_mode = .sensitive },
        .{ .pats = &pats_fp1, .probe_idx = 5, .case_mode = .sensitive },
        .{ .pats = &pats_fp1, .probe_idx = 0, .case_mode = .insensitive },
        .{ .pats = &pats_fp2, .probe_idx = 13, .case_mode = .sensitive },
        .{ .pats = &pats_fp2, .probe_idx = 13, .case_mode = .insensitive },
        .{ .pats = &pats_fp3, .probe_idx = 6, .case_mode = .sensitive },
        .{ .pats = &pats_fp3, .probe_idx = 6, .case_mode = .insensitive },
        .{ .pats = &pats_ac, .probe_idx = 31, .case_mode = .sensitive },
        .{ .pats = &pats_ac, .probe_idx = 31, .case_mode = .insensitive },
    };

    var src_buf: [max_sweep_len]u8 = undefined;

    for (cases) |c| {
        var m = try wg.Multi.init(gpa, c.pats, .{ .case = c.case_mode });
        defer m.deinit();
        const probe = c.pats[c.probe_idx];

        // Sweep haystack lengths 0..257 right-flushed & left-flushed
        for (0..max_sweep_len + 1) |len| {
            const src = src_buf[0..len];
            // Miss scan ('.' does not match any pattern above)
            @memset(src, '.');
            const r_miss = gb.writeRightFlushed(src);
            const l_miss = gb.writeLeftFlushed(src);
            try std.testing.expect(m.find(r_miss, 0, .earliest) == null);
            try std.testing.expect(m.find(l_miss, 0, .leftmost_first) == null);

            // Hit right at trailing PROT_NONE edge
            if (len >= probe.len) {
                @memcpy(src[len - probe.len .. len], probe);
                const r_hit = gb.writeRightFlushed(src);
                const l_hit = gb.writeLeftFlushed(src);
                const hr = m.find(r_hit, 0, .earliest) orelse return error.ExpectedMatch;
                const hl = m.find(l_hit, 0, .leftmost_first) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(len - probe.len, hr.start);
                try std.testing.expectEqual(len, hr.end);
                try std.testing.expectEqual(@as(?u32, @intCast(c.probe_idx)), hr.pattern_id);
                try std.testing.expectEqual(hr, hl);
            }
        }

        // Base pointer alignment sweep align(64) + 0..63
        const alen: usize = 160;
        const asrc = src_buf[0..alen];
        @memset(asrc, '.');
        @memcpy(asrc[alen - probe.len .. alen], probe);
        for (0..64) |off| {
            const slice = gb.writeAtOffset(off, asrc);
            try std.testing.expectEqual(off, @intFromPtr(slice.ptr) % 64);
            const hit = m.find(slice, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(alen - probe.len, hit.start);
            try std.testing.expectEqual(alen, hit.end);
        }
    }

    // Pattern length sweep 1..65 across Multi (Teddy/Pairs/AC)
    var pat_store: [6][65]u8 = undefined;
    for (1..66) |plen| {
        var pslices: [6][]const u8 = undefined;
        for (0..6) |k| {
            for (0..plen) |j| {
                pat_store[k][j] = 'A' + @as(u8, @intCast((k * 5 + j * 3) % 26));
            }
            pslices[k] = pat_store[k][0..plen];
        }
        var m = try wg.Multi.init(gpa, &pslices, .{});
        defer m.deinit();

        const hlen = plen + 67;
        const hbuf = src_buf[0..hlen];
        @memset(hbuf, '.');
        @memcpy(hbuf[hlen - plen .. hlen], pslices[4]);
        const hr = m.find(gb.writeRightFlushed(hbuf), 0, .earliest) orelse return error.ExpectedMatch;
        const hl = m.find(gb.writeLeftFlushed(hbuf), 0, .leftmost_first) orelse return error.ExpectedMatch;
        try std.testing.expectEqual(hlen - plen, hr.start);
        try std.testing.expectEqual(hlen, hr.end);
        try std.testing.expectEqual(@as(?u32, 4), hr.pattern_id);
        try std.testing.expectEqual(hr, hl);
    }
}

test "SIMD guard/Regex: \\b, UnanchoredDfa, SetUnanchoredDfa, PrefixAnyTail right/left PROT_NONE len=0..257 & align(64)+0..63" {
    const gpa = std.testing.allocator;
    var gb = try helpers.GuardBuffer.init(gpa);
    defer gb.deinit();

    // 1. \b word-boundary fast path (Unicode + ASCII)
    var re_wb_uni = try wg.Regex.init(gpa, "\\bGUARD_TOK\\b", .{ .unicode_word_boundary = true });
    defer re_wb_uni.deinit();
    var re_wb_asc = try wg.Regex.init(gpa, "\\bGUARD_TOK\\b", .{ .unicode_word_boundary = false });
    defer re_wb_asc.deinit();

    // 2. UnanchoredDfa (no literal prefilter, small NFA)
    var re_udfa = try wg.Regex.init(gpa, "[0-9]{2,4}[a-z]{2}", .{});
    defer re_udfa.deinit();

    // 3. SetUnanchoredDfa (aot_dfa_max_insts = 0 skips UnanchoredDfa -> builds SetUnanchoredDfa)
    var re_sudfa = try wg.Regex.init(gpa, "[0-9]{2,4}[a-z]{2}", .{ .aot_dfa_max_insts = 0 });
    defer re_sudfa.deinit();

    // 4. PrefixAnyTail (`PREF_.*_TAIL`)
    var re_pat = try wg.Regex.init(gpa, "PREF_.*_TAIL", .{});
    defer re_pat.deinit();

    const RegexCase = struct {
        re: *const wg.Regex,
        hit_tok: []const u8,
        miss_byte: u8,
    };
    const cases = [_]RegexCase{
        .{ .re = &re_wb_uni, .hit_tok = "GUARD_TOK", .miss_byte = ' ' },
        .{ .re = &re_wb_asc, .hit_tok = "GUARD_TOK", .miss_byte = ' ' },
        .{ .re = &re_udfa, .hit_tok = "42xy", .miss_byte = '_' },
        .{ .re = &re_sudfa, .hit_tok = "42xy", .miss_byte = '_' },
        .{ .re = &re_pat, .hit_tok = "PREF_mid_TAIL", .miss_byte = '.' },
    };

    var src_buf: [max_sweep_len]u8 = undefined;

    for (cases) |c| {
        // Sweep haystack lengths 0..257 right-flushed & left-flushed
        for (0..max_sweep_len + 1) |len| {
            const src = src_buf[0..len];
            // Miss scan
            @memset(src, c.miss_byte);
            const r_miss = gb.writeRightFlushed(src);
            const l_miss = gb.writeLeftFlushed(src);
            try std.testing.expect(c.re.find(r_miss, 0, .earliest) == null);
            try std.testing.expect(c.re.find(l_miss, 0, .earliest) == null);
            try std.testing.expect(c.re.findEnd(r_miss, 0, .earliest) == null);
            var nul: ?usize = null;
            try std.testing.expect(c.re.findEndWatched(r_miss, 0, .earliest, &nul) == null);

            // Hit right at trailing PROT_NONE edge
            if (len >= c.hit_tok.len) {
                @memcpy(src[len - c.hit_tok.len .. len], c.hit_tok);
                const r_hit = gb.writeRightFlushed(src);
                const l_hit = gb.writeLeftFlushed(src);
                const hr = c.re.find(r_hit, 0, .earliest) orelse return error.ExpectedMatch;
                const hl = c.re.find(l_hit, 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(len - c.hit_tok.len, hr.start);
                try std.testing.expectEqual(len, hr.end);
                try std.testing.expectEqual(hr, hl);

                const er = c.re.findEnd(r_hit, 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(len, er);
                var nul_hit: ?usize = null;
                const ew = c.re.findEndWatched(l_hit, 0, .earliest, &nul_hit) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(len, ew);

                // Hit right at leading PROT_NONE edge (byte 0)
                @memset(src, c.miss_byte);
                @memcpy(src[0..c.hit_tok.len], c.hit_tok);
                const hb = c.re.find(gb.writeLeftFlushed(src), 0, .earliest) orelse return error.ExpectedMatch;
                try std.testing.expectEqual(@as(usize, 0), hb.start);
                try std.testing.expectEqual(c.hit_tok.len, hb.end);
            }
        }

        // Base pointer alignment sweep align(64) + 0..63
        const alen: usize = 160;
        const asrc = src_buf[0..alen];
        @memset(asrc, c.miss_byte);
        @memcpy(asrc[alen - c.hit_tok.len .. alen], c.hit_tok);
        for (0..64) |off| {
            const slice = gb.writeAtOffset(off, asrc);
            try std.testing.expectEqual(off, @intFromPtr(slice.ptr) % 64);
            const hit = c.re.find(slice, 0, .earliest) orelse return error.ExpectedMatch;
            try std.testing.expectEqual(alen - c.hit_tok.len, hit.start);
            try std.testing.expectEqual(alen, hit.end);
            var sink = helpers.CountEventSink{};
            const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "re_g", slice, c.re, .{});
            try std.testing.expectEqual(@as(u64, 1), res.matches);
        }
    }
}

test "SIMD guard/reverse & transcoding: searchSourceReverseSlice and UTF-8/GBK/UTF-16LE right/left PROT_NONE len=0..257 & align(64)+0..63" {
    const gpa = std.testing.allocator;
    var gb = try helpers.GuardBuffer.init(gpa);
    defer gb.deinit();

    // 1. searchSourceReverseSlice across Finder, Multi, and Regex (\b) on len=0..257 + align(64)+0..63
    {
        var f = try wg.Finder.init("REV_HIT", .{});
        const mpats = [_][]const u8{ "REV_HIT", "ALT_TOK" };
        var m = try wg.Multi.init(gpa, &mpats, .{});
        defer m.deinit();
        var re = try wg.Regex.init(gpa, "\\bREV_HIT\\b", .{});
        defer re.deinit();

        var src_buf: [max_sweep_len]u8 = undefined;
        for (0..max_sweep_len + 1) |len| {
            const src = src_buf[0..len];
            @memset(src, ' ');
            if (len >= 20) {
                @memcpy(src[0..7], "REV_HIT");
                src[8] = '\n';
                @memcpy(src[len - 7 .. len], "REV_HIT");
            } else if (len >= 7) {
                @memcpy(src[len - 7 .. len], "REV_HIT");
            }

            inline for (.{ &f, &m, &re }) |matcher| {
                const rf = gb.writeRightFlushed(src);
                var rec_fwd = helpers.EventRecorder.init(gpa);
                defer rec_fwd.deinit();
                var rec_rev_r = helpers.EventRecorder.init(gpa);
                defer rec_rev_r.deinit();
                _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_fwd, "rev", rf, matcher, .{});
                _ = try wg.searchSourceReverseSlice(helpers.EventRecorder, &rec_rev_r, "rev", rf, matcher, .{});
                try helpers.EventRecorder.expectEqualReverseMatches(&rec_fwd, &rec_rev_r);

                const lf = gb.writeLeftFlushed(src);
                var rec_rev_l = helpers.EventRecorder.init(gpa);
                defer rec_rev_l.deinit();
                _ = try wg.searchSourceReverseSlice(helpers.EventRecorder, &rec_rev_l, "rev", lf, matcher, .{});
                try helpers.EventRecorder.expectEqualReverseMatches(&rec_fwd, &rec_rev_l);
            }
        }

        // Alignment sweep align(64) + 0..63 for reverse search
        const alen: usize = 140;
        const asrc = src_buf[0..alen];
        @memset(asrc, ' ');
        @memcpy(asrc[0..7], "REV_HIT");
        asrc[10] = '\n';
        @memcpy(asrc[alen - 7 .. alen], "REV_HIT");
        for (0..64) |off| {
            const slice = gb.writeAtOffset(off, asrc);
            var s = helpers.CountEventSink{};
            const r = try wg.searchSourceReverseSlice(helpers.CountEventSink, &s, "ra", slice, &f, .{});
            try std.testing.expectEqual(@as(u64, 2), r.matches);
        }
    }

    // 2. UTF-8, malformed UTF-8, GBK (including truncated trailing lead byte), and UTF-16LE transcoding slices
    {
        var f_ascii = try wg.Finder.init("NEEDLE", .{});
        var f_han = try wg.Finder.init("\u{4E2D}", .{}); // '中' (UTF-8: E4 B8 AD; GBK: D6 D0; UTF-16LE: 2D 4E)
        var src_buf: [max_sweep_len]u8 = undefined;

        for (0..max_sweep_len + 1) |len| {
            // 2A. UTF-8 valid + trailing truncated multibyte right at PROT_NONE
            {
                const src = src_buf[0..len];
                @memset(src, 'a');
                if (len >= 10) {
                    @memcpy(src[0..6], "NEEDLE");
                    // Inject incomplete 3-byte UTF-8 lead at final byte right before PROT_NONE
                    src[len - 1] = 0xE4;
                }
                const want_hits: u64 = if (len >= 10) 1 else 0;
                for ([_]bool{ true, false }) |right_flush| {
                    const guarded = if (right_flush) gb.writeRightFlushed(src) else gb.writeLeftFlushed(src);
                    var s1 = helpers.CountEventSink{};
                    const r1 = try wg.searchSourceSlice(helpers.CountEventSink, &s1, "u8", guarded, &f_ascii, .{
                        .encoding = .utf8,
                        .allocator = gpa,
                    });
                    try std.testing.expectEqual(want_hits, r1.matches);

                    var s2 = helpers.CountEventSink{};
                    const r2 = try wg.searchSourceSlice(helpers.CountEventSink, &s2, "u8n", guarded, &f_ascii, .{
                        .encoding = .none,
                        .binary = .none,
                        .allocator = gpa,
                    });
                    try std.testing.expectEqual(want_hits, r2.matches);
                }
            }

            // 2B. GBK slice with valid 2-byte Han ('中' = 0xD6, 0xD0) and odd truncated lead byte right at PROT_NONE
            {
                const src = src_buf[0..len];
                @memset(src, 'x');
                var want_han: u64 = 0;
                if (len >= 2) {
                    // Place GBK '中' at byte 0 (against leading PROT_NONE)
                    src[0] = 0xD6;
                    src[1] = 0xD0;
                    want_han += 1;
                }
                if (len >= 4) {
                    // Place GBK '中' ending at exact last byte (against trailing PROT_NONE)
                    src[len - 2] = 0xD6;
                    src[len - 1] = 0xD0;
                    want_han += 1;
                } else if (len == 3) {
                    // Truncated trailing GBK lead byte right before PROT_NONE
                    src[2] = 0xD6;
                }
                for ([_]bool{ true, false }) |right_flush| {
                    const guarded = if (right_flush) gb.writeRightFlushed(src) else gb.writeLeftFlushed(src);
                    var s_gbk = helpers.CountEventSink{};
                    const r_gbk = try wg.searchSourceSlice(helpers.CountEventSink, &s_gbk, "gbk", guarded, &f_han, .{
                        .encoding = .gbk,
                        .allocator = gpa,
                    });
                    try std.testing.expectEqual(want_han, r_gbk.matches);
                }
            }

            // 2C. UTF-16LE slice (including odd lengths with dangling byte right before PROT_NONE)
            {
                const src = src_buf[0..len];
                var k: usize = 0;
                while (k + 1 < len) : (k += 2) {
                    src[k] = 'a';
                    src[k + 1] = 0x00;
                }
                if (len % 2 == 1) src[len - 1] = 0x4E; // dangling byte right at PROT_NONE
                var want_han: u64 = 0;
                if (len >= 2) {
                    src[0] = 0x2D;
                    src[1] = 0x4E; // U+4E2D '中'
                    want_han = 1;
                }
                for ([_]bool{ true, false }) |right_flush| {
                    const guarded = if (right_flush) gb.writeRightFlushed(src) else gb.writeLeftFlushed(src);
                    var s_u16 = helpers.CountEventSink{};
                    const r_u16 = try wg.searchSourceSlice(helpers.CountEventSink, &s_u16, "u16", guarded, &f_han, .{
                        .encoding = .utf16le,
                        .allocator = gpa,
                    });
                    try std.testing.expectEqual(want_han, r_u16.matches);
                }
            }
        }

        // Alignment sweep align(64) + 0..63 on GBK and UTF-8 transcoding
        const gbk_al_len: usize = 130;
        const gsrc = src_buf[0..gbk_al_len];
        @memset(gsrc, 'b');
        gsrc[0] = 0xD6;
        gsrc[1] = 0xD0;
        gsrc[gbk_al_len - 2] = 0xD6;
        gsrc[gbk_al_len - 1] = 0xD0;
        for (0..64) |off| {
            const slice = gb.writeAtOffset(off, gsrc);
            try std.testing.expectEqual(off, @intFromPtr(slice.ptr) % 64);
            var s = helpers.CountEventSink{};
            const r = try wg.searchSourceSlice(helpers.CountEventSink, &s, "gbk_al", slice, &f_han, .{
                .encoding = .gbk,
                .allocator = gpa,
            });
            try std.testing.expectEqual(@as(u64, 2), r.matches);
        }
    }
}
