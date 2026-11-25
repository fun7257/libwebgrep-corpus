//! Conformance Tests: Domain 4 (All 17 Encodings, BOM Sniffing, OffsetMap `raw_offset`,
//! Line Boundaries, `null_data`, Ultra-Long Lines, BinaryPolicy `quit`/`report`/`none`)
//! and Domain 5 (All 10 Compression Codecs, Multi-Member `GzipIndex` Serde & Corrupt Rejection,
//! `ZstdSeekTable` Random-Access Range/Reverse, All 8 Archive Formats, `searchArchive`,
//! `ArchiveTree`, `entry_filter`, `ArchiveLimit`, Nested Depth 0..3, Zip-Bomb, Zip-Slip, Corrupt Streams).

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

fn expectExactSliceCount(
    allocator: std.mem.Allocator,
    data: []const u8,
    needle: []const u8,
    cfg: wg.SearchConfig,
    expected_matches: u64,
) !wg.Result {
    var f = try wg.Finder.init(needle, .{});
    var sink = helpers.CountEventSink{};
    var c = cfg;
    if (c.allocator == null) c.allocator = allocator;
    const res = try wg.searchSourceSlice(helpers.CountEventSink, &sink, "enc", data, &f, c);
    try std.testing.expectEqual(expected_matches, res.matches);
    return res;
}

fn expectExactStreamCount(
    allocator: std.mem.Allocator,
    data: []const u8,
    needle: []const u8,
    cfg: wg.SearchConfig,
    expected_matches: u64,
) !wg.Result {
    var f = try wg.Finder.init(needle, .{});
    var rdr = std.Io.Reader.fixed(data);
    var sink = helpers.CountEventSink{};
    const res = try wg.searchSource(helpers.CountEventSink, allocator, &sink, &rdr, "enc_s", &f, cfg);
    try std.testing.expectEqual(expected_matches, res.matches);
    return res;
}

// ============================================================================
// Domain 4: All 17 Encodings, BOM Sniffing, OffsetMap & UTF-16 Columns
// ============================================================================

test "Domain 4: Transcoded octet/BOM/no-BOM parity (UTF-8, GBK, UTF-16LE/BE, UTF-32LE/BE) vs expected_counts.json" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    const exp_lines = try ec.getU64(&.{ "encodings", "transcoded_triplet", "line_count" });
    const exp_engine = try ec.getU64(&.{ "encodings", "transcoded_triplet", "counts", "EngineStatus" });
    const exp_req = try ec.getU64(&.{ "encodings", "transcoded_triplet", "counts", "req-100" });
    const exp_zh = try ec.getU64(&.{ "encodings", "transcoded_triplet", "counts", "检索引擎" });
    const exp_ja = try ec.getU64(&.{ "encodings", "transcoded_triplet", "counts", "高速検索" });

    // Verify exact BOM headers on BOM-bearing fixtures
    {
        const u8_bom = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_bom.txt");
        defer gpa.free(u8_bom);
        try std.testing.expect(u8_bom.len >= 3 and std.mem.eql(u8, u8_bom[0..3], "\xEF\xBB\xBF"));

        const u16le = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf16le_bom.txt");
        defer gpa.free(u16le);
        try std.testing.expect(u16le.len >= 2 and u16le[0] == 0xFF and u16le[1] == 0xFE);

        const u16be = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf16be_bom.txt");
        defer gpa.free(u16be);
        try std.testing.expect(u16be.len >= 2 and u16be[0] == 0xFE and u16be[1] == 0xFF);

        const u32le = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf32le_bom.txt");
        defer gpa.free(u32le);
        try std.testing.expect(u32le.len >= 4 and std.mem.eql(u8, u32le[0..4], &.{ 0xFF, 0xFE, 0x00, 0x00 }));

        const u32be = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf32be_bom.txt");
        defer gpa.free(u32be);
        try std.testing.expect(u32be.len >= 4 and std.mem.eql(u8, u32be[0..4], &.{ 0x00, 0x00, 0xFE, 0xFF }));
    }

    const Cases = struct {
        path: []const u8,
        encoding: wg.Encoding,
        charset: ?[]const u8 = null,
    };
    const cases = [_]Cases{
        .{ .path = "corpus/fixtures/encodings/utf8_bom.txt", .encoding = .auto },
        .{ .path = "corpus/fixtures/encodings/utf8_bom.txt", .encoding = .utf8 },
        .{ .path = "corpus/fixtures/encodings/gbk_sample.txt", .encoding = .gbk },
        .{ .path = "corpus/fixtures/encodings/gbk_sample.txt", .encoding = .auto, .charset = "text/plain; charset=gbk" },
        .{ .path = "corpus/fixtures/encodings/utf16le_bom.txt", .encoding = .auto },
        .{ .path = "corpus/fixtures/encodings/utf16le_bom.txt", .encoding = .utf16le },
        .{ .path = "corpus/fixtures/encodings/utf16le_nobom.txt", .encoding = .utf16le },
        .{ .path = "corpus/fixtures/encodings/utf16le_nobom.txt", .encoding = .auto, .charset = "utf-16le" },
        .{ .path = "corpus/fixtures/encodings/utf16be_bom.txt", .encoding = .auto },
        .{ .path = "corpus/fixtures/encodings/utf16be_bom.txt", .encoding = .utf16be },
        .{ .path = "corpus/fixtures/encodings/utf16be_nobom.txt", .encoding = .utf16be },
        .{ .path = "corpus/fixtures/encodings/utf16be_nobom.txt", .encoding = .auto, .charset = "utf-16be" },
        .{ .path = "corpus/fixtures/encodings/utf32le_bom.txt", .encoding = .auto },
        .{ .path = "corpus/fixtures/encodings/utf32le_bom.txt", .encoding = .utf32le },
        .{ .path = "corpus/fixtures/encodings/utf32be_bom.txt", .encoding = .auto },
        .{ .path = "corpus/fixtures/encodings/utf32be_bom.txt", .encoding = .utf32be },
    };

    var re_han = try wg.Regex.init(gpa, "\\p{Han}+", .{});
    defer re_han.deinit();
    const exp_han_matches = try ec.getU64(&.{ "encodings", "transcoded_triplet", "script_counts", "\\p{Han}+", "matches" });
    const exp_han_lines = try ec.getU64(&.{ "encodings", "transcoded_triplet", "script_counts", "\\p{Han}+", "matched_lines" });

    for (cases) |c| {
        const bytes = try helpers.readFixture(gpa, io, c.path);
        defer gpa.free(bytes);
        const cfg = wg.SearchConfig{
            .encoding = c.encoding,
            .charset = c.charset,
            .allocator = gpa,
        };

        // Line count via empty pattern
        const r_lines = try expectExactSliceCount(gpa, bytes, "", cfg, exp_lines);
        try std.testing.expectEqual(exp_lines, r_lines.matched_lines);

        // Exact needle counts (both slice and streaming searchSource)
        _ = try expectExactSliceCount(gpa, bytes, "EngineStatus", cfg, exp_engine);
        _ = try expectExactStreamCount(gpa, bytes, "EngineStatus", cfg, exp_engine);
        _ = try expectExactSliceCount(gpa, bytes, "req-100", cfg, exp_req);
        _ = try expectExactSliceCount(gpa, bytes, "检索引擎", cfg, exp_zh);
        _ = try expectExactStreamCount(gpa, bytes, "检索引擎", cfg, exp_zh);
        _ = try expectExactSliceCount(gpa, bytes, "高速検索", cfg, exp_ja);

        // Verify BOM is stripped from line 1 text on BOM-bearing inputs
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        var f_any = try wg.Finder.init("", .{});
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec, c.path, bytes, &f_any, cfg);
        try std.testing.expectEqual(@as(usize, @intCast(exp_lines)), rec.match_lines.items.len);
        try std.testing.expect(!std.mem.startsWith(u8, rec.match_lines.items[0].bytes, "\xEF\xBB\xBF"));
        for (rec.match_lines.items) |ev| {
            try std.testing.expect(std.unicode.utf8ValidateSlice(ev.bytes));
        }

        // Cross-encoding regex \p{Han}+ exact ground-truth parity against expected_counts.json
        var s_han = helpers.CountEventSink{};
        const r_han = try wg.searchSourceSlice(helpers.CountEventSink, &s_han, c.path, bytes, &re_han, cfg);
        try std.testing.expectEqual(exp_han_matches, r_han.matches);
        try std.testing.expectEqual(exp_han_lines, r_han.matched_lines);
    }
}

test "Domain 4: All remaining Encoding modes (Latin-1, Windows-1252, GB18030, Shift_JIS, EUC-JP, Big5, EUC-KR, Windows-1251, detect, none)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    const EncFixture = struct {
        fixture: []const u8,
        encoding: wg.Encoding,
        charset: []const u8,
        needles: []const []const u8,
    };

    const fixtures = [_]EncFixture{
        .{
            .fixture = "latin1_sample.txt",
            .encoding = .latin1,
            .charset = "iso-8859-1",
            .needles = &.{ "LATIN1_MARKER", "café", "résumé", "über" },
        },
        .{
            .fixture = "windows1252.txt",
            .encoding = .windows1252,
            .charset = "windows-1252",
            .needles = &.{ "WIN1252_NEEDLE", "café", "€" },
        },
        .{
            .fixture = "gb18030_4byte.txt",
            .encoding = .gb18030,
            .charset = "gb18030",
            .needles = &.{ "GB18030_NEEDLE", "€", "检索引擎", "🔍", "𠀀" },
        },
        .{
            .fixture = "shift_jis.txt",
            .encoding = .shift_jis,
            .charset = "shift_jis",
            .needles = &.{ "SHIFTJIS_NEEDLE", "正規表現", "高速検索" },
        },
        .{
            .fixture = "euc_jp.txt",
            .encoding = .euc_jp,
            .charset = "euc-jp",
            .needles = &.{ "EUCJP_NEEDLE", "正規表現", "高速検索" },
        },
        .{
            .fixture = "big5.txt",
            .encoding = .big5,
            .charset = "big5",
            .needles = &.{ "BIG5_NEEDLE", "檢索引擎", "繁體中文" },
        },
        .{
            .fixture = "euc_kr.txt",
            .encoding = .euc_kr,
            .charset = "euc-kr",
            .needles = &.{ "EUCKR_NEEDLE", "검색엔진", "유니코드" },
        },
        .{
            .fixture = "windows1251.txt",
            .encoding = .windows1251,
            .charset = "windows-1251",
            .needles = &.{ "WIN1251_NEEDLE", "алгоритм", "поиска" },
        },
    };

    for (fixtures) |fx| {
        const path = try std.fmt.allocPrint(gpa, "corpus/fixtures/encodings/{s}", .{fx.fixture});
        defer gpa.free(path);
        const bytes = try helpers.readFixture(gpa, io, path);
        defer gpa.free(bytes);

        const exp_lines = try ec.fixtureLineCount("encodings", fx.fixture);

        // Verify both explicit encoding AND auto + HTTP charset hint, in both slice and streaming modes
        const cfgs = [_]wg.SearchConfig{
            .{ .encoding = fx.encoding, .allocator = gpa },
            .{ .encoding = .auto, .charset = fx.charset, .allocator = gpa },
        };
        for (cfgs) |cfg| {
            var rec_all = helpers.EventRecorder.init(gpa);
            defer rec_all.deinit();
            var f_any = try wg.Finder.init("", .{});
            const r_all = try wg.searchSourceSlice(helpers.EventRecorder, &rec_all, fx.fixture, bytes, &f_any, cfg);
            try std.testing.expectEqual(exp_lines, r_all.matched_lines);
            for (rec_all.match_lines.items) |ev| {
                try std.testing.expect(std.unicode.utf8ValidateSlice(ev.bytes));
            }

            for (fx.needles) |needle| {
                const exp_cnt = try ec.fixtureCount("encodings", fx.fixture, needle);
                _ = try expectExactSliceCount(gpa, bytes, needle, cfg, exp_cnt);
                _ = try expectExactStreamCount(gpa, bytes, needle, cfg, exp_cnt);
            }
        }
    }

    // Contrast Windows-1252 vs Latin-1 on 0x80..0x9F (0x80 == Euro '€' in CP1252, NOT in Latin-1)
    {
        const win1252_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/windows1252.txt");
        defer gpa.free(win1252_bytes);
        const exp_euro = try ec.fixtureCount("encodings", "windows1252.txt", "€");
        try std.testing.expectEqual(@as(u64, 4), exp_euro);
        _ = try expectExactSliceCount(gpa, win1252_bytes, "€", .{ .encoding = .windows1252, .allocator = gpa }, exp_euro);
        _ = try expectExactSliceCount(gpa, win1252_bytes, "€", .{ .encoding = .latin1, .allocator = gpa }, 0);
    }

    // Heuristic `.detect` encoding mode without BOM or charset hint
    {
        // UTF-8 multilingual (1,969 B, U+03C3 'σ' split across streaming 1024 B sample boundary):
        // both slice and streaming `.detect` must find all 3 matches (v0.10.2 regression guard).
        const u8_multi = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
        defer gpa.free(u8_multi);
        const exp_zh = try ec.fixtureCount("encodings", "utf8_multilingual.txt", "中文检索测试");
        try std.testing.expectEqual(@as(u64, 3), exp_zh);
        _ = try expectExactSliceCount(gpa, u8_multi, "中文检索测试", .{ .encoding = .detect, .allocator = gpa }, exp_zh);
        _ = try expectExactStreamCount(gpa, u8_multi, "中文检索测试", .{ .encoding = .detect, .allocator = gpa }, exp_zh);

        // Exact Unicode script ground-truth counts from expected_counts.json (\p{Han}+, \p{Greek}+, \p{Cyrillic}+)
        for ([_][]const u8{ "\\p{Han}+", "\\p{Greek}+", "\\p{Cyrillic}+" }) |script_pat| {
            const exp_sm = try ec.getU64(&.{ "encodings", "utf8_multilingual.txt", "script_counts", script_pat, "matches" });
            const exp_sl = try ec.getU64(&.{ "encodings", "utf8_multilingual.txt", "script_counts", script_pat, "matched_lines" });
            const exp_lns = try ec.getU64Slice(gpa, &.{ "encodings", "utf8_multilingual.txt", "script_counts", script_pat, "line_numbers" });
            defer gpa.free(exp_lns);

            var re_sc = try wg.Regex.init(gpa, script_pat, .{});
            defer re_sc.deinit();
            var rec_sc = helpers.EventRecorder.init(gpa);
            defer rec_sc.deinit();
            const r_sc = try wg.searchSourceSlice(helpers.EventRecorder, &rec_sc, "u8_multi", u8_multi, &re_sc, .{});
            try std.testing.expectEqual(exp_sm, r_sc.matches);
            try std.testing.expectEqual(exp_sl, r_sc.matched_lines);
            try std.testing.expectEqual(exp_lns.len, rec_sc.match_lines.items.len);
            for (rec_sc.match_lines.items, exp_lns) |ev, want_ln| {
                try std.testing.expectEqual(want_ln, ev.line_number);
            }
        }

        // UTF-32LE / UTF-32BE BOM under .detect
        const exp_t_zh = try ec.getU64(&.{ "encodings", "transcoded_triplet", "counts", "检索引擎" });
        for ([_][]const u8{
            "corpus/fixtures/encodings/utf32le_bom.txt",
            "corpus/fixtures/encodings/utf32be_bom.txt",
        }) |p| {
            const b = try helpers.readFixture(gpa, io, p);
            defer gpa.free(b);
            _ = try expectExactSliceCount(gpa, b, "检索引擎", .{ .encoding = .detect, .allocator = gpa }, exp_t_zh);
            _ = try expectExactStreamCount(gpa, b, "检索引擎", .{ .encoding = .detect, .allocator = gpa }, exp_t_zh);
        }

        // Shift_JIS & Windows-1252 & GB18030 heuristic detection (pure non-BOM inputs)
        const sjis_bytes = [_]u8{ 0x82, 0xB1, 0x82, 0xF1, 0x82, 0xC9, 0x82, 0xBF, 0x82, 0xCD, 0xB1, 0xB2, 0xB3, '\n' };
        _ = try expectExactSliceCount(gpa, &sjis_bytes, "こんにちはｱｲｳ", .{ .encoding = .detect, .allocator = gpa }, 1);
        _ = try expectExactStreamCount(gpa, &sjis_bytes, "こんにちはｱｲｳ", .{ .encoding = .detect, .allocator = gpa }, 1);

        const cp1252_bytes = [_]u8{ 0x80, '1', '0', '0', ' ', 0x97, ' ', 0x93, 'h', 'i', 0x94, '\n' };
        _ = try expectExactSliceCount(gpa, &cp1252_bytes, "€100", .{ .encoding = .detect, .allocator = gpa }, 1);

        const gb18030_bytes = [_]u8{ 0xC4, 0xE3, 0xBA, 0xC3, 0xA2, 0xE3, 0x81, 0x30, 0x81, 0x30, 0x94, 0x39, 0xFC, 0x36, '\n' };
        _ = try expectExactSliceCount(gpa, &gb18030_bytes, "你好€", .{ .encoding = .detect, .allocator = gpa }, 1);
    }

    // `.none` mode on malformed_utf8.bin: exact ground-truth counts + raw preservation in `bytes` + U+FFFD in `text`
    {
        const malformed = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/malformed_utf8.bin");
        defer gpa.free(malformed);
        const exp_valid = try ec.fixtureCount("encodings", "malformed_utf8.bin", "VALID_NEEDLE_OK");
        const exp_lines = try ec.fixtureLineCount("encodings", "malformed_utf8.bin");

        _ = try expectExactSliceCount(gpa, malformed, "VALID_NEEDLE_OK", .{
            .encoding = .none,
            .binary = .none,
            .allocator = gpa,
        }, exp_valid);

        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        var f_any = try wg.Finder.init("", .{});
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "mal", malformed, &f_any, .{
            .encoding = .none,
            .binary = .none,
            .allocator = gpa,
        });
        try std.testing.expectEqual(exp_lines, r.matched_lines);
        var malformed_lines_seen: u64 = 0;
        for (rec.match_lines.items) |ev| {
            try std.testing.expect(std.unicode.utf8ValidateSlice(ev.text));
            if (std.mem.find(u8, ev.text, "\u{FFFD}") != null) {
                malformed_lines_seen += 1;
                // Raw invalid bytes are preserved in `bytes`, so `bytes != text`
                try std.testing.expect(!std.mem.eql(u8, ev.bytes, ev.text));
            }
        }
        const exp_malformed_lines = try ec.getU64(&.{ "encodings", "malformed_utf8.bin", "malformed_lines" });
        try std.testing.expectEqual(exp_malformed_lines, malformed_lines_seen);
    }

    // UTF-16 code unit column & span accuracy on 4-byte emoji surrogate pair + utf8_chunk_boundary.txt exact counts
    {
        const emoji_line = "\u{1F600}abc TARGET \u{1F50D}TARGET\n";
        var f_tgt = try wg.Finder.init("TARGET", .{});
        var rec_em = helpers.EventRecorder.init(gpa);
        defer rec_em.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_em, "em", emoji_line, &f_tgt, .{});
        try std.testing.expectEqual(@as(usize, 1), rec_em.match_lines.items.len);
        const ev = rec_em.match_lines.items[0];
        // First TARGET: 4B emoji + 4B "abc " = byte offset 8 (col 9), UTF-16 offset 2+4 = 6 (u16_col 7)
        try std.testing.expectEqual(@as(?u64, 9), ev.column);
        try std.testing.expectEqual(@as(?u64, 7), ev.u16_column);
        try std.testing.expectEqual(@as(usize, 2), ev.spans.len);
        try std.testing.expectEqual(@as(usize, 8), ev.spans[0].start);
        try std.testing.expectEqual(@as(usize, 14), ev.spans[0].end);
        try std.testing.expectEqual(@as(usize, 6), ev.spans[0].u16_start);
        try std.testing.expectEqual(@as(usize, 12), ev.spans[0].u16_end);
        // Second TARGET: after " " (1B/1u16) + 🔍 (4B/2u16) -> byte 19..25, u16 15..21
        try std.testing.expectEqual(@as(usize, 19), ev.spans[1].start);
        try std.testing.expectEqual(@as(usize, 25), ev.spans[1].end);
        try std.testing.expectEqual(@as(usize, 15), ev.spans[1].u16_start);
        try std.testing.expectEqual(@as(usize, 21), ev.spans[1].u16_end);

        const chunk_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_chunk_boundary.txt");
        defer gpa.free(chunk_fix);
        try ec.expectFixtureLineCount("encodings", "utf8_chunk_boundary.txt", (try expectExactSliceCount(
            gpa,
            chunk_fix,
            "",
            .{},
            try ec.fixtureLineCount("encodings", "utf8_chunk_boundary.txt"),
        )).matched_lines);
        const chunk_checks = [_]struct { needle: []const u8, want: u64 }{
            .{ .needle = "CHUNK_BOUNDARY_NEEDLE", .want = 5 },
            .{ .needle = "中文边界", .want = 5 },
            .{ .needle = "🔍", .want = 7 },
        };
        for (chunk_checks) |cc| {
            const exp_n = try ec.fixtureCount("encodings", "utf8_chunk_boundary.txt", cc.needle);
            try std.testing.expectEqual(cc.want, exp_n);
            _ = try expectExactSliceCount(gpa, chunk_fix, cc.needle, .{}, exp_n);
            _ = try expectExactSliceCount(gpa, chunk_fix, cc.needle, .{ .encoding = .detect, .allocator = gpa }, exp_n);
            _ = try expectExactStreamCount(gpa, chunk_fix, cc.needle, .{ .encoding = .detect, .allocator = gpa }, exp_n);
        }

        // Synthetic exact-boundary UTF-8 split regression tests (v0.10.2):
        // Probe boundaries {1024, 8192} x {2B 'σ', 3B '中', 4B '🔍'} across every mid-codepoint cut
        // (12 cases) in both slice and streaming `.detect` modes.
        const probe_boundaries = [_]usize{ 1024, 8192 };
        const split_chars = [_][]const u8{ "\u{03C3}", "\u{4E2D}", "\u{1F50D}" };
        const split_tail = "\n边界验证_NEEDLE_UTF8\n";
        for (probe_boundaries) |boundary| {
            for (split_chars) |seq| {
                var cut: usize = 1;
                while (cut < seq.len) : (cut += 1) {
                    const prefix_len = boundary - cut;
                    const buf = try gpa.alloc(u8, prefix_len + seq.len + split_tail.len);
                    defer gpa.free(buf);
                    @memset(buf[0..prefix_len], 'a');
                    @memcpy(buf[prefix_len .. prefix_len + seq.len], seq);
                    @memcpy(buf[prefix_len + seq.len ..], split_tail);
                    try std.testing.expect(std.unicode.utf8ValidateSlice(buf));

                    const det_cfg = wg.SearchConfig{ .encoding = .detect, .allocator = gpa };
                    _ = try expectExactSliceCount(gpa, buf, "边界验证_NEEDLE_UTF8", det_cfg, 1);
                    _ = try expectExactStreamCount(gpa, buf, "边界验证_NEEDLE_UTF8", det_cfg, 1);
                    _ = try expectExactSliceCount(gpa, buf, seq, det_cfg, 1);
                    _ = try expectExactStreamCount(gpa, buf, seq, det_cfg, 1);
                }
            }
        }
    }
}

test "Domain 4: OffsetMap raw_offset accuracy across transcoded (UTF-16LE, UTF-32LE, GBK) and compressed (.gz, .zst) streams" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. Deterministic UTF-16LE BOM raw_offset verification:
    //    Line 1: "ab\n" (3 chars = 6 raw bytes after 2B BOM -> raw [2..8), searchable [0..3))
    //    Line 2: "中HIT\n" (5 chars = 10 raw bytes -> raw starts at 8, searchable starts at 3; '中' is 3B UTF-8 vs 2B UTF-16)
    //    Line 3: "HIT\n" (4 chars = 8 raw bytes -> raw starts at 18, searchable starts at 10)
    const u16_doc = [_]u8{
        0xFF, 0xFE, // BOM (2B)
        'a',  0x00, 'b',  0x00, '\n', 0x00, // line 1: raw 2..8
        0x2D, 0x4E, 'H',  0x00, 'I',  0x00, 'T', 0x00, '\n', 0x00, // line 2: raw 8..18 (U+4E2D '中')
        'H',  0x00, 'I',  0x00, 'T',  0x00, '\n', 0x00, // line 3: raw 18..26
    };

    var f_hit = try wg.Finder.init("HIT", .{});
    var rec_slice = helpers.EventRecorder.init(gpa);
    defer rec_slice.deinit();
    _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_slice, "u16", &u16_doc, &f_hit, .{
        .encoding = .auto,
        .allocator = gpa,
    });
    try std.testing.expectEqual(@as(usize, 2), rec_slice.match_lines.items.len);
    // Line 2: searchable offset = 3, raw_offset = 8
    try std.testing.expectEqual(@as(u64, 3), rec_slice.match_lines.items[0].absolute_offset);
    try std.testing.expectEqual(@as(u64, 8), rec_slice.match_lines.items[0].raw_offset);
    // Line 3: searchable offset = 3 + 7 ("中HIT\n") = 10, raw_offset = 18
    try std.testing.expectEqual(@as(u64, 10), rec_slice.match_lines.items[1].absolute_offset);
    try std.testing.expectEqual(@as(u64, 18), rec_slice.match_lines.items[1].raw_offset);

    // Streaming searchSource must agree on raw_offset
    var rdr_u16 = std.Io.Reader.fixed(&u16_doc);
    var rec_stream = helpers.EventRecorder.init(gpa);
    defer rec_stream.deinit();
    _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec_stream, &rdr_u16, "u16", &f_hit, .{
        .encoding = .auto,
    });
    try helpers.EventRecorder.expectEqualMatches(&rec_slice, &rec_stream);

    // 2. Transcoded fixtures (UTF-16LE, UTF-32LE, GBK): raw_offset strictly monotonic & bounded by file size
    const trans_cases = [_]struct { path: []const u8, enc: wg.Encoding }{
        .{ .path = "corpus/fixtures/encodings/utf16le_bom.txt", .enc = .auto },
        .{ .path = "corpus/fixtures/encodings/utf32le_bom.txt", .enc = .auto },
        .{ .path = "corpus/fixtures/encodings/gbk_sample.txt", .enc = .gbk },
    };
    var f_req = try wg.Finder.init("req-100", .{});
    for (trans_cases) |tc| {
        const data = try helpers.readFixture(gpa, io, tc.path);
        defer gpa.free(data);

        var rec_s = helpers.EventRecorder.init(gpa);
        defer rec_s.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_s, tc.path, data, &f_req, .{
            .encoding = tc.enc,
            .allocator = gpa,
        });
        try std.testing.expectEqual(@as(usize, 9), rec_s.match_lines.items.len);
        var prev_raw: u64 = 0;
        for (rec_s.match_lines.items, 0..) |ev, idx| {
            try std.testing.expect(ev.raw_offset < data.len);
            if (idx > 0) try std.testing.expect(ev.raw_offset > prev_raw);
            prev_raw = ev.raw_offset;
        }
        // In UTF-32LE (4 bytes/char), raw_offset must be strictly larger than UTF-8 absolute_offset on later lines
        if (std.mem.endsWith(u8, tc.path, "utf32le_bom.txt")) {
            const last = rec_s.match_lines.items[rec_s.match_lines.items.len - 1];
            try std.testing.expect(last.raw_offset > last.absolute_offset);
        }

        // Streaming parity
        var rdr = std.Io.Reader.fixed(data);
        var rec_r = helpers.EventRecorder.init(gpa);
        defer rec_r.deinit();
        _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec_r, &rdr, tc.path, &f_req, .{
            .encoding = tc.enc,
        });
        try helpers.EventRecorder.expectEqualMatches(&rec_s, &rec_r);
    }

    // 3. Compressed streams (.gz and .zst): raw_offset monotonic and within compressed stream bounds
    var f_alpha = try wg.Finder.init("COMPRESS_NEEDLE_ALPHA", .{});
    for ([_][]const u8{
        "corpus/fixtures/compressed/sample.txt.gz",
        "corpus/fixtures/compressed/sample.txt.zst",
    }) |cpath| {
        const comp = try helpers.readFixture(gpa, io, cpath);
        defer gpa.free(comp);

        var rdr = std.Io.Reader.fixed(comp);
        var rec_c = helpers.EventRecorder.init(gpa);
        defer rec_c.deinit();
        const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec_c, &rdr, cpath, &f_alpha, .{
            .compression = .auto,
        });
        try std.testing.expectEqual(@as(u64, 5), r.matches);
        var prev_raw: u64 = 0;
        var prev_abs: u64 = 0;
        for (rec_c.match_lines.items, 0..) |ev, idx| {
            try std.testing.expect(ev.raw_offset <= comp.len);
            if (idx > 0) {
                try std.testing.expect(ev.absolute_offset > prev_abs);
                try std.testing.expect(ev.raw_offset >= prev_raw);
            }
            prev_abs = ev.absolute_offset;
            prev_raw = ev.raw_offset;
        }
    }
}

test "Domain 4: Line boundaries, null_data, buffer_edge_lines, long_lines window invariants, and BinaryPolicy (quit/report/none)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    // 1. Empty file, single_byte, blank_lines, crlf_mixed, cr_only_mixed, dense_matches_line
    {
        const empty = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/empty.txt");
        defer gpa.free(empty);
        try std.testing.expectEqual(@as(usize, 0), empty.len);
        var f = try wg.Finder.init("x", .{});
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "empty", empty, &f, .{});
        try std.testing.expectEqual(@as(u64, 0), r.matched_lines);
        try std.testing.expectEqual(@as(u64, 1), rec.begin_count);
        try std.testing.expectEqual(@as(u64, 1), rec.end_count);
        try std.testing.expectEqual(@as(u64, 1), rec.summary_count);

        const sb = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/single_byte.txt");
        defer gpa.free(sb);
        try std.testing.expectEqual(@as(usize, 1), sb.len);
        _ = try expectExactSliceCount(gpa, sb, sb, .{}, 1);

        const blank = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/blank_lines.txt");
        defer gpa.free(blank);
        const exp_blank = try ec.fixtureLineCount("boundaries", "blank_lines.txt");
        const r_blank = try expectExactSliceCount(gpa, blank, "", .{}, exp_blank);
        try std.testing.expectEqual(exp_blank, r_blank.matched_lines);

        const crlf = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/crlf_mixed.txt");
        defer gpa.free(crlf);
        const exp_crlf_lines = try ec.fixtureLineCount("boundaries", "crlf_mixed.txt");
        const exp_crlf_hits = try ec.fixtureCount("boundaries", "crlf_mixed.txt", "BOUNDARY_HIT");
        _ = try expectExactSliceCount(gpa, crlf, "BOUNDARY_HIT", .{}, exp_crlf_hits);
        var rec_crlf = helpers.EventRecorder.init(gpa);
        defer rec_crlf.deinit();
        var f_any = try wg.Finder.init("", .{});
        const r_crlf = try wg.searchSourceSlice(helpers.EventRecorder, &rec_crlf, "crlf", crlf, &f_any, .{});
        try std.testing.expectEqual(exp_crlf_lines, r_crlf.matched_lines);
        for (rec_crlf.match_lines.items) |ev| {
            if (ev.bytes.len > 0) try std.testing.expect(ev.bytes[ev.bytes.len - 1] != '\r');
        }

        const cr_only = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/cr_only_mixed.txt");
        defer gpa.free(cr_only);
        const exp_cr = try ec.fixtureCount("boundaries", "cr_only_mixed.txt", "CR_MARKER");
        _ = try expectExactSliceCount(gpa, cr_only, "CR_MARKER", .{}, exp_cr);

        const dense = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/dense_matches_line.txt");
        defer gpa.free(dense);
        const exp_dense_tok = try ec.fixtureCount("boundaries", "dense_matches_line.txt", "DENSE_TOK");
        const exp_aba = try ec.fixtureCount("boundaries", "dense_matches_line.txt", "aba_non_overlapping");
        _ = try expectExactSliceCount(gpa, dense, "DENSE_TOK", .{ .allocator = gpa }, exp_dense_tok);
        _ = try expectExactSliceCount(gpa, dense, "aba", .{ .allocator = gpa }, exp_aba);
    }

    // 2. buffer_edge_lines.txt: exact lengths [4095, 4096, 4097, 65535, 65536, 65537] under 4 KiB buffer
    {
        const edge = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/buffer_edge_lines.txt");
        defer gpa.free(edge);
        const exp_lens = try ec.getU64Slice(gpa, &.{ "boundaries", "buffer_edge_lines.txt", "line_lengths" });
        defer gpa.free(exp_lens);
        const exp_start = try ec.fixtureCount("boundaries", "buffer_edge_lines.txt", "EDGE_START");
        const exp_end = try ec.fixtureCount("boundaries", "buffer_edge_lines.txt", "EDGE_END");

        var rdr_s = std.Io.Reader.fixed(edge);
        var rec_edge = helpers.EventRecorder.init(gpa);
        defer rec_edge.deinit();
        var f_start = try wg.Finder.init("EDGE_START", .{});
        const r_s = try wg.searchSource(helpers.EventRecorder, gpa, &rec_edge, &rdr_s, "edge", &f_start, .{
            .buffer_size = 4096,
        });
        try std.testing.expectEqual(exp_start, r_s.matches);
        try std.testing.expectEqual(exp_lens.len, rec_edge.match_lines.items.len);
        for (rec_edge.match_lines.items, exp_lens) |ev, want_len| {
            try std.testing.expectEqual(want_len, ev.line_len);
            try std.testing.expectEqual(want_len, @as(u64, ev.bytes.len));
            try std.testing.expect(!ev.truncated);
        }

        _ = try expectExactStreamCount(gpa, edge, "EDGE_END", .{ .buffer_size = 4096 }, exp_end);
    }

    // 3. null_data = true on null_data_records.bin (NUL-delimited records with embedded '\n', non-binary)
    {
        const nd = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/null_data_records.bin");
        defer gpa.free(nd);
        const exp_recs = try ec.getU64(&.{ "boundaries", "null_data_records.bin", "record_count" });
        const exp_hit = try ec.fixtureCount("boundaries", "null_data_records.bin", "NULLREC_HIT");
        const exp_nl = try ec.fixtureCount("boundaries", "null_data_records.bin", "EMBEDDED_NL_HIT");

        const nd_cfg = wg.SearchConfig{ .null_data = true, .binary = .quit };

        // All records via empty pattern; binary_status must remain .none
        var rec_all = helpers.EventRecorder.init(gpa);
        defer rec_all.deinit();
        var f_any = try wg.Finder.init("", .{});
        const r_all = try wg.searchSourceSlice(helpers.EventRecorder, &rec_all, "nd", nd, &f_any, nd_cfg);
        try std.testing.expectEqual(wg.Outcome.complete, r_all.outcome);
        try std.testing.expectEqual(exp_recs, r_all.matched_lines);
        try std.testing.expect(r_all.binary_offset == null);
        try std.testing.expectEqual(wg.BinaryStatus.none, rec_all.last_end.?.binary_status);

        _ = try expectExactSliceCount(gpa, nd, "NULLREC_HIT", nd_cfg, exp_hit);
        _ = try expectExactStreamCount(gpa, nd, "NULLREC_HIT", nd_cfg, exp_hit);

        // EMBEDDED_NL_HIT must be delivered inside records containing literal '\n'
        var rec_nl = helpers.EventRecorder.init(gpa);
        defer rec_nl.deinit();
        var f_nl = try wg.Finder.init("EMBEDDED_NL_HIT", .{});
        const r_nl = try wg.searchSourceSlice(helpers.EventRecorder, &rec_nl, "nd_nl", nd, &f_nl, nd_cfg);
        try std.testing.expectEqual(exp_nl, r_nl.matches);
        for (rec_nl.match_lines.items) |ev| {
            try std.testing.expect(std.mem.findScalar(u8, ev.bytes, '\n') != null);
            try std.testing.expectEqual(wg.BinaryStatus.none, ev.binary_status);
        }
    }

    // 4. long_lines.txt: exact line lengths AND sliding-window truncation invariants (`window_start`, `line_len`, `truncated`)
    {
        const long_lines = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/long_lines.txt");
        defer gpa.free(long_lines);
        const exp_lens = try ec.getU64Slice(gpa, &.{ "boundaries", "long_lines.txt", "line_lengths" });
        defer gpa.free(exp_lens);
        const exp_ls = try ec.fixtureCount("boundaries", "long_lines.txt", "LONG_START");
        const exp_lm = try ec.fixtureCount("boundaries", "long_lines.txt", "LONG_MID");
        const exp_le = try ec.fixtureCount("boundaries", "long_lines.txt", "LONG_END");

        // Full lines under default 2 MiB max_line_len
        var rec_all = helpers.EventRecorder.init(gpa);
        defer rec_all.deinit();
        var f_any = try wg.Finder.init("", .{});
        const r_all = try wg.searchSourceSlice(helpers.EventRecorder, &rec_all, "long", long_lines, &f_any, .{
            .allocator = gpa,
            .max_output_bytes = 8 * 1024 * 1024,
        });
        try std.testing.expectEqual(@as(u64, exp_lens.len), r_all.matched_lines);
        for (rec_all.match_lines.items, exp_lens) |ev, want_len| {
            try std.testing.expectEqual(want_len, ev.line_len);
            try std.testing.expectEqual(@as(u64, 0), ev.window_start);
            try std.testing.expect(!ev.truncated);
        }

        // Windowed streaming search with max_line_len = 32 KiB: LONG_START, LONG_MID, LONG_END
        const win_cap: usize = 32 * 1024;
        const win_cfg = wg.SearchConfig{
            .buffer_size = 16 * 1024,
            .max_line_len = win_cap,
            .max_output_bytes = 8 * 1024 * 1024,
        };
        const needle_checks = [_]struct { needle: []const u8, exp: u64, require_nonzero_win: bool }{
            .{ .needle = "LONG_START", .exp = exp_ls, .require_nonzero_win = false },
            .{ .needle = "LONG_MID", .exp = exp_lm, .require_nonzero_win = true },
            .{ .needle = "LONG_END", .exp = exp_le, .require_nonzero_win = true },
        };
        for (needle_checks) |nc| {
            var rdr = std.Io.Reader.fixed(long_lines);
            var rec_w = helpers.EventRecorder.init(gpa);
            defer rec_w.deinit();
            var f_n = try wg.Finder.init(nc.needle, .{});
            const r_w = try wg.searchSource(helpers.EventRecorder, gpa, &rec_w, &rdr, "long_w", &f_n, win_cfg);
            try std.testing.expectEqual(nc.exp, r_w.matches);
            try std.testing.expectEqual(@as(usize, @intCast(nc.exp)), rec_w.match_lines.items.len);
            for (rec_w.match_lines.items, 0..) |ev, idx| {
                const full_len = exp_lens[idx + 1]; // lines 2, 3, 4 are the 64K/256K/512K lines
                try std.testing.expect(ev.truncated);
                try std.testing.expectEqual(full_len, ev.line_len);
                try std.testing.expect(ev.bytes.len <= win_cap);
                try std.testing.expect(ev.window_start + ev.bytes.len <= ev.line_len);
                if (nc.require_nonzero_win) {
                    try std.testing.expect(ev.window_start > 0);
                } else {
                    try std.testing.expectEqual(@as(u64, 0), ev.window_start);
                }
            }
        }
    }

    // 5. BinaryPolicy (.quit, .report with match before vs after NUL -> Outcome.binary_matched, .none)
    const BinCase = struct {
        fixture: []const u8,
        before_needle: []const u8,
        after_needle: []const u8,
    };
    const bin_cases = [_]BinCase{
        .{ .fixture = "binary_early_nul.bin", .before_needle = "EARLY_BEFORE_NUL", .after_needle = "EARLY_AFTER_NUL" },
        .{ .fixture = "binary_late_nul.bin", .before_needle = "LATE_BEFORE_NUL", .after_needle = "LATE_AFTER_NUL" },
        .{ .fixture = "binary_nul_64k_edge.bin", .before_needle = "BEFORE_64K_NUL", .after_needle = "AFTER_64K_NUL" },
    };

    for (bin_cases) |bc| {
        const path = try std.fmt.allocPrint(gpa, "corpus/fixtures/boundaries/{s}", .{bc.fixture});
        defer gpa.free(path);
        const bin = try helpers.readFixture(gpa, io, path);
        defer gpa.free(bin);
        const exp_nul = try ec.getU64(&.{ "boundaries", bc.fixture, "first_nul_offset" });
        const exp_before = try ec.fixtureCount("boundaries", bc.fixture, bc.before_needle);
        const exp_after = try ec.fixtureCount("boundaries", bc.fixture, bc.after_needle);

        var f_before = try wg.Finder.init(bc.before_needle, .{});
        var f_after = try wg.Finder.init(bc.after_needle, .{});
        var f_miss = try wg.Finder.init("NEVER_MATCH_BINARY_ZZZ", .{});

        // 5A. Policy .quit on after-NUL needle -> stops at NUL, 0 matches, outcome == .binary_quit
        {
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &f_after, .{
                .binary = .quit,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.binary_quit, r.outcome);
            try std.testing.expectEqual(@as(?u64, exp_nul), r.binary_offset);
            try std.testing.expectEqual(@as(u64, 0), r.matches);
            try std.testing.expectEqual(wg.BinaryStatus.suppressed, rec.last_end.?.binary_status);
        }

        // 5B. Policy .report with match AFTER NUL -> Outcome.binary_matched, binary_status == .detected, content withheld
        {
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &f_after, .{
                .binary = .report,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.binary_matched, r.outcome);
            try std.testing.expectEqual(@as(?u64, exp_nul), r.binary_offset);
            try std.testing.expectEqual(wg.BinaryStatus.detected, rec.last_end.?.binary_status);
            for (rec.match_lines.items) |ev| {
                // Binary content is withheld: emitted placeholder carries empty bytes/text/spans
                try std.testing.expectEqual(@as(usize, 0), ev.bytes.len);
                try std.testing.expectEqual(@as(usize, 0), ev.text.len);
                try std.testing.expectEqual(@as(usize, 0), ev.spans.len);
                try std.testing.expectEqual(wg.BinaryStatus.detected, ev.binary_status);
            }
        }

        // 5C. Policy .report with match BEFORE NUL -> emits pre-NUL match lines AND detects binary at exp_nul
        {
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &f_before, .{
                .binary = .report,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(@as(?u64, exp_nul), r.binary_offset);
            try std.testing.expectEqual(exp_before, @as(u64, rec.match_lines.items.len));
            try std.testing.expectEqual(wg.BinaryStatus.detected, rec.last_end.?.binary_status);
        }

        // 5D. Policy .report with miss -> complete + binary detected
        {
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &f_miss, .{
                .binary = .report,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r.outcome);
            try std.testing.expectEqual(@as(?u64, exp_nul), r.binary_offset);
            try std.testing.expectEqual(wg.BinaryStatus.detected, rec.last_end.?.binary_status);
        }

        // 5E. Policy .none (-a/--text) -> exact counts for both before and after NUL needles
        {
            const r_b = try expectExactStreamCount(gpa, bin, bc.before_needle, .{ .binary = .none, .buffer_size = 32 * 1024 }, exp_before);
            try std.testing.expectEqual(wg.Outcome.complete, r_b.outcome);
            try std.testing.expectEqual(@as(u64, bin.len), r_b.bytes_read);

            const r_a = try expectExactStreamCount(gpa, bin, bc.after_needle, .{ .binary = .none, .buffer_size = 32 * 1024 }, exp_after);
            try std.testing.expectEqual(wg.Outcome.complete, r_a.outcome);
            try std.testing.expectEqual(@as(u64, bin.len), r_a.bytes_read);
        }
    }
}

// ============================================================================
// Domain 5: All 10 Compression Codecs, Seekable Random Access, All 8 Archives & Security
// ============================================================================

test "Domain 5: All 10 Compression codecs (.none/.auto/.gz/.zst/.xz/.bz2/.lz4/.zlib/.deflate/.brotli)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    const plain = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt");
    defer gpa.free(plain);
    const exp_size = try ec.getU64(&.{ "compressed", "sample.txt", "size_bytes" });
    const exp_lines = try ec.fixtureLineCount("compressed", "sample.txt");
    const exp_alpha = try ec.fixtureCount("compressed", "sample.txt", "COMPRESS_NEEDLE_ALPHA");
    const exp_sherlock = try ec.fixtureCount("compressed", "sample.txt", "Sherlock Holmes");
    const exp_err = try ec.fixtureCount("compressed", "sample.txt", "ERROR [http]");
    try std.testing.expectEqual(exp_size, @as(u64, plain.len));

    // Baseline .none mode against expected_counts.json
    try std.testing.expectEqual(exp_lines, (try expectExactSliceCount(gpa, plain, "", .{ .compression = .none }, exp_lines)).matched_lines);
    _ = try expectExactSliceCount(gpa, plain, "COMPRESS_NEEDLE_ALPHA", .{ .compression = .none }, exp_alpha);
    _ = try expectExactSliceCount(gpa, plain, "Sherlock Holmes", .{ .compression = .none }, exp_sherlock);
    _ = try expectExactSliceCount(gpa, plain, "ERROR [http]", .{ .compression = .none }, exp_err);

    var re_word = try wg.Regex.init(gpa, "[A-Za-z]{5,}", .{});
    defer re_word.deinit();
    const exp_re_matches = try ec.getU64(&.{ "compressed", "sample.txt", "regex_matches", "[A-Za-z]{5,}", "matches" });
    const exp_re_lines = try ec.getU64(&.{ "compressed", "sample.txt", "regex_matches", "[A-Za-z]{5,}", "matched_lines" });
    var s_plain = helpers.CountEventSink{};
    const r_plain = try wg.searchSourceSlice(helpers.CountEventSink, &s_plain, "plain", plain, &re_word, .{});
    try std.testing.expectEqual(exp_re_matches, r_plain.matches);
    try std.testing.expectEqual(exp_re_lines, r_plain.matched_lines);

    const CodecCase = struct {
        path: []const u8,
        mode: wg.Compression,
        auto_detectable: bool,
    };
    const codecs = [_]CodecCase{
        .{ .path = "corpus/fixtures/compressed/sample.txt.gz", .mode = .gzip, .auto_detectable = true },
        .{ .path = "corpus/fixtures/compressed/sample.txt.zst", .mode = .zstd, .auto_detectable = true },
        .{ .path = "corpus/fixtures/compressed/sample.txt.xz", .mode = .xz, .auto_detectable = true },
        .{ .path = "corpus/fixtures/compressed/sample.txt.bz2", .mode = .bzip2, .auto_detectable = true },
        .{ .path = "corpus/fixtures/compressed/sample.txt.lz4", .mode = .lz4, .auto_detectable = true },
        .{ .path = "corpus/fixtures/compressed/sample.txt.zlib", .mode = .zlib, .auto_detectable = false },
        .{ .path = "corpus/fixtures/compressed/sample.txt.deflate", .mode = .deflate, .auto_detectable = false },
        .{ .path = "corpus/fixtures/compressed/sample.txt.br", .mode = .brotli, .auto_detectable = false },
    };

    for (codecs) |c| {
        const comp = try helpers.readFixture(gpa, io, c.path);
        defer gpa.free(comp);

        // 1. Direct decompressSlice byte-for-byte parity with sample.txt
        var dec_bytes: u64 = 0;
        var omap = wg.decompress.OffsetMap{};
        defer omap.deinit(gpa);
        const decompressed = (try wg.decompress.decompressSlice(
            gpa,
            comp,
            c.mode,
            0,
            64 * 1024 * 1024,
            100,
            &dec_bytes,
            &omap,
        )) orelse return error.ExpectedDecompression;
        defer gpa.free(decompressed);
        try std.testing.expectEqualSlices(u8, plain, decompressed);
        try std.testing.expectEqual(exp_size, dec_bytes);

        // 2. Explicit compression mode in both searchSourceSlice and streaming searchSource
        var s_slice = helpers.CountEventSink{};
        const r_slice = try wg.searchSourceSlice(helpers.CountEventSink, &s_slice, c.path, comp, &re_word, .{
            .compression = c.mode,
            .allocator = gpa,
        });
        try std.testing.expectEqual(wg.Outcome.complete, r_slice.outcome);
        try std.testing.expectEqual(r_plain.matched_lines, r_slice.matched_lines);
        try std.testing.expectEqual(r_plain.matches, r_slice.matches);

        var rdr = std.Io.Reader.fixed(comp);
        var s_stream = helpers.CountEventSink{};
        const r_stream = try wg.searchSource(helpers.CountEventSink, gpa, &s_stream, &rdr, c.path, &re_word, .{
            .compression = c.mode,
        });
        try std.testing.expectEqual(wg.Outcome.complete, r_stream.outcome);
        try std.testing.expect(r_stream.soft_error == null);
        try std.testing.expectEqual(r_plain.matched_lines, r_stream.matched_lines);
        try std.testing.expectEqual(r_plain.matches, r_stream.matches);

        // Exact needle check through streaming decompression
        _ = try expectExactStreamCount(gpa, comp, "COMPRESS_NEEDLE_ALPHA", .{ .compression = c.mode }, exp_alpha);

        // 3. Auto-sniffing verification for magic-bearing formats
        if (c.auto_detectable) {
            var rdr_auto = std.Io.Reader.fixed(comp);
            var s_auto = helpers.CountEventSink{};
            const r_auto = try wg.searchSource(helpers.CountEventSink, gpa, &s_auto, &rdr_auto, c.path, &re_word, .{
                .compression = .auto,
            });
            try std.testing.expectEqual(r_plain.matched_lines, r_auto.matched_lines);
            try std.testing.expectEqual(r_plain.matches, r_auto.matches);
        }
    }

    // 4. Multi-member RFC 1952 gzip regression (v0.10.2): sample_multimember.txt.gz (3 members, exact 5 matches)
    {
        const mm_gz = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample_multimember.txt.gz");
        defer gpa.free(mm_gz);
        try std.testing.expectEqual(@as(u64, 5), exp_alpha);

        for ([_]wg.Compression{ .gzip, .auto }) |mode| {
            var dec_bytes: u64 = 0;
            var omap = wg.decompress.OffsetMap{};
            defer omap.deinit(gpa);
            const decompressed = (try wg.decompress.decompressSlice(
                gpa,
                mm_gz,
                mode,
                0,
                64 * 1024 * 1024,
                100,
                &dec_bytes,
                &omap,
            )) orelse return error.ExpectedDecompression;
            defer gpa.free(decompressed);
            try std.testing.expectEqualSlices(u8, plain, decompressed);
            try std.testing.expectEqual(exp_size, dec_bytes);

            _ = try expectExactSliceCount(gpa, mm_gz, "COMPRESS_NEEDLE_ALPHA", .{
                .compression = mode,
                .allocator = gpa,
            }, exp_alpha);
            _ = try expectExactStreamCount(gpa, mm_gz, "COMPRESS_NEEDLE_ALPHA", .{
                .compression = mode,
            }, exp_alpha);

            var s_slice = helpers.CountEventSink{};
            const r_slice = try wg.searchSourceSlice(helpers.CountEventSink, &s_slice, "mm.gz", mm_gz, &re_word, .{
                .compression = mode,
                .allocator = gpa,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r_slice.outcome);
            try std.testing.expectEqual(r_plain.matched_lines, r_slice.matched_lines);
            try std.testing.expectEqual(r_plain.matches, r_slice.matches);

            var rdr = std.Io.Reader.fixed(mm_gz);
            var s_stream = helpers.CountEventSink{};
            const r_stream = try wg.searchSource(helpers.CountEventSink, gpa, &s_stream, &rdr, "mm.gz", &re_word, .{
                .compression = mode,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r_stream.outcome);
            try std.testing.expect(r_stream.soft_error == null);
            try std.testing.expectEqual(r_plain.matched_lines, r_stream.matched_lines);
            try std.testing.expectEqual(r_plain.matches, r_stream.matches);
        }
    }
}

test "Domain 5: GzipIndex serde & corrupt rejection, and ZstdSeekTable range & reverse parity" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    const plain = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt");
    defer gpa.free(plain);
    const exp_alpha = try ec.fixtureCount("compressed", "sample.txt", "COMPRESS_NEEDLE_ALPHA");

    var f_alpha = try wg.Finder.init("COMPRESS_NEEDLE_ALPHA", .{});
    var rec_fwd_ref = helpers.EventRecorder.init(gpa);
    defer rec_fwd_ref.deinit();
    const r_ref = try wg.searchSourceSlice(helpers.EventRecorder, &rec_fwd_ref, "ref", plain, &f_alpha, .{});
    try std.testing.expectEqual(exp_alpha, r_ref.matches);

    // 1. Multi-member .gz + GzipIndex buildFromSlice/buildFromReader + serialize/deserialize + corrupt rejection
    {
        const mm_gz = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample_multimember.txt.gz");
        defer gpa.free(mm_gz);
        const exp_members = try ec.getU64(&.{ "compressed", "sample_multimember.txt.gz", "members" });

        var gidx = try wg.GzipIndex.buildFromSlice(gpa, mm_gz, 0);
        defer gidx.deinit(gpa);
        try std.testing.expect(gidx.checkpoints.len >= exp_members);
        try std.testing.expectEqual(@as(u64, plain.len), gidx.total_uncompressed_size);

        // Also build via buildFromReader
        var mm_rdr = std.Io.Reader.fixed(mm_gz);
        var gidx_rdr = try wg.GzipIndex.buildFromReader(gpa, &mm_rdr, 0);
        defer gidx_rdr.deinit(gpa);
        try std.testing.expectEqual(gidx.total_uncompressed_size, gidx_rdr.total_uncompressed_size);
        try std.testing.expectEqual(gidx.checkpoints.len, gidx_rdr.checkpoints.len);

        // Serialize / deserialize round-trip
        const ser = try gidx.serializeAlloc(gpa);
        defer gpa.free(ser);
        var deser = try wg.GzipIndex.deserialize(gpa, ser);
        defer deser.deinit(gpa);
        try std.testing.expectEqual(gidx.total_uncompressed_size, deser.total_uncompressed_size);
        try std.testing.expectEqual(gidx.checkpoints.len, deser.checkpoints.len);

        // Corrupt GzipIndex deserialization rejections
        try std.testing.expectError(error.CorruptIndex, wg.GzipIndex.deserialize(gpa, ""));
        try std.testing.expectError(error.CorruptIndex, wg.GzipIndex.deserialize(gpa, ser[0 .. ser.len / 2]));
        const bad_magic = try gpa.dupe(u8, ser);
        defer gpa.free(bad_magic);
        bad_magic[0] ^= 0xFF;
        try std.testing.expectError(error.CorruptIndex, wg.GzipIndex.deserialize(gpa, bad_magic));
        const bad_crc = try gpa.dupe(u8, ser);
        defer gpa.free(bad_crc);
        bad_crc[bad_crc.len - 1] ^= 0x01;
        try std.testing.expectError(error.CorruptIndex, wg.GzipIndex.deserialize(gpa, bad_crc));

        // Full read, probeLineAt, searchSourceRange, and searchSourceReverseAt using deserialized index
        const mm_gz_ro: []const u8 = mm_gz;
        const ra_comp = wg.RandomAccess.fromSlice(&mm_gz_ro);
        const idx_reader = wg.IndexedGzipReader.init(gpa, ra_comp, &deser);
        const ra_uncomp = idx_reader.randomAccess();

        const full_mm = try gpa.alloc(u8, plain.len);
        defer gpa.free(full_mm);
        try std.testing.expectEqual(plain.len, try ra_uncomp.readAtFull(0, full_mm));
        try std.testing.expectEqualSlices(u8, plain, full_mm);

        for ([_]u64{ 0, plain.len / 3, plain.len / 2, (plain.len * 5) / 6, plain.len - 1 }) |off| {
            var lp_gz = (try wg.probeLineAt(gpa, ra_uncomp, off, .{})) orelse return error.ExpectedProbe;
            defer lp_gz.deinit(gpa);
            const lp_ref = wg.probeLineSlice(plain, off, .{}) orelse return error.ExpectedProbe;
            try std.testing.expectEqual(lp_ref.start_offset, lp_gz.start_offset);
            try std.testing.expectEqual(lp_ref.end_offset, lp_gz.end_offset);
            try std.testing.expectEqualStrings(lp_ref.bytes, lp_gz.bytes);
        }

        var rec_ra = helpers.EventRecorder.init(gpa);
        defer rec_ra.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_ra, ra_uncomp, .{ .start = 0, .end = null }, "mm_idx", &f_alpha, .{});
        try helpers.EventRecorder.expectEqualMatches(&rec_fwd_ref, &rec_ra);

        var rec_rev = helpers.EventRecorder.init(gpa);
        defer rec_rev.deinit();
        _ = try wg.searchSourceReverseAt(helpers.EventRecorder, gpa, &rec_rev, ra_uncomp, "mm_rev", &f_alpha, .{});
        try helpers.EventRecorder.expectEqualReverseMatches(&rec_fwd_ref, &rec_rev);
    }

    // 2. Fixture Seekable Zstd (`sample_seekable.txt.zst`, 4 frames): parseFromSlice, parseFromRandomAccess,
    //    serialize/corrupt, probeLineAt, searchSourceRange (full + partial), and searchSourceReverseAt
    {
        const sz_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample_seekable.txt.zst");
        defer gpa.free(sz_bytes);
        const exp_frames = try ec.getU64(&.{ "compressed", "sample_seekable.txt.zst", "frames" });

        var tbl = try wg.ZstdSeekTable.parseFromSlice(gpa, sz_bytes);
        defer tbl.deinit(gpa);
        try std.testing.expectEqual(@as(usize, @intCast(exp_frames)), tbl.entries.len);
        try std.testing.expectEqual(@as(u64, plain.len), tbl.total_uncompressed_size);

        const sz_ro: []const u8 = sz_bytes;
        const ra_comp = wg.RandomAccess.fromSlice(&sz_ro);
        var tbl_ra = try wg.ZstdSeekTable.parseFromRandomAccess(gpa, ra_comp);
        defer tbl_ra.deinit(gpa);
        try std.testing.expectEqual(tbl.entries.len, tbl_ra.entries.len);
        try std.testing.expectEqual(tbl.total_uncompressed_size, tbl_ra.total_uncompressed_size);

        // Serialize + re-parse seek table & corrupt rejection
        const st_ser = try tbl.serializeAlloc(gpa);
        defer gpa.free(st_ser);
        var st_deser = try wg.ZstdSeekTable.parseFromSlice(gpa, st_ser);
        defer st_deser.deinit(gpa);
        try std.testing.expectEqual(tbl.entries.len, st_deser.entries.len);
        try std.testing.expectError(error.CorruptSeekTable, wg.ZstdSeekTable.parseFromSlice(gpa, "not a seek table"));

        const sz_reader = wg.SeekableZstdReader.init(gpa, ra_comp, &tbl);
        const ra_sz = sz_reader.randomAccess();

        const full_sz = try gpa.alloc(u8, plain.len);
        defer gpa.free(full_sz);
        try std.testing.expectEqual(plain.len, try ra_sz.readAtFull(0, full_sz));
        try std.testing.expectEqualSlices(u8, plain, full_sz);

        // Probe inside each of the 4 frames
        for (tbl.entries) |ent| {
            const probe_off = ent.uncomp_offset + ent.uncompressed_size / 2;
            var lp_sz = (try wg.probeLineAt(gpa, ra_sz, probe_off, .{})) orelse return error.ExpectedProbe;
            defer lp_sz.deinit(gpa);
            const lp_ref = wg.probeLineSlice(plain, probe_off, .{}) orelse return error.ExpectedProbe;
            try std.testing.expectEqualStrings(lp_ref.bytes, lp_sz.bytes);
        }

        // searchSourceRange full parity
        var rec_sz_full = helpers.EventRecorder.init(gpa);
        defer rec_sz_full.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_sz_full, ra_sz, .{ .start = 0, .end = null }, "sz", &f_alpha, .{});
        try helpers.EventRecorder.expectEqualMatches(&rec_fwd_ref, &rec_sz_full);

        // searchSourceRange partial mid-file slice parity vs plain slice range
        const sub_range = wg.ByteRange{ .start = plain.len / 4, .end = (plain.len * 3) / 4 };
        const plain_ro: []const u8 = plain;
        const ra_plain = wg.RandomAccess.fromSlice(&plain_ro);
        var rec_sub_ref = helpers.EventRecorder.init(gpa);
        defer rec_sub_ref.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_sub_ref, ra_plain, sub_range, "sub", &f_alpha, .{
            .range_align_lines = true,
        });
        var rec_sub_sz = helpers.EventRecorder.init(gpa);
        defer rec_sub_sz.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_sub_sz, ra_sz, sub_range, "sub", &f_alpha, .{
            .range_align_lines = true,
        });
        try helpers.EventRecorder.expectEqualMatches(&rec_sub_ref, &rec_sub_sz);

        // searchSourceReverseAt exact reverse parity
        var rec_sz_rev = helpers.EventRecorder.init(gpa);
        defer rec_sz_rev.deinit();
        _ = try wg.searchSourceReverseAt(helpers.EventRecorder, gpa, &rec_sz_rev, ra_sz, "sz_rev", &f_alpha, .{});
        try helpers.EventRecorder.expectEqualReverseMatches(&rec_fwd_ref, &rec_sz_rev);
    }
}

test "Domain 5: All 8 ArchiveFormats, searchArchive, searchTarStream, ArchiveTree, entry_filter, ArchiveLimit & nested_depth3" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    const exp_entries = try ec.getU64(&.{ "compressed", "archive_entries" });
    const exp_needles = try ec.getU64(&.{ "compressed", "archive_needle_count" });
    const exp_long_len = try ec.getU64(&.{ "compressed", "archive_long_path_len" });

    var f_arch = try wg.Finder.init("ARCHIVE_NEEDLE_HIT", .{});
    var re_word = try wg.Regex.init(gpa, "[A-Za-z]{5,}", .{});
    defer re_word.deinit();
    const exp_tar_re_matches = try ec.getU64(&.{ "compressed", "archive.tar", "regex_matches", "[A-Za-z]{5,}", "matches" });
    const exp_tar_re_lines = try ec.getU64(&.{ "compressed", "archive.tar", "regex_matches", "[A-Za-z]{5,}", "matched_lines" });
    const exp_pax_re_matches = try ec.getU64(&.{ "compressed", "archive_pax.tar", "regex_matches", "[A-Za-z]{5,}", "matches" });
    const exp_pax_re_lines = try ec.getU64(&.{ "compressed", "archive_pax.tar", "regex_matches", "[A-Za-z]{5,}", "matched_lines" });

    // Reference .tar archive (includes >110B GNU @LongLink path)
    const tar_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/archive.tar");
    defer gpa.free(tar_bytes);

    var rec_tar = helpers.EventRecorder.init(gpa);
    defer rec_tar.deinit();
    const sum_tar = try wg.searchArchiveSlice(helpers.EventRecorder, gpa, io, &rec_tar, tar_bytes, &f_arch, .{});
    try std.testing.expectEqual(exp_entries, sum_tar.searches);
    try std.testing.expectEqual(exp_needles, sum_tar.matches);

    var max_path_len: usize = 0;
    for (rec_tar.match_lines.items) |ev| {
        if (ev.source_id.len > max_path_len) max_path_len = ev.source_id.len;
    }
    try std.testing.expectEqual(@as(usize, @intCast(exp_long_len)), max_path_len);

    var s_ref_w = helpers.CountEventSink{};
    const sum_ref_w = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_ref_w, tar_bytes, &re_word, .{});
    try std.testing.expectEqual(exp_tar_re_matches, sum_ref_w.matches);
    try std.testing.expectEqual(exp_tar_re_lines, sum_ref_w.matched_lines);

    // All 8 ArchiveFormats (.tar, archive_pax.tar, .tar.gz, .tar.zst, .tar.xz, .tar.bz2, .tar.lz4, .zip)
    const ArchCase = struct {
        path: []const u8,
        format: wg.ArchiveFormat,
        is_tar: bool,
    };
    const archives = [_]ArchCase{
        .{ .path = "corpus/fixtures/compressed/archive.tar", .format = .tar, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive_pax.tar", .format = .tar, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive.tar.gz", .format = .tar_gz, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive.tar.zst", .format = .tar_zst, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive.tar.xz", .format = .tar_xz, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive.tar.bz2", .format = .tar_bz2, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive.tar.lz4", .format = .tar_lz4, .is_tar = true },
        .{ .path = "corpus/fixtures/compressed/archive.zip", .format = .zip, .is_tar = false },
    };

    for (archives) |ac| {
        const bytes = try helpers.readFixture(gpa, io, ac.path);
        defer gpa.free(bytes);

        // 1. searchArchiveSlice (auto AND explicit format)
        var s_auto = helpers.CountEventSink{};
        const sum_auto = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_auto, bytes, &f_arch, .{});
        try std.testing.expectEqual(exp_entries, sum_auto.searches);
        try std.testing.expectEqual(exp_needles, sum_auto.matches);

        var s_exp = helpers.CountEventSink{};
        const sum_exp = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_exp, bytes, &f_arch, .{
            .archive = .{ .format = ac.format },
        });
        try std.testing.expectEqual(exp_needles, sum_exp.matches);

        // Exact ground-truth regex word-count parity across ALL 8 archive formats including archive_pax.tar
        const want_w_matches = if (std.mem.endsWith(u8, ac.path, "archive_pax.tar")) exp_pax_re_matches else exp_tar_re_matches;
        const want_w_lines = if (std.mem.endsWith(u8, ac.path, "archive_pax.tar")) exp_pax_re_lines else exp_tar_re_lines;
        var s_w = helpers.CountEventSink{};
        const sum_w = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_w, bytes, &re_word, .{});
        try std.testing.expectEqual(want_w_matches, sum_w.matches);
        try std.testing.expectEqual(want_w_lines, sum_w.matched_lines);

        // 2. searchArchive from *std.Io.Reader
        var rdr_a = std.Io.Reader.fixed(bytes);
        var s_ra = helpers.CountEventSink{};
        const sum_ra = try wg.searchArchive(helpers.CountEventSink, gpa, io, &s_ra, &rdr_a, &f_arch, .{});
        try std.testing.expectEqual(exp_entries, sum_ra.searches);
        try std.testing.expectEqual(exp_needles, sum_ra.matches);

        // 3. Constant-memory streaming searchTarStream on TAR variants; UnsupportedFormat on .zip
        var rdr_ts = std.Io.Reader.fixed(bytes);
        var s_ts = helpers.CountEventSink{};
        if (ac.is_tar) {
            const sum_ts = try wg.searchTarStream(helpers.CountEventSink, gpa, io, &s_ts, &rdr_ts, &f_arch, .{});
            try std.testing.expectEqual(exp_entries, sum_ts.searches);
            try std.testing.expectEqual(exp_needles, sum_ts.matches);
        } else {
            try std.testing.expectError(
                error.UnsupportedFormat,
                wg.searchTarStream(helpers.CountEventSink, gpa, io, &s_ts, &rdr_ts, &f_arch, .{}),
            );
        }
    }

    // Direct ArchiveTree.initFromSlice & ArchiveTree.initFromReader + searchTree
    {
        const zip_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/archive.zip");
        defer gpa.free(zip_bytes);

        var tree1 = try wg.ArchiveTree.initFromSlice(gpa, zip_bytes, .{});
        defer tree1.deinit();
        var s1 = helpers.CountEventSink{};
        const sum1 = try wg.searchTree(helpers.CountEventSink, gpa, io, &s1, tree1.source(), "", &f_arch, .{});
        try std.testing.expectEqual(exp_entries, sum1.searches);
        try std.testing.expectEqual(exp_needles, sum1.matches);

        var rdr_z = std.Io.Reader.fixed(zip_bytes);
        var tree2 = try wg.ArchiveTree.initFromReader(gpa, &rdr_z, .{});
        defer tree2.deinit();
        var s2 = helpers.CountEventSink{};
        const sum2 = try wg.searchTree(helpers.CountEventSink, gpa, io, &s2, tree2.source(), "", &f_arch, .{});
        try std.testing.expectEqual(exp_needles, sum2.matches);
    }

    // ArchiveOptions.entry_filter pre-decompression skip (keep only the longlink entry)
    {
        const FilterCtx = struct {
            seen: usize = 0,
            kept: usize = 0,
            fn allow(raw: ?*anyopaque, meta: wg.ArchiveEntryMeta) bool {
                const self: *@This() = @ptrCast(@alignCast(raw.?));
                self.seen += 1;
                if (meta.kind == .file and meta.path.len > 100) {
                    self.kept += 1;
                    return true;
                }
                return false;
            }
        };
        var fctx = FilterCtx{};
        var rec_filt = helpers.EventRecorder.init(gpa);
        defer rec_filt.deinit();
        const sum_f = try wg.searchArchiveSlice(helpers.EventRecorder, gpa, io, &rec_filt, tar_bytes, &f_arch, .{
            .archive = .{
                .entry_filter = FilterCtx.allow,
                .entry_filter_ctx = &fctx,
            },
        });
        try std.testing.expect(fctx.seen >= 3);
        try std.testing.expectEqual(@as(usize, 1), fctx.kept);
        try std.testing.expectEqual(@as(u64, 1), sum_f.searches);
        try std.testing.expectEqual(@as(u64, 1), sum_f.matches);
        try std.testing.expect(rec_filt.match_lines.items[0].source_id.len > 100);
    }

    // ArchiveLimit enforcement: max_entries on many_entries.tar (250 entries), max_entry_bytes, max_total_bytes
    {
        const many = try helpers.readFixture(gpa, io, "corpus/fixtures/security/many_entries.tar");
        defer gpa.free(many);
        const exp_many_entries = try ec.getU64(&.{ "security", "many_entries.tar", "entry_count" });
        const exp_many_hits = try ec.fixtureCount("security", "many_entries.tar", "MANY_ENTRY_NEEDLE");

        var f_many = try wg.Finder.init("MANY_ENTRY_NEEDLE", .{});
        var s_ok = helpers.CountEventSink{};
        const sum_ok = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_ok, many, &f_many, .{});
        try std.testing.expectEqual(exp_many_entries, sum_ok.searches);
        try std.testing.expectEqual(exp_many_hits, sum_ok.matches);

        var s_lim = helpers.CountEventSink{};
        try std.testing.expectError(
            error.ArchiveLimit,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_lim, many, &f_many, .{
                .archive = .{ .max_entries = 10 },
            }),
        );
        try std.testing.expectError(
            error.ArchiveLimit,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_lim, tar_bytes, &f_arch, .{
                .archive = .{ .max_entry_bytes = 8 },
            }),
        );
        try std.testing.expectError(
            error.ArchiveLimit,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_lim, tar_bytes, &f_arch, .{
                .archive = .{ .max_total_bytes = 16 },
            }),
        );
    }

    // Nested archives: nested.zip (depth 0 vs 2) and nested_depth3.zip (depth 0, 1, 2, 3)
    {
        const nested_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/nested.zip");
        defer gpa.free(nested_bytes);
        var s_d0 = helpers.CountEventSink{};
        const sum_d0 = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_d0, nested_bytes, &re_word, .{
            .archive = .{ .max_archive_depth = 0 },
        });
        var s_d2 = helpers.CountEventSink{};
        const sum_d2 = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_d2, nested_bytes, &re_word, .{
            .archive = .{ .max_archive_depth = 2 },
        });
        try std.testing.expect(sum_d2.matches > sum_d0.matches);

        const nested3 = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/nested_depth3.zip");
        defer gpa.free(nested3);
        const exp_d1 = try ec.fixtureCount("compressed", "nested_depth3.zip", "DEPTH1_NEEDLE");
        const exp_d2 = try ec.fixtureCount("compressed", "nested_depth3.zip", "DEPTH2_NEEDLE");
        const exp_d3 = try ec.fixtureCount("compressed", "nested_depth3.zip", "DEPTH3_NEEDLE");

        var f_d1 = try wg.Finder.init("DEPTH1_NEEDLE", .{});
        var f_d2 = try wg.Finder.init("DEPTH2_NEEDLE", .{});
        var f_d3 = try wg.Finder.init("DEPTH3_NEEDLE", .{});

        // At depth 0: only outer entry visible -> DEPTH1 found, DEPTH2/DEPTH3 not unpacked
        var sd = helpers.CountEventSink{};
        try std.testing.expectEqual(exp_d1, (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d1, .{ .archive = .{ .max_archive_depth = 0 } })).matches);
        try std.testing.expectEqual(@as(u64, 0), (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d2, .{ .archive = .{ .max_archive_depth = 0 } })).matches);
        try std.testing.expectEqual(@as(u64, 0), (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d3, .{ .archive = .{ .max_archive_depth = 0 } })).matches);

        // At depth 1: DEPTH1 + DEPTH2 visible, DEPTH3 still nested
        try std.testing.expectEqual(exp_d2, (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d2, .{ .archive = .{ .max_archive_depth = 1 } })).matches);
        try std.testing.expectEqual(@as(u64, 0), (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d3, .{ .archive = .{ .max_archive_depth = 1 } })).matches);

        // At depth 3: all 3 levels unpacked and matched exactly
        try std.testing.expectEqual(exp_d1, (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d1, .{ .archive = .{ .max_archive_depth = 3 } })).matches);
        try std.testing.expectEqual(exp_d2, (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d2, .{ .archive = .{ .max_archive_depth = 3 } })).matches);
        try std.testing.expectEqual(exp_d3, (try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &sd, nested3, &f_d3, .{ .archive = .{ .max_archive_depth = 3 } })).matches);
    }
}

test "Domain 5: Security — Isolated Zip-Bomb Ratio vs Byte Cap, Zip-Slips, Encrypted ZIP & All Corrupt Streams/Archives" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var f = try wg.Finder.init("NEEDLE", .{});

    // Moderate-ratio valid RFC 1952 gzip payload: 45 B compressed -> 1,016 B uncompressed (22.58x ratio)
    // Content: ('A' * 1000) + "\nRATIO_PROBE_OK\n"
    const moderate_ratio_gz = [_]u8{
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x73, 0x74, 0x1c, 0x05, 0xa3,
        0x60, 0x14, 0x0c, 0x77, 0xc0, 0x15, 0xe4, 0x18, 0xe2, 0xe9, 0x1f, 0x1f, 0x10, 0xe4, 0xef,
        0xe4, 0x1a, 0xef, 0xef, 0xcd, 0x05, 0x00, 0x59, 0xfa, 0x43, 0xc4, 0xf8, 0x03, 0x00, 0x00,
    };

    const stream_bombs = [_]struct { path: []const u8, mode: wg.Compression }{
        .{ .path = "corpus/fixtures/security/zip_bomb.gz", .mode = .gzip },
        .{ .path = "corpus/fixtures/security/zip_bomb.zst", .mode = .zstd },
    };

    // 1A. ISOLATED `max_compression_ratio` enforcement (`max_decompressed_bytes = 64 MiB` >> 10 MiB bomb)
    {
        for (stream_bombs) |sb| {
            const bomb = try helpers.readFixture(gpa, io, sb.path);
            defer gpa.free(bomb);

            var rdr = std.Io.Reader.fixed(bomb);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, sb.path, &f, .{
                .compression = .auto,
                .max_compression_ratio = 50,
                .max_decompressed_bytes = 64 * 1024 * 1024,
            });
            try std.testing.expectEqual(wg.LimitHit.decompressed_bytes, r.limit_hit);
            try std.testing.expect(r.partial);

            var dec_bytes: u64 = 0;
            var omap = wg.decompress.OffsetMap{};
            defer omap.deinit(gpa);
            try std.testing.expectError(
                error.DecompressLimit,
                wg.decompress.decompressSlice(gpa, bomb, sb.mode, 0, 64 * 1024 * 1024, 50, &dec_bytes, &omap),
            );
        }

        // Archive isolated ratio check (`max_total_bytes` & `max_entry_bytes` set well above 10 MiB)
        const bomb_zip = try helpers.readFixture(gpa, io, "corpus/fixtures/security/zip_bomb.zip");
        defer gpa.free(bomb_zip);
        var s = helpers.CountEventSink{};
        try std.testing.expectError(
            error.ArchiveLimit,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s, bomb_zip, &f, .{
                .archive = .{
                    .max_compression_ratio = 50,
                    .max_entry_bytes = 64 * 1024 * 1024,
                    .max_total_bytes = 64 * 1024 * 1024,
                },
            }),
        );

        // Positive/negative ratio threshold check on valid 22.58x moderate-ratio gzip:
        // ratio = 5 MUST trip even with 64 MiB byte cap; raising ratio = 50 MUST succeed & find needle.
        var f_ratio = try wg.Finder.init("RATIO_PROBE_OK", .{});
        {
            var rdr_trip = std.Io.Reader.fixed(&moderate_ratio_gz);
            var rec_trip = helpers.EventRecorder.init(gpa);
            defer rec_trip.deinit();
            const r_trip = try wg.searchSource(helpers.EventRecorder, gpa, &rec_trip, &rdr_trip, "mod.gz", &f_ratio, .{
                .compression = .gzip,
                .max_compression_ratio = 5,
                .max_decompressed_bytes = 64 * 1024 * 1024,
            });
            try std.testing.expectEqual(wg.LimitHit.decompressed_bytes, r_trip.limit_hit);
            try std.testing.expect(r_trip.partial);

            var dec_bytes: u64 = 0;
            var omap = wg.decompress.OffsetMap{};
            defer omap.deinit(gpa);
            try std.testing.expectError(
                error.DecompressLimit,
                wg.decompress.decompressSlice(gpa, &moderate_ratio_gz, .gzip, 0, 64 * 1024 * 1024, 5, &dec_bytes, &omap),
            );
        }
        {
            var rdr_ok = std.Io.Reader.fixed(&moderate_ratio_gz);
            var rec_ok = helpers.EventRecorder.init(gpa);
            defer rec_ok.deinit();
            const r_ok = try wg.searchSource(helpers.EventRecorder, gpa, &rec_ok, &rdr_ok, "mod.gz", &f_ratio, .{
                .compression = .gzip,
                .max_compression_ratio = 50,
                .max_decompressed_bytes = 64 * 1024 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r_ok.outcome);
            try std.testing.expectEqual(wg.LimitHit.none, r_ok.limit_hit);
            try std.testing.expectEqual(@as(u64, 1), r_ok.matches);

            var dec_bytes: u64 = 0;
            var omap = wg.decompress.OffsetMap{};
            defer omap.deinit(gpa);
            const plain_mod = (try wg.decompress.decompressSlice(
                gpa,
                &moderate_ratio_gz,
                .gzip,
                0,
                64 * 1024 * 1024,
                50,
                &dec_bytes,
                &omap,
            )) orelse return error.ExpectedDecompression;
            defer gpa.free(plain_mod);
            try std.testing.expectEqual(@as(u64, 1016), dec_bytes);
            try std.testing.expect(std.mem.endsWith(u8, plain_mod, "\nRATIO_PROBE_OK\n"));
        }
    }

    // 1B. ISOLATED `max_decompressed_bytes` enforcement (`max_compression_ratio = maxInt(u64)` disabled)
    {
        for (stream_bombs) |sb| {
            const bomb = try helpers.readFixture(gpa, io, sb.path);
            defer gpa.free(bomb);

            var rdr = std.Io.Reader.fixed(bomb);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, sb.path, &f, .{
                .compression = .auto,
                .max_compression_ratio = std.math.maxInt(u64),
                .max_decompressed_bytes = 256 * 1024,
            });
            try std.testing.expectEqual(wg.LimitHit.decompressed_bytes, r.limit_hit);
            try std.testing.expect(r.partial);

            var dec_bytes: u64 = 0;
            var omap = wg.decompress.OffsetMap{};
            defer omap.deinit(gpa);
            try std.testing.expectError(
                error.DecompressLimit,
                wg.decompress.decompressSlice(gpa, bomb, sb.mode, 0, 256 * 1024, std.math.maxInt(u64), &dec_bytes, &omap),
            );
        }

        // Archive isolated byte-cap check (ratio disabled via maxInt(u64))
        const bomb_zip = try helpers.readFixture(gpa, io, "corpus/fixtures/security/zip_bomb.zip");
        defer gpa.free(bomb_zip);
        var s = helpers.CountEventSink{};
        try std.testing.expectError(
            error.ArchiveLimit,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s, bomb_zip, &f, .{
                .archive = .{
                    .max_compression_ratio = std.math.maxInt(u64),
                    .max_total_bytes = 256 * 1024,
                },
            }),
        );

        // Byte cap threshold on 1,016 B valid gzip with ratio disabled: 512 B trips, 4096 B succeeds
        var f_ratio = try wg.Finder.init("RATIO_PROBE_OK", .{});
        {
            var rdr_cap = std.Io.Reader.fixed(&moderate_ratio_gz);
            var s_cap = helpers.CountEventSink{};
            const r_cap = try wg.searchSource(helpers.CountEventSink, gpa, &s_cap, &rdr_cap, "cap.gz", &f_ratio, .{
                .compression = .gzip,
                .max_compression_ratio = std.math.maxInt(u64),
                .max_decompressed_bytes = 512,
            });
            try std.testing.expectEqual(wg.LimitHit.decompressed_bytes, r_cap.limit_hit);
            try std.testing.expect(r_cap.partial);
        }
        {
            var rdr_pass = std.Io.Reader.fixed(&moderate_ratio_gz);
            var s_pass = helpers.CountEventSink{};
            const r_pass = try wg.searchSource(helpers.CountEventSink, gpa, &s_pass, &rdr_pass, "cap.gz", &f_ratio, .{
                .compression = .gzip,
                .max_compression_ratio = std.math.maxInt(u64),
                .max_decompressed_bytes = 4096,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r_pass.outcome);
            try std.testing.expectEqual(@as(u64, 1), r_pass.matches);
        }
    }

    // 2. Zip-Slips (zip_slip.tar, zip_slip.zip, zip_slip_hardlink.tar): MUST reject with error.PathTraversal
    for ([_][]const u8{
        "corpus/fixtures/security/zip_slip.tar",
        "corpus/fixtures/security/zip_slip_hardlink.tar",
    }) |tpath| {
        const slip_tar = try helpers.readFixture(gpa, io, tpath);
        defer gpa.free(slip_tar);
        var s1 = helpers.CountEventSink{};
        try std.testing.expectError(
            error.PathTraversal,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s1, slip_tar, &f, .{}),
        );
        var rdr = std.Io.Reader.fixed(slip_tar);
        var s2 = helpers.CountEventSink{};
        try std.testing.expectError(
            error.PathTraversal,
            wg.searchTarStream(helpers.CountEventSink, gpa, io, &s2, &rdr, &f, .{}),
        );
    }
    {
        const slip_zip = try helpers.readFixture(gpa, io, "corpus/fixtures/security/zip_slip.zip");
        defer gpa.free(slip_zip);
        var s3 = helpers.CountEventSink{};
        try std.testing.expectError(
            error.PathTraversal,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s3, slip_zip, &f, .{}),
        );
    }

    // 3. Encrypted ZIP fixture (`encrypted_entry.zip`): MUST reject with distinct error.UnsupportedFormat
    {
        const enc_zip = try helpers.readFixture(gpa, io, "corpus/fixtures/security/encrypted_entry.zip");
        defer gpa.free(enc_zip);
        try std.testing.expectError(
            error.UnsupportedFormat,
            wg.ArchiveTree.initFromSlice(gpa, enc_zip, .{}),
        );
        var s_enc = helpers.CountEventSink{};
        try std.testing.expectError(
            error.UnsupportedFormat,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s_enc, enc_zip, &f, .{}),
        );
        var rdr_enc = std.Io.Reader.fixed(enc_zip);
        try std.testing.expectError(
            error.UnsupportedFormat,
            wg.searchArchive(helpers.CountEventSink, gpa, io, &s_enc, &rdr_enc, &f, .{}),
        );
    }

    // 4. Corrupt truncated compressed streams (.gz, .zst, .xz, .bz2, .lz4, .br, .zlib):
    //    soft_error == .read_failed, decompressSlice -> error.CorruptStream
    const CorruptStreamCase = struct { path: []const u8, mode: wg.Compression };
    for ([_]CorruptStreamCase{
        .{ .path = "corpus/fixtures/security/corrupt_truncated.gz", .mode = .auto },
        .{ .path = "corpus/fixtures/security/corrupt_truncated.zst", .mode = .auto },
        .{ .path = "corpus/fixtures/security/corrupt_truncated.xz", .mode = .auto },
        .{ .path = "corpus/fixtures/security/corrupt_truncated.bz2", .mode = .auto },
        .{ .path = "corpus/fixtures/security/corrupt_truncated.lz4", .mode = .auto },
        .{ .path = "corpus/fixtures/security/corrupt_truncated.br", .mode = .brotli },
        .{ .path = "corpus/fixtures/security/corrupt_truncated.zlib", .mode = .zlib },
    }) |cc| {
        const corrupt = try helpers.readFixture(gpa, io, cc.path);
        defer gpa.free(corrupt);

        var rdr = std.Io.Reader.fixed(corrupt);
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, cc.path, &f, .{
            .compression = cc.mode,
        });
        try std.testing.expectEqual(@as(?wg.SoftError, .read_failed), r.soft_error);
        try std.testing.expectEqual(@as(u64, 1), rec.end_count);

        var dec_bytes: u64 = 0;
        var omap = wg.decompress.OffsetMap{};
        defer omap.deinit(gpa);
        try std.testing.expectError(
            error.CorruptStream,
            wg.decompress.decompressSlice(gpa, corrupt, cc.mode, 0, 1024 * 1024, 100, &dec_bytes, &omap),
        );
    }

    // 5. Corrupt truncated archives (.tar, .zip): error.CorruptArchive without panic or leak
    for ([_][]const u8{
        "corpus/fixtures/security/corrupt_truncated.tar",
        "corpus/fixtures/security/corrupt_truncated.zip",
    }) |apath| {
        const corrupt_arch = try helpers.readFixture(gpa, io, apath);
        defer gpa.free(corrupt_arch);
        var s = helpers.CountEventSink{};
        try std.testing.expectError(
            error.CorruptArchive,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s, corrupt_arch, &f, .{}),
        );
    }
}
