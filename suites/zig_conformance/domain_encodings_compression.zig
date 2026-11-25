//! Conformance Tests: Domain 4 (Encodings, Line Boundaries, Long Lines, Binary NUL)
//! and Domain 5 (Compression Codecs, Multi-Member/Seekable, Archives, Zip-Bomb, Zip-Slip, Corrupt Streams).

const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

test "Domain 4: UTF-8, GBK, UTF-16LE/BE BOM, Latin-1 encoding parity and malformed UTF-8 resilience" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const gbk_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/gbk_sample.txt");
    defer gpa.free(gbk_bytes);
    const u16le_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf16le_bom.txt");
    defer gpa.free(u16le_bytes);
    const u16be_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf16be_bom.txt");
    defer gpa.free(u16be_bytes);
    const latin1_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/latin1_sample.txt");
    defer gpa.free(latin1_bytes);
    const malformed_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/malformed_utf8.bin");
    defer gpa.free(malformed_bytes);

    // Verify BOM presence on UTF-16LE (FF FE) and UTF-16BE (FE FF)
    try std.testing.expect(u16le_bytes.len >= 2 and u16le_bytes[0] == 0xFF and u16le_bytes[1] == 0xFE);
    try std.testing.expect(u16be_bytes.len >= 2 and u16be_bytes[0] == 0xFE and u16be_bytes[1] == 0xFF);

    // Search GBK (explicit + HTTP Content-Type charset hint), UTF-16LE (BOM auto), UTF-16BE (BOM auto)
    var re_han = try wg.Regex.init(gpa, "\\p{Han}+", .{});
    defer re_han.deinit();
    var re_word = try wg.Regex.init(gpa, "[A-Za-z]{3,}", .{});
    defer re_word.deinit();

    var s_gbk_han = helpers.CountEventSink{};
    const r_gbk_han = try wg.searchSourceSlice(helpers.CountEventSink, &s_gbk_han, "gbk", gbk_bytes, &re_han, .{
        .encoding = .gbk,
        .allocator = gpa,
    });
    var s_gbk_hdr = helpers.CountEventSink{};
    const r_gbk_hdr = try wg.searchSourceSlice(helpers.CountEventSink, &s_gbk_hdr, "gbk_hdr", gbk_bytes, &re_han, .{
        .encoding = .auto,
        .charset = "text/plain; charset=gbk",
        .allocator = gpa,
    });
    var s_u16le_han = helpers.CountEventSink{};
    const r_u16le_han = try wg.searchSourceSlice(helpers.CountEventSink, &s_u16le_han, "u16le", u16le_bytes, &re_han, .{
        .encoding = .auto,
        .allocator = gpa,
    });
    var s_u16be_han = helpers.CountEventSink{};
    const r_u16be_han = try wg.searchSourceSlice(helpers.CountEventSink, &s_u16be_han, "u16be", u16be_bytes, &re_han, .{
        .encoding = .auto,
        .allocator = gpa,
    });

    // Cross-encoding parity: GBK, GBK via HTTP charset header, UTF-16LE BOM, and UTF-16BE BOM must match identically!
    try std.testing.expect(r_gbk_han.matches > 0);
    try std.testing.expectEqual(r_gbk_han.matches, r_gbk_hdr.matches);
    try std.testing.expectEqual(r_gbk_han.matches, r_u16le_han.matches);
    try std.testing.expectEqual(r_gbk_han.matches, r_u16be_han.matches);
    try std.testing.expectEqual(r_gbk_han.matched_lines, r_u16le_han.matched_lines);
    try std.testing.expectEqual(r_gbk_han.matched_lines, r_u16be_han.matched_lines);

    // ASCII word parity across GBK / UTF-16LE / UTF-16BE
    var s_gbk_w = helpers.CountEventSink{};
    var s_u16le_w = helpers.CountEventSink{};
    var s_u16be_w = helpers.CountEventSink{};
    const r_gbk_w = try wg.searchSourceSlice(helpers.CountEventSink, &s_gbk_w, "gbk", gbk_bytes, &re_word, .{
        .encoding = .gbk,
        .allocator = gpa,
    });
    const r_u16le_w = try wg.searchSourceSlice(helpers.CountEventSink, &s_u16le_w, "u16le", u16le_bytes, &re_word, .{
        .encoding = .auto,
        .allocator = gpa,
    });
    const r_u16be_w = try wg.searchSourceSlice(helpers.CountEventSink, &s_u16be_w, "u16be", u16be_bytes, &re_word, .{
        .encoding = .auto,
        .allocator = gpa,
    });
    try std.testing.expect(r_gbk_w.matches > 0);
    try std.testing.expectEqual(r_gbk_w.matches, r_u16le_w.matches);
    try std.testing.expectEqual(r_gbk_w.matches, r_u16be_w.matches);

    // Latin-1 transcoding produces valid UTF-8 accented characters
    var rec_lat = helpers.EventRecorder.init(gpa);
    defer rec_lat.deinit();
    var f_any = try wg.Finder.init("", .{});
    const r_lat = try wg.searchSourceSlice(helpers.EventRecorder, &rec_lat, "lat1", latin1_bytes, &f_any, .{
        .encoding = .latin1,
        .allocator = gpa,
    });
    try std.testing.expect(r_lat.matched_lines > 0);
    for (rec_lat.match_lines.items) |ev| {
        try std.testing.expect(std.unicode.utf8ValidateSlice(ev.bytes));
    }

    // Optional Tier 1 standard multilingual corpus parity (UTF-8 == GBK == UTF-16LE)
    if (try helpers.readOptionalFile(gpa, io, "corpus/generated/standard/multilingual_utf8.txt")) |m_u8| {
        defer gpa.free(m_u8);
        if (try helpers.readOptionalFile(gpa, io, "corpus/generated/standard/multilingual_gbk.txt")) |m_gbk| {
            defer gpa.free(m_gbk);
            if (try helpers.readOptionalFile(gpa, io, "corpus/generated/standard/multilingual_utf16le.txt")) |m_u16| {
                defer gpa.free(m_u16);
                var s1 = helpers.CountEventSink{};
                var s2 = helpers.CountEventSink{};
                var s3 = helpers.CountEventSink{};
                const cfg_u8 = wg.SearchConfig{
                    .max_source_bytes = 32 * 1024 * 1024,
                    .max_request_bytes = 32 * 1024 * 1024,
                    .max_output_bytes = 8 * 1024 * 1024,
                };
                const cfg_gbk = wg.SearchConfig{
                    .encoding = .gbk,
                    .allocator = gpa,
                    .max_source_bytes = 32 * 1024 * 1024,
                    .max_request_bytes = 32 * 1024 * 1024,
                    .max_decode_bytes = 16 * 1024 * 1024,
                    .max_output_bytes = 8 * 1024 * 1024,
                };
                const cfg_u16 = wg.SearchConfig{
                    .encoding = .auto,
                    .allocator = gpa,
                    .max_source_bytes = 32 * 1024 * 1024,
                    .max_request_bytes = 32 * 1024 * 1024,
                    .max_decode_bytes = 16 * 1024 * 1024,
                    .max_output_bytes = 8 * 1024 * 1024,
                };
                const r1 = try wg.searchSourceSlice(helpers.CountEventSink, &s1, "u8", m_u8, &re_han, cfg_u8);
                const r2 = try wg.searchSourceSlice(helpers.CountEventSink, &s2, "gbk", m_gbk, &re_han, cfg_gbk);
                const r3 = try wg.searchSourceSlice(helpers.CountEventSink, &s3, "u16", m_u16, &re_han, cfg_u16);
                try std.testing.expect(r1.matches > 0);
                try std.testing.expectEqual(r1.matches, r2.matches);
                try std.testing.expectEqual(r1.matches, r3.matches);
            }
        }
    }

    // Malformed UTF-8 resilience: `text` must be 100% valid UTF-8 with U+FFFD replacement; no crash
    {
        var rec_mal = helpers.EventRecorder.init(gpa);
        defer rec_mal.deinit();
        const r_mal = try wg.searchSourceSlice(helpers.EventRecorder, &rec_mal, "mal", malformed_bytes, &f_any, .{
            .encoding = .none,
            .binary = .none,
            .allocator = gpa,
        });
        try std.testing.expect(r_mal.matched_lines > 0);
        var saw_fffd = false;
        for (rec_mal.match_lines.items) |ev| {
            try std.testing.expect(std.unicode.utf8ValidateSlice(ev.text));
            if (std.mem.find(u8, ev.text, "\u{FFFD}") != null) saw_fffd = true;
        }
        try std.testing.expect(saw_fffd);
    }

    // UTF-16 code unit column accuracy on 4-byte emoji surrogate pair (😀 = 4 UTF-8 bytes, 2 UTF-16 code units)
    {
        const emoji_line = "\u{1F600}abc TARGET\n";
        var f_tgt = try wg.Finder.init("TARGET", .{});
        var rec_em = helpers.EventRecorder.init(gpa);
        defer rec_em.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_em, "em", emoji_line, &f_tgt, .{});
        try std.testing.expectEqual(@as(usize, 1), rec_em.match_lines.items.len);
        const ev = rec_em.match_lines.items[0];
        // Byte offset of TARGET: 4 (emoji) + 4 ("abc ") = 8 -> 1-based byte column = 9
        // UTF-16 offset of TARGET: 2 (surrogate pair) + 4 ("abc ") = 6 -> 1-based u16_column = 7
        try std.testing.expectEqual(@as(?u64, 9), ev.column);
        try std.testing.expectEqual(@as(?u64, 7), ev.u16_column);
    }
}

test "Domain 4: Line boundaries (CRLF, empty, single_byte, long_lines 64-512KiB) and BinaryPolicy (quit/report/none)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. Empty file: emits begin + end + summary with 0 matches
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
    }

    // 2. Single-byte file & CRLF mixed file (CR stripped on LF mode)
    {
        const sb = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/single_byte.txt");
        defer gpa.free(sb);
        try std.testing.expectEqual(@as(usize, 1), sb.len);
        var f_sb = try wg.Finder.init(sb, .{});
        var s_sb = helpers.CountEventSink{};
        const r_sb = try wg.searchSourceSlice(helpers.CountEventSink, &s_sb, "sb", sb, &f_sb, .{});
        try std.testing.expectEqual(@as(u64, 1), r_sb.matched_lines);

        const crlf = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/crlf_mixed.txt");
        defer gpa.free(crlf);
        try std.testing.expect(crlf.len > 0);
        var f_any = try wg.Finder.init("", .{});
        var rec_crlf = helpers.EventRecorder.init(gpa);
        defer rec_crlf.deinit();
        const r_crlf = try wg.searchSourceSlice(helpers.EventRecorder, &rec_crlf, "crlf", crlf, &f_any, .{});
        try std.testing.expect(r_crlf.matched_lines > 0);
        for (rec_crlf.match_lines.items) |ev| {
            // Trailing \r must be stripped in LF mode
            if (ev.bytes.len > 0) {
                try std.testing.expect(ev.bytes[ev.bytes.len - 1] != '\r');
            }
        }
    }

    // 3. Long lines (64 KiB - 512 KiB): full search AND sliding-window truncation
    {
        const long_lines = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/long_lines.txt");
        defer gpa.free(long_lines);
        try std.testing.expect(long_lines.len >= 64 * 1024);

        var re_any = try wg.Regex.init(gpa, "[A-Za-z0-9_]{6,}", .{});
        defer re_any.deinit();

        // Full lines under default 2 MiB max_line_len
        var rec_full = helpers.EventRecorder.init(gpa);
        defer rec_full.deinit();
        const r_full = try wg.searchSourceSlice(helpers.EventRecorder, &rec_full, "long", long_lines, &re_any, .{
            .allocator = gpa,
            .max_output_bytes = 8 * 1024 * 1024,
        });
        try std.testing.expect(r_full.matched_lines > 0);
        var max_seen_len: u64 = 0;
        for (rec_full.match_lines.items) |ev| {
            if (ev.line_len > max_seen_len) max_seen_len = ev.line_len;
        }
        try std.testing.expect(max_seen_len >= 64 * 1024);

        // Windowed truncation via streaming searchSource with small max_line_len (32 KiB)
        var rdr = std.Io.Reader.fixed(long_lines);
        var rec_win = helpers.EventRecorder.init(gpa);
        defer rec_win.deinit();
        const r_win = try wg.searchSource(helpers.EventRecorder, gpa, &rec_win, &rdr, "long_win", &re_any, .{
            .buffer_size = 16 * 1024,
            .max_line_len = 32 * 1024,
            .max_output_bytes = 8 * 1024 * 1024,
        });
        try std.testing.expect(r_win.matched_lines > 0);
        var saw_truncated = false;
        for (rec_win.match_lines.items) |ev| {
            if (ev.truncated) saw_truncated = true;
        }
        try std.testing.expect(saw_truncated);
    }

    // 4. Binary NUL detection: early NUL (offset ~128) & late NUL (offset ~96 KiB > 64 KiB buffer!)
    for ([_][]const u8{
        "corpus/fixtures/boundaries/binary_early_nul.bin",
        "corpus/fixtures/boundaries/binary_late_nul.bin",
    }) |path| {
        const bin = try helpers.readFixture(gpa, io, path);
        defer gpa.free(bin);
        const first_nul = std.mem.findScalar(u8, bin, 0) orelse return error.ExpectedNulByte;

        // Pattern guaranteed to exist in non-NUL ASCII prefix or entire file: search `[A-Za-z]{3,}`
        var re_txt = try wg.Regex.init(gpa, "[A-Za-z]{3,}", .{});
        defer re_txt.deinit();

        // Policy .quit -> stops at NUL, outcome == .binary_quit, binary_status == .suppressed
        {
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &re_txt, .{
                .binary = .quit,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.binary_quit, r.outcome);
            try std.testing.expectEqual(@as(?u64, @intCast(first_nul)), r.binary_offset);
            try std.testing.expectEqual(wg.BinaryStatus.suppressed, rec.last_end.?.binary_status);
        }

        // Policy .report -> detects binary and withholds lines after NUL (binary_status == .detected)
        {
            var f_miss = try wg.Finder.init("NEVER_MATCH_BINARY_ZZZ", .{});
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &f_miss, .{
                .binary = .report,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(@as(?u64, @intCast(first_nul)), r.binary_offset);
            try std.testing.expectEqual(wg.BinaryStatus.detected, rec.last_end.?.binary_status);
        }

        // Policy .none (-a/--text) -> searches full file without binary suppression
        {
            var rdr = std.Io.Reader.fixed(bin);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, path, &re_txt, .{
                .binary = .none,
                .buffer_size = 32 * 1024,
            });
            try std.testing.expectEqual(wg.Outcome.complete, r.outcome);
            try std.testing.expectEqual(wg.BinaryStatus.none, rec.last_end.?.binary_status);
            try std.testing.expectEqual(@as(u64, @intCast(bin.len)), r.bytes_read);
        }
    }
}

test "Domain 5: Compression codecs (.gz, multi-member .gz, .zst, .xz, .bz2, .lz4) & GzipIndex/ZstdSeekTable" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const plain = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt");
    defer gpa.free(plain);
    try std.testing.expect(plain.len > 0);

    var re_word = try wg.Regex.init(gpa, "[A-Za-z]{5,}", .{});
    defer re_word.deinit();
    var s_plain = helpers.CountEventSink{};
    const r_plain = try wg.searchSourceSlice(helpers.CountEventSink, &s_plain, "plain", plain, &re_word, .{});
    try std.testing.expect(r_plain.matches > 0);

    const codecs = [_]struct { path: []const u8, mode: wg.Compression }{
        .{ .path = "corpus/fixtures/compressed/sample.txt.gz", .mode = .gzip },
        .{ .path = "corpus/fixtures/compressed/sample.txt.zst", .mode = .zstd },
        .{ .path = "corpus/fixtures/compressed/sample.txt.xz", .mode = .xz },
        .{ .path = "corpus/fixtures/compressed/sample.txt.bz2", .mode = .bzip2 },
        .{ .path = "corpus/fixtures/compressed/sample.txt.lz4", .mode = .lz4 },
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

        // 2. Streaming searchSource with compression = .auto matches plain count exactly
        var rdr = std.Io.Reader.fixed(comp);
        var s_auto = helpers.CountEventSink{};
        const r_auto = try wg.searchSource(helpers.CountEventSink, gpa, &s_auto, &rdr, c.path, &re_word, .{
            .compression = .auto,
        });
        try std.testing.expectEqual(wg.Outcome.complete, r_auto.outcome);
        try std.testing.expect(r_auto.soft_error == null);
        try std.testing.expectEqual(r_plain.matched_lines, r_auto.matched_lines);
        try std.testing.expectEqual(r_plain.matches, r_auto.matches);
    }

    // 3. Multi-member .gz + GzipIndex random-access full multi-member decode & probeLineAt
    {
        const mm_gz = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample_multimember.txt.gz");
        defer gpa.free(mm_gz);

        // GzipIndex + IndexedGzipReader spans ALL 3 concatenated gzip members with exact byte parity
        var gidx = try wg.GzipIndex.buildFromSlice(gpa, mm_gz, 0);
        defer gidx.deinit(gpa);
        try std.testing.expect(gidx.checkpoints.len >= 3);
        try std.testing.expectEqual(@as(u64, plain.len), gidx.total_uncompressed_size);

        const mm_gz_ro: []const u8 = mm_gz;
        const ra_comp = wg.RandomAccess.fromSlice(&mm_gz_ro);
        const idx_reader = wg.IndexedGzipReader.init(gpa, ra_comp, &gidx);
        const ra_uncomp = idx_reader.randomAccess();

        const full_mm = try gpa.alloc(u8, plain.len);
        defer gpa.free(full_mm);
        const got_len = try ra_uncomp.readAtFull(0, full_mm);
        try std.testing.expectEqual(plain.len, got_len);
        try std.testing.expectEqualSlices(u8, plain, full_mm);

        // Random-access probeLineAt inside member 2 and member 3 matches plain slice identically
        for ([_]u64{ plain.len / 2, (plain.len * 5) / 6 }) |probe_off| {
            var lp_gz = (try wg.probeLineAt(gpa, ra_uncomp, probe_off, .{})) orelse return error.ExpectedProbe;
            defer lp_gz.deinit(gpa);
            const lp_ref = wg.probeLineSlice(plain, probe_off, .{}) orelse return error.ExpectedProbe;
            try std.testing.expectEqualStrings(lp_ref.bytes, lp_gz.bytes);
        }

        // searchSourceRange over IndexedGzipReader matches full uncompressed search identically
        var s_mm_ra = helpers.CountEventSink{};
        const r_mm_ra = try wg.searchSourceRange(helpers.CountEventSink, gpa, &s_mm_ra, ra_uncomp, .{ .start = 0, .end = null }, "mm_idx", &re_word, .{});
        try std.testing.expectEqual(r_plain.matches, r_mm_ra.matches);
        try std.testing.expectEqual(r_plain.matched_lines, r_mm_ra.matched_lines);

        // decompressSlice & searchSource(.auto) cleanly decode the leading member without error
        var dec_bytes: u64 = 0;
        var omap = wg.decompress.OffsetMap{};
        defer omap.deinit(gpa);
        const mm_slice = (try wg.decompress.decompressSlice(
            gpa,
            mm_gz,
            .gzip,
            0,
            64 * 1024 * 1024,
            100,
            &dec_bytes,
            &omap,
        )) orelse return error.ExpectedDecompression;
        defer gpa.free(mm_slice);
        try std.testing.expect(mm_slice.len > 0);
        try std.testing.expect(std.mem.startsWith(u8, plain, mm_slice));

        var rdr = std.Io.Reader.fixed(mm_gz);
        var s_mm = helpers.CountEventSink{};
        const r_mm = try wg.searchSource(helpers.CountEventSink, gpa, &s_mm, &rdr, "mm.gz", &re_word, .{
            .compression = .auto,
        });
        var s_mm_ref = helpers.CountEventSink{};
        const r_mm_ref = try wg.searchSourceSlice(helpers.CountEventSink, &s_mm_ref, "mm_ref", mm_slice, &re_word, .{});
        try std.testing.expectEqual(r_mm_ref.matches, r_mm.matches);
    }

    // 4. Seekable Zstd round-trip (ZstdSeekTable + SeekableZstdReader)
    {
        const sz_bytes = try wg.seekable.compressSeekableZstdAlloc(gpa, plain, 1024);
        defer gpa.free(sz_bytes);
        var tbl = try wg.ZstdSeekTable.parseFromSlice(gpa, sz_bytes);
        defer tbl.deinit(gpa);
        const sz_ro: []const u8 = sz_bytes;
        const ra_sz = wg.RandomAccess.fromSlice(&sz_ro);
        const sz_reader = wg.SeekableZstdReader.init(gpa, ra_sz, &tbl);
        const probe_off: u64 = plain.len / 3;
        var lp_sz = (try wg.probeLineAt(gpa, sz_reader.randomAccess(), probe_off, .{})) orelse return error.ExpectedProbe;
        defer lp_sz.deinit(gpa);
        const lp_ref = wg.probeLineSlice(plain, probe_off, .{}) orelse return error.ExpectedProbe;
        try std.testing.expectEqualStrings(lp_ref.bytes, lp_sz.bytes);
    }
}

test "Domain 5: Archives (.tar, .tar.gz, .tar.zst, .tar.xz, .zip, nested.zip) & searchTarStream" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var re_word = try wg.Regex.init(gpa, "[A-Za-z]{4,}", .{});
    defer re_word.deinit();

    // Reference .tar archive (includes >110B GNU @LongLink / PAX path)
    const tar_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/archive.tar");
    defer gpa.free(tar_bytes);

    var rec_tar = helpers.EventRecorder.init(gpa);
    defer rec_tar.deinit();
    const sum_tar = try wg.searchArchiveSlice(helpers.EventRecorder, gpa, io, &rec_tar, tar_bytes, &re_word, .{});
    try std.testing.expect(sum_tar.searches > 0);
    try std.testing.expect(sum_tar.matches > 0);

    // Verify a long path (>100 bytes) was unpacked and searched
    var saw_long_path = false;
    for (rec_tar.match_lines.items) |ev| {
        if (ev.source_id.len > 100) {
            saw_long_path = true;
            break;
        }
    }
    try std.testing.expect(saw_long_path);

    // Parity across .tar.gz, .tar.zst, .tar.xz, and .zip
    const archive_paths = [_][]const u8{
        "corpus/fixtures/compressed/archive.tar.gz",
        "corpus/fixtures/compressed/archive.tar.zst",
        "corpus/fixtures/compressed/archive.tar.xz",
        "corpus/fixtures/compressed/archive.zip",
    };
    for (archive_paths) |ap| {
        const bytes = try helpers.readFixture(gpa, io, ap);
        defer gpa.free(bytes);
        var s = helpers.CountEventSink{};
        const sum = try wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s, bytes, &re_word, .{});
        try std.testing.expectEqual(sum_tar.matches, sum.matches);
        try std.testing.expectEqual(sum_tar.matched_lines, sum.matched_lines);
    }

    // Constant-memory streaming searchTarStream parity on .tar, .tar.gz, .tar.zst, .tar.xz
    const stream_tars = [_][]const u8{
        "corpus/fixtures/compressed/archive.tar",
        "corpus/fixtures/compressed/archive.tar.gz",
        "corpus/fixtures/compressed/archive.tar.zst",
        "corpus/fixtures/compressed/archive.tar.xz",
    };
    for (stream_tars) |tp| {
        const bytes = try helpers.readFixture(gpa, io, tp);
        defer gpa.free(bytes);
        var rdr = std.Io.Reader.fixed(bytes);
        var s = helpers.CountEventSink{};
        const sum = try wg.searchTarStream(helpers.CountEventSink, gpa, io, &s, &rdr, &re_word, .{});
        try std.testing.expectEqual(sum_tar.matches, sum.matches);
        try std.testing.expectEqual(sum_tar.matched_lines, sum.matched_lines);
    }

    // searchTarStream rejects .zip with UnsupportedFormat
    {
        const zip_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/archive.zip");
        defer gpa.free(zip_bytes);
        var rdr = std.Io.Reader.fixed(zip_bytes);
        var s = helpers.CountEventSink{};
        try std.testing.expectError(
            error.UnsupportedFormat,
            wg.searchTarStream(helpers.CountEventSink, gpa, io, &s, &rdr, &re_word, .{}),
        );
    }

    // Nested archive (`nested.zip` containing an inner `.tar.gz`): depth 0 vs depth 2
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
    }
}

test "Domain 5: Security — Zip-Bomb, Zip-Slip, and Corrupt Truncated Streams" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var f = try wg.Finder.init("NEEDLE", .{});

    // 1. Zip-Bomb (zip_bomb.gz): MUST stop immediately with LimitHit.decompressed_bytes
    {
        const bomb = try helpers.readFixture(gpa, io, "corpus/fixtures/security/zip_bomb.gz");
        defer gpa.free(bomb);

        // Via searchSource streaming pipeline
        var rdr = std.Io.Reader.fixed(bomb);
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, "zip_bomb.gz", &f, .{
            .compression = .auto,
            .max_compression_ratio = 100,
            .max_decompressed_bytes = 512 * 1024,
        });
        try std.testing.expectEqual(wg.LimitHit.decompressed_bytes, r.limit_hit);
        try std.testing.expect(r.partial);

        // Via direct decompressSlice
        var dec_bytes: u64 = 0;
        var omap = wg.decompress.OffsetMap{};
        defer omap.deinit(gpa);
        try std.testing.expectError(
            error.DecompressLimit,
            wg.decompress.decompressSlice(gpa, bomb, .gzip, 0, 512 * 1024, 100, &dec_bytes, &omap),
        );
    }

    // 2. Zip-Slip (zip_slip.tar & zip_slip.zip): MUST reject with error.PathTraversal
    {
        const slip_tar = try helpers.readFixture(gpa, io, "corpus/fixtures/security/zip_slip.tar");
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

        const slip_zip = try helpers.readFixture(gpa, io, "corpus/fixtures/security/zip_slip.zip");
        defer gpa.free(slip_zip);
        var s3 = helpers.CountEventSink{};
        try std.testing.expectError(
            error.PathTraversal,
            wg.searchArchiveSlice(helpers.CountEventSink, gpa, io, &s3, slip_zip, &f, .{}),
        );
    }

    // 3. Corrupt truncated .gz and .zst: soft error .read_failed with zero panic and zero leak
    for ([_][]const u8{
        "corpus/fixtures/security/corrupt_truncated.gz",
        "corpus/fixtures/security/corrupt_truncated.zst",
    }) |cpath| {
        const corrupt = try helpers.readFixture(gpa, io, cpath);
        defer gpa.free(corrupt);

        var rdr = std.Io.Reader.fixed(corrupt);
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &rdr, cpath, &f, .{
            .compression = .auto,
        });
        try std.testing.expectEqual(@as(?wg.SoftError, .read_failed), r.soft_error);
        try std.testing.expectEqual(@as(u64, 1), rec.end_count);

        var dec_bytes: u64 = 0;
        var omap = wg.decompress.OffsetMap{};
        defer omap.deinit(gpa);
        try std.testing.expectError(
            error.CorruptStream,
            wg.decompress.decompressSlice(gpa, corrupt, .auto, 0, 1024 * 1024, 100, &dec_bytes, &omap),
        );
    }
}
