//! Coverage-Guided `std.testing.fuzz` + Deterministic Smoke Fuzzing Suite (`suites/fuzz/main.zig`)
//!
//! Public-API-only (`@import("libwebgrep")`) fuzzing harness for:
//!   1. All 9 `Compression` codec modes (`auto`, `lz4`, `bzip2`, `brotli`, `gzip`, `zstd`, `xz`, `zlib`, `deflate`)
//!      via `wg.decompress.decompressSlice` & `wg.searchSource` (tight 256 KiB cap).
//!   2. `wg.ArchiveTree.initFromSlice` + `wg.searchTarStream` (seeded from Tier 0 `.tar`, `archive_pax.tar`,
//!      `.zip`, `nested_depth3.zip`, `encrypted_entry.zip`, `zip_slip.*`, `corrupt_truncated.*`).
//!   3. `wg.ZstdSeekTable.parseFromSlice`, `wg.GzipIndex.buildFromSlice` + `wg.GzipIndex.deserialize`,
//!      and `wg.NgramBloom.deserialize`.
//!   4. `wg.Regex.init` / `wg.RegexSet.init` (tight caps) + `wg.walk_glob` / `wg.walk_ignore`.
//!
//! In normal `zig test` (`zig build fuzz-smoke`), executes all Tier 0 seed corpora + deterministic
//! bit-flip, byte-overwrite, truncation, and splice mutations in < 2s with `std.testing.allocator`
//! leak detection. Under `--fuzz` (`zig build fuzz -- --fuzz`), runs continuous coverage-guided fuzzing.

const std = @import("std");
const wg = @import("libwebgrep");

const max_fuzz_decomp_bytes: u64 = 256 * 1024;
const max_fuzz_ratio: u64 = 50;
const max_seed_read: usize = 256 * 1024;

const NullSink = struct {
    pub fn event(_: *@This(), _: wg.Event) wg.Flow {
        return .cont;
    }
};

fn readSeed(allocator: std.mem.Allocator, io: std.Io, rel_path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, rel_path, allocator, .limited(max_seed_read));
}

/// Applies deterministic bit-flip, byte-overwrite, truncation, and cross-seed splice mutations
/// and invokes `harness(allocator, mutated_slice)` on each mutant.
fn runDeterministicMutations(
    allocator: std.mem.Allocator,
    seeds: []const []const u8,
    seed_prng: u64,
    comptime harness: fn (std.mem.Allocator, []const u8) anyerror!void,
) !void {
    var prng = std.Random.DefaultPrng.init(seed_prng);
    const rand = prng.random();

    for (seeds, 0..) |seed, sidx| {
        // 1. Exact seed verbatim
        try harness(allocator, seed);
        if (seed.len == 0) continue;

        // 2. Deterministic truncation at 3 cut points (header, mid, near-tail)
        const cuts = [_]usize{
            @min(seed.len, 1),
            @min(seed.len, @max(1, seed.len / 3)),
            @min(seed.len, seed.len - 1),
        };
        for (cuts) |cut| {
            try harness(allocator, seed[0..cut]);
        }

        // 3. Deterministic bit-flip & byte-overwrite mutations (header + body)
        var mut = try allocator.dupe(u8, seed);
        defer allocator.free(mut);
        for (0..4) |m| {
            @memcpy(mut, seed);
            const flips = 1 + (m % 3);
            for (0..flips) |_| {
                const pos = if (m == 0)
                    rand.uintLessThan(usize, @min(mut.len, 16))
                else
                    rand.uintLessThan(usize, mut.len);
                if (m % 2 == 0) {
                    mut[pos] ^= (@as(u8, 1) << @intCast(rand.uintLessThan(u8, 8)));
                } else {
                    mut[pos] = rand.int(u8);
                }
            }
            try harness(allocator, mut);
        }

        // 4. Deterministic splice with another seed
        if (seeds.len >= 2) {
            const other = seeds[(sidx + 1) % seeds.len];
            if (other.len > 0) {
                const split_a = rand.uintLessThan(usize, seed.len);
                const split_b = rand.uintLessThan(usize, other.len);
                const tail_len: usize = @min(other.len - split_b, @as(usize, 4096));
                const head_len: usize = @min(split_a, @as(usize, 4096));
                const spliced = try allocator.alloc(u8, head_len + tail_len);
                defer allocator.free(spliced);
                @memcpy(spliced[0..head_len], seed[0..head_len]);
                @memcpy(spliced[head_len..], other[split_b .. split_b + tail_len]);
                try harness(allocator, spliced);
            }
        }
    }
}

// ============================================================================
// Target 1: All 9 Compression Codecs (`decompressSlice` + `searchSource`)
// ============================================================================

const all_codec_modes = [_]wg.Compression{
    .auto,
    .lz4,
    .bzip2,
    .brotli,
    .gzip,
    .zstd,
    .xz,
    .zlib,
    .deflate,
};

fn fuzzCompressionInput(allocator: std.mem.Allocator, mode: wg.Compression, input: []const u8) !void {
    // 1. Direct decompressSlice with tight bomb limits
    var dec_bytes: u64 = 0;
    var omap = wg.decompress.OffsetMap{};
    defer omap.deinit(allocator);
    if (wg.decompress.decompressSlice(
        allocator,
        input,
        mode,
        0,
        max_fuzz_decomp_bytes,
        max_fuzz_ratio,
        &dec_bytes,
        &omap,
    )) |maybe_out| {
        if (maybe_out) |out| allocator.free(out);
    } else |err| switch (err) {
        error.CorruptStream, error.DecompressLimit => {},
        error.OutOfMemory => return err,
    }

    // 2. Streaming searchSource with tight decompressed byte cap
    var f = try wg.Finder.init("NEEDLE", .{});
    var rdr = std.Io.Reader.fixed(input);
    var sink = NullSink{};
    _ = wg.searchSource(NullSink, allocator, &sink, &rdr, "fuzz_c", &f, .{
        .compression = mode,
        .buffer_size = 4096,
        .max_decompressed_bytes = max_fuzz_decomp_bytes,
        .max_compression_ratio = max_fuzz_ratio,
        .max_source_bytes = max_fuzz_decomp_bytes,
        .max_request_bytes = max_fuzz_decomp_bytes,
    }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    };
}

fn fuzzCompressionSmokeOne(allocator: std.mem.Allocator, input: []const u8) !void {
    // Run auto-sniff + explicit codec selected from input content hash so every smoke pass covers all 9 modes
    try fuzzCompressionInput(allocator, .auto, input);
    const h: usize = if (input.len > 0) @as(usize, input[0]) +% @as(usize, input[input.len - 1]) +% input.len else 0;
    try fuzzCompressionInput(allocator, all_codec_modes[1 + (h % (all_codec_modes.len - 1))], input);
}

fn smithFuzzCompression(_: void, smith: *std.testing.Smith) !void {
    const mode_idx = smith.valueWeighted(u8, &.{.rangeAtMost(u8, 0, all_codec_modes.len - 1, 1)});
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    try fuzzCompressionInput(std.testing.allocator, all_codec_modes[mode_idx], buf[0..len]);
}

test "Fuzz 1: All 9 Compression codecs (std.testing.fuzz + Tier 0 seed & mutation smoke)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const seed_paths = [_][]const u8{
        "corpus/fixtures/compressed/sample.txt.gz",
        "corpus/fixtures/compressed/sample.txt.zst",
        "corpus/fixtures/compressed/sample.txt.xz",
        "corpus/fixtures/compressed/sample.txt.bz2",
        "corpus/fixtures/compressed/sample.txt.lz4",
        "corpus/fixtures/compressed/sample.txt.zlib",
        "corpus/fixtures/compressed/sample.txt.deflate",
        "corpus/fixtures/compressed/sample.txt.br",
        "corpus/fixtures/security/corrupt_truncated.gz",
        "corpus/fixtures/security/corrupt_truncated.zst",
        "corpus/fixtures/security/corrupt_truncated.xz",
        "corpus/fixtures/security/corrupt_truncated.bz2",
        "corpus/fixtures/security/corrupt_truncated.lz4",
        "corpus/fixtures/security/corrupt_truncated.br",
        "corpus/fixtures/security/corrupt_truncated.zlib",
    };

    var owned_seeds: [seed_paths.len][]u8 = undefined;
    var loaded: usize = 0;
    defer for (0..loaded) |i| gpa.free(owned_seeds[i]);

    var seed_slices: [seed_paths.len][]const u8 = undefined;
    for (seed_paths, 0..) |p, i| {
        owned_seeds[i] = try readSeed(gpa, io, p);
        loaded = i + 1;
        seed_slices[i] = owned_seeds[i];
    }

    // Explicitly exercise every one of the 9 codec modes directly on its real Tier 0 fixture + truncated/flipped mutants
    const explicit_pairs = [_]struct { idx: usize, mode: wg.Compression }{
        .{ .idx = 0, .mode = .gzip },
        .{ .idx = 1, .mode = .zstd },
        .{ .idx = 2, .mode = .xz },
        .{ .idx = 3, .mode = .bzip2 },
        .{ .idx = 4, .mode = .lz4 },
        .{ .idx = 5, .mode = .zlib },
        .{ .idx = 6, .mode = .deflate },
        .{ .idx = 7, .mode = .brotli },
        .{ .idx = 0, .mode = .auto },
    };
    for (explicit_pairs) |ep| {
        const raw = seed_slices[ep.idx];
        try fuzzCompressionInput(gpa, ep.mode, raw);
        try fuzzCompressionInput(gpa, ep.mode, raw[0..@min(raw.len, raw.len / 2)]);
        var flipped = try gpa.dupe(u8, raw);
        defer gpa.free(flipped);
        if (flipped.len > 4) flipped[flipped.len / 2] ^= 0x5A;
        try fuzzCompressionInput(gpa, ep.mode, flipped);
    }

    try runDeterministicMutations(gpa, &seed_slices, 0xF022_0001_2026, fuzzCompressionSmokeOne);
    try std.testing.fuzz({}, smithFuzzCompression, .{ .corpus = &seed_slices });
}

// ============================================================================
// Target 2: `ArchiveTree.initFromSlice` + `searchTarStream`
// ============================================================================

fn fuzzArchiveOne(allocator: std.mem.Allocator, input: []const u8) !void {
    const opts = wg.ArchiveOptions{
        .max_entries = 64,
        .max_entry_bytes = 256 * 1024,
        .max_total_bytes = 512 * 1024,
        .max_archive_depth = 2,
        .max_compression_ratio = max_fuzz_ratio,
    };

    if (wg.ArchiveTree.initFromSlice(allocator, input, opts)) |tree_val| {
        var tree = tree_val;
        tree.deinit();
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }

    var f = try wg.Finder.init("ARCHIVE_NEEDLE", .{});
    var rdr = std.Io.Reader.fixed(input);
    var sink = NullSink{};
    _ = wg.searchTarStream(NullSink, allocator, std.testing.io, &sink, &rdr, &f, .{
        .archive = opts,
        .search = .{
            .max_decompressed_bytes = max_fuzz_decomp_bytes,
            .max_compression_ratio = max_fuzz_ratio,
            .max_source_bytes = max_fuzz_decomp_bytes,
            .max_request_bytes = max_fuzz_decomp_bytes,
        },
    }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    };
}

fn smithFuzzArchive(_: void, smith: *std.testing.Smith) !void {
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    try fuzzArchiveOne(std.testing.allocator, buf[0..len]);
}

test "Fuzz 2: ArchiveTree.initFromSlice + searchTarStream (std.testing.fuzz + Tier 0 archive seed & mutation smoke)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const seed_paths = [_][]const u8{
        "corpus/fixtures/compressed/archive.tar",
        "corpus/fixtures/compressed/archive_pax.tar",
        "corpus/fixtures/compressed/archive.zip",
        "corpus/fixtures/compressed/nested_depth3.zip",
        "corpus/fixtures/security/encrypted_entry.zip",
        "corpus/fixtures/security/zip_slip.tar",
        "corpus/fixtures/security/zip_slip.zip",
        "corpus/fixtures/security/corrupt_truncated.tar",
        "corpus/fixtures/security/corrupt_truncated.zip",
    };

    var owned_seeds: [seed_paths.len][]u8 = undefined;
    var loaded: usize = 0;
    defer for (0..loaded) |i| gpa.free(owned_seeds[i]);

    var seed_slices: [seed_paths.len][]const u8 = undefined;
    for (seed_paths, 0..) |p, i| {
        owned_seeds[i] = try readSeed(gpa, io, p);
        loaded = i + 1;
        seed_slices[i] = owned_seeds[i];
    }

    try runDeterministicMutations(gpa, &seed_slices, 0xF022_0002_2026, fuzzArchiveOne);
    try std.testing.fuzz({}, smithFuzzArchive, .{ .corpus = &seed_slices });
}

// ============================================================================
// Target 3: `ZstdSeekTable.parseFromSlice`, `GzipIndex.buildFromSlice` / `deserialize`, `NgramBloom.deserialize`
// ============================================================================

fn fuzzIndicesAndBloomOne(allocator: std.mem.Allocator, input: []const u8) !void {
    // 1. ZstdSeekTable.parseFromSlice
    if (wg.ZstdSeekTable.parseFromSlice(allocator, input)) |tbl_val| {
        var tbl = tbl_val;
        tbl.deinit(allocator);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }

    // 2. GzipIndex.deserialize
    if (wg.GzipIndex.deserialize(allocator, input)) |gidx_val| {
        var gidx = gidx_val;
        gidx.deinit(allocator);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }

    // 3. GzipIndex.buildFromSlice (bounded slice length for fast deterministic smoke)
    const gz_in = input[0..@min(input.len, 16 * 1024)];
    if (wg.GzipIndex.buildFromSlice(allocator, gz_in, 0)) |gidx_val| {
        var gidx = gidx_val;
        gidx.deinit(allocator);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }

    // 4. NgramBloom.deserialize
    if (wg.NgramBloom.deserialize(allocator, input)) |bloom_val| {
        var bloom = bloom_val;
        bloom.deinit();
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }
}

fn smithFuzzIndicesAndBloom(_: void, smith: *std.testing.Smith) !void {
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    try fuzzIndicesAndBloomOne(std.testing.allocator, buf[0..len]);
}

test "Fuzz 3: ZstdSeekTable, GzipIndex build/deserialize, and NgramBloom.deserialize (std.testing.fuzz + seed smoke)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const sz_fixture = try readSeed(gpa, io, "corpus/fixtures/compressed/sample_seekable.txt.zst");
    defer gpa.free(sz_fixture);
    const mm_gz = try readSeed(gpa, io, "corpus/fixtures/compressed/sample_multimember.txt.gz");
    defer gpa.free(mm_gz);

    var tbl = try wg.ZstdSeekTable.parseFromSlice(gpa, sz_fixture);
    defer tbl.deinit(gpa);
    const st_ser = try tbl.serializeAlloc(gpa);
    defer gpa.free(st_ser);

    var gidx = try wg.GzipIndex.buildFromSlice(gpa, mm_gz, 0);
    defer gidx.deinit(gpa);
    const gi_ser = try gidx.serializeAlloc(gpa);
    defer gpa.free(gi_ser);

    var bloom = try wg.NgramBloom.init(gpa, .{ .bit_count = 1024, .num_hashes = 3, .ngram_len = 3 });
    defer bloom.deinit();
    bloom.addSlice("libwebgrep fuzz bloom seed payload \u{212A}elvin \u{017F}ocket");
    const bl_ser = try bloom.serializeAlloc(gpa);
    defer gpa.free(bl_ser);

    const seeds = [_][]const u8{
        sz_fixture,
        st_ser,
        mm_gz,
        gi_ser,
        bl_ser,
    };

    try runDeterministicMutations(gpa, &seeds, 0xF022_0003_2026, fuzzIndicesAndBloomOne);
    try std.testing.fuzz({}, smithFuzzIndicesAndBloom, .{ .corpus = &seeds });
}

// ============================================================================
// Target 4: `Regex.init` / `RegexSet.init` + `walk_glob` / `walk_ignore`
// ============================================================================

fn fuzzRegexAndWalkOne(allocator: std.mem.Allocator, input: []const u8) !void {
    const split = input.len / 2;
    const pat = input[0..@min(split, 128)];
    const hay = input[split..@min(input.len, split + 256)];

    // 1. Regex.init + find / findCaptures / isMatch with tight compile & DFA caps
    const ropts = wg.RegexOptions{
        .max_inst = 256,
        .max_dfa_states = 32,
        .max_repeat = 16,
        .max_recursion_depth = 16,
        .case = if (input.len > 0 and (input[0] & 1) != 0) .insensitive else .sensitive,
    };
    if (wg.Regex.init(allocator, pat, ropts)) |re_val| {
        var re = re_val;
        defer re.deinit();
        _ = re.find(hay, 0, .earliest);
        _ = re.find(hay, 0, .leftmost_first);
        _ = re.findCaptures(hay, 0, .leftmost_first);
        _ = re.isMatch(hay);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }

    // 2. RegexSet.init with up to 4 sub-slices from `pat`
    if (pat.len >= 2) {
        const p1 = pat[0 .. pat.len / 2];
        const p2 = pat[pat.len / 2 ..];
        const pats = [_][]const u8{ p1, p2 };
        if (wg.RegexSet.init(allocator, &pats, ropts)) |rs_val| {
            var rs = rs_val;
            defer rs.deinit();
            _ = rs.find(hay, 0, .earliest);
            _ = rs.isMatch(hay);
        } else |err| switch (err) {
            error.OutOfMemory => return err,
            else => {},
        }
    }

    // 3. walk_glob + walk_ignore with tight safety caps
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const g_rules = [_][]const u8{pat};
    if (wg.walk_glob.compileGlobs(aa, &g_rules, .{
        .max_rules = 32,
        .max_rule_len = 128,
        .max_brace_depth = 4,
    })) |compiled| {
        const base = if (std.mem.findScalarLast(u8, hay, '/')) |idx| hay[idx + 1 ..] else hay;
        _ = wg.walk_glob.matchGlobs(compiled, hay, base, false);
        _ = wg.walk_glob.matchGlobs(compiled, hay, base, true);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }

    var ign_rules: std.ArrayList(wg.walk_glob.Glob) = .empty;
    if (wg.walk_ignore.parseLayerInto(aa, .{ .gitignore = input[0..@min(input.len, 512)] }, .{
        .max_rules = 32,
        .max_rule_len = 128,
        .max_brace_depth = 4,
    }, &ign_rules)) |_| {
        if (wg.walk_ignore.build(aa, allocator, null, 0, "", ign_rules.items)) |set| {
            var scratch: [256]u8 = undefined;
            _ = wg.walk_ignore.isIgnored(&set, hay, false, &scratch);
            _ = wg.walk_ignore.isIgnored(&set, hay, true, &scratch);
        } else |err| return err;
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    }
}

fn smithFuzzRegexAndWalk(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    try fuzzRegexAndWalkOne(std.testing.allocator, buf[0..len]);
}

test "Fuzz 4: Regex / RegexSet + walk_glob / walk_ignore (std.testing.fuzz + seed & mutation smoke)" {
    const gpa = std.testing.allocator;

    const seeds = [_][]const u8{
        "(?i)(?:alpha|beta)[0-9]{1,3}\x00alpha123 beta99",
        "\\p{Han}+\\s*([a-z]+)?\x00\u{4E2D}\u{6587} foo bar",
        "(a+)+b\x00aaaaaaaaaaaaaaaaaaaaaab",
        "*.{zig,{c,h}}\n!*.gen.c\nbuild/\n**/secret.*\x00src/foo.gen.c",
        "(?P<lvl>ERROR|WARN)\\b.*$\x00ERROR something\nWARN else",
        "[[:alpha:]_][[:alnum:]]*\x00hello_world_42",
        "([a-z](b)?){1,4}\x00ababab",
        "**/*.{tar,gz,zst}\n!vendor/**\x00vendor/a/b.tar",
    };

    try runDeterministicMutations(gpa, &seeds, 0xF022_0004_2026, fuzzRegexAndWalkOne);
    try std.testing.fuzz({}, smithFuzzRegexAndWalk, .{ .corpus = &seeds });
}
