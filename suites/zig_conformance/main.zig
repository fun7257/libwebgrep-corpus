//! Top-level Zig conformance and service-API test runner for `libwebgrep v0.10.3`.
//!
//! Strictly imports `@import("libwebgrep")` (`src/root.zig`, public API only) and exercises
//! all 7 domains plus hardware `PROT_NONE` SIMD guard-page sweeps deterministically against
//! tracked Tier 0 `corpus/fixtures/`.

const std = @import("std");
const libwebgrep = @import("libwebgrep");

pub const helpers = @import("helpers.zig");
pub const domain_literals_multi = @import("domain_literals_multi.zig");
pub const domain_regex = @import("domain_regex.zig");
pub const domain_simd_guard = @import("domain_simd_guard.zig");
pub const domain_encodings_compression = @import("domain_encodings_compression.zig");
pub const domain_walk_service = @import("domain_walk_service.zig");

test "public API surface & handle-free boundary check" {
    // Redline: private filesystem/walker modules must NOT be exposed at root.
    try std.testing.expect(!@hasDecl(libwebgrep, "searchFile"));
    try std.testing.expect(!@hasDecl(libwebgrep, "walker"));
    try std.testing.expect(!@hasDecl(libwebgrep, "parallel"));

    // Core public exports across all 7 domains must exist.
    const required_decls = [_][]const u8{
        "memchr",
        "two_way",
        "Finder",
        "Multi",
        "Regex",
        "RegexSet",
        "RegexScratch",
        "CompileDiagnostic",
        "DiagnosticCode",
        "AnyMatcher",
        "AnyEventSink",
        "AnySink",
        "anyVtable",
        "SliceIter",
        "Scratch",
        "searchSlice",
        "searchReader",
        "searchRange",
        "searchSource",
        "searchSourceSlice",
        "searchSourceRange",
        "resumeSource",
        "resumeSourceSlice",
        "searchReverseSlice",
        "searchSourceReverseSlice",
        "searchReverseAt",
        "searchSourceReverseAt",
        "searchSliceParallel",
        "searchSourceSliceParallel",
        "searchParallelAt",
        "searchSourceParallelAt",
        "countSliceParallel",
        "countParallelAt",
        "openSourcePull",
        "openReaderPull",
        "probeLineSlice",
        "probeLineAt",
        "probeLineAtBuf",
        "NgramBloom",
        "GzipIndex",
        "IndexedGzipReader",
        "ZstdSeekTable",
        "SeekableZstdReader",
        "ArchiveTree",
        "searchTree",
        "searchArchive",
        "searchArchiveSlice",
        "searchTarStream",
        "Scheduler",
        "walk_glob",
        "walk_ignore",
        "walk_types",
        "walk_file_id",
        "walk_deque",
        "walk_list",
    };
    inline for (required_decls) |decl| {
        try std.testing.expect(@hasDecl(libwebgrep, decl));
    }

    try std.testing.expectEqual(@as(usize, 172), libwebgrep.walk_types.builtin.len);
}

test {
    std.testing.refAllDecls(@This());
}
