//! Top-level Zig conformance and service-API test runner for `libwebgrep v0.10.1`.
//!
//! Strictly imports `@import("libwebgrep")` (`src/root.zig`, public API only) and exercises
//! all 7 domains against `corpus/fixtures/` (plus optional `corpus/generated/standard/`).

const std = @import("std");
const libwebgrep = @import("libwebgrep");

pub const helpers = @import("helpers.zig");
pub const domain_literals_multi = @import("domain_literals_multi.zig");
pub const domain_regex = @import("domain_regex.zig");
pub const domain_encodings_compression = @import("domain_encodings_compression.zig");
pub const domain_walk_service = @import("domain_walk_service.zig");

test "public API surface smoke check" {
    try std.testing.expect(!@hasDecl(libwebgrep, "searchFile"));
    try std.testing.expect(!@hasDecl(libwebgrep, "walker"));
    try std.testing.expectEqual(@as(usize, 172), libwebgrep.walk_types.builtin.len);
}

test {
    std.testing.refAllDecls(@This());
}
