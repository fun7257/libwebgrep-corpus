//! Shared test helpers for the Zig conformance & service-API test suite.
//!
//! Provides fixture I/O, adversarial chunk-boundary `std.Io.Reader` (`ChunkedReader`),
//! owned `EventRecorder` with byte-identical stream comparison, counting allocator wrapper
//! for zero-allocation steady-state assertions, and an in-memory `source.Memory` directory loader.

const std = @import("std");
const wg = @import("libwebgrep");

pub const max_fixture_bytes: usize = 64 * 1024 * 1024;

/// Reads a required fixture relative to project root (`corpus/fixtures/...`).
pub fn readFixture(allocator: std.mem.Allocator, io: std.Io, rel_path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, rel_path, allocator, .limited(max_fixture_bytes));
}

/// Reads an optional file (e.g. Tier 1 `corpus/generated/standard/...`), returning `null` if missing.
pub fn readOptionalFile(allocator: std.mem.Allocator, io: std.Io, rel_path: []const u8) !?[]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, rel_path, allocator, .limited(max_fixture_bytes)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
}

/// Minimal service `Event` sink counting events without retaining line payloads.
pub const CountEventSink = struct {
    begins: u64 = 0,
    matches: u64 = 0,
    contexts: u64 = 0,
    context_breaks: u64 = 0,
    progress_events: u64 = 0,
    ends: u64 = 0,
    summaries: u64 = 0,

    pub fn event(self: *CountEventSink, ev: wg.Event) wg.Flow {
        switch (ev) {
            .begin => self.begins += 1,
            .match => self.matches += 1,
            .context => self.contexts += 1,
            .context_break => self.context_breaks += 1,
            .progress => self.progress_events += 1,
            .end => self.ends += 1,
            .summary => self.summaries += 1,
            .heartbeat => {},
        }
        return .cont;
    }
};

pub const RecordedSpan = struct {
    start: usize,
    end: usize,
    u16_start: usize,
    u16_end: usize,
    pattern_id: ?u32,
};

pub const RecordedLine = struct {
    source_id: []u8,
    line_number: u64,
    line_number_known: bool,
    column: ?u64,
    u16_column: ?u64,
    absolute_offset: u64,
    raw_offset: u64,
    bytes: []u8,
    text: []u8,
    replaced: ?[]u8,
    spans: []RecordedSpan,
    truncated: bool,
    line_len: u64,
    window_start: u64,
    binary_status: wg.BinaryStatus,

    pub fn deinit(self: *RecordedLine, allocator: std.mem.Allocator) void {
        allocator.free(self.source_id);
        allocator.free(self.bytes);
        allocator.free(self.text);
        if (self.replaced) |r| allocator.free(r);
        allocator.free(self.spans);
    }
};

/// Service `Event` sink copying all delivered lines and spans into owned memory for strict assertions.
pub const EventRecorder = struct {
    allocator: std.mem.Allocator,
    begin_count: u64 = 0,
    end_count: u64 = 0,
    summary_count: u64 = 0,
    context_breaks: u64 = 0,
    progress_count: u64 = 0,
    match_lines: std.ArrayList(RecordedLine) = .empty,
    context_lines: std.ArrayList(RecordedLine) = .empty,
    last_end: ?wg.EndEvent = null,
    oom: bool = false,

    pub fn init(allocator: std.mem.Allocator) EventRecorder {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *EventRecorder) void {
        for (self.match_lines.items) |*l| l.deinit(self.allocator);
        self.match_lines.deinit(self.allocator);
        for (self.context_lines.items) |*l| l.deinit(self.allocator);
        self.context_lines.deinit(self.allocator);
    }

    fn copyLine(self: *EventRecorder, le: wg.LineEvent) !RecordedLine {
        const sid = try self.allocator.dupe(u8, le.source_id);
        errdefer self.allocator.free(sid);
        const bytes = try self.allocator.dupe(u8, le.bytes);
        errdefer self.allocator.free(bytes);
        const text = try self.allocator.dupe(u8, le.text);
        errdefer self.allocator.free(text);
        const rep = if (le.replaced) |r| try self.allocator.dupe(u8, r) else null;
        errdefer if (rep) |r| self.allocator.free(r);
        const spans = try self.allocator.alloc(RecordedSpan, le.matches.len);
        errdefer self.allocator.free(spans);
        for (le.matches, spans) |m, *dst| {
            dst.* = .{
                .start = m.start,
                .end = m.end,
                .u16_start = m.u16_start,
                .u16_end = m.u16_end,
                .pattern_id = m.pattern_id,
            };
        }
        return .{
            .source_id = sid,
            .line_number = le.line_number,
            .line_number_known = le.line_number_known,
            .column = le.column,
            .u16_column = le.u16_column,
            .absolute_offset = le.absolute_offset,
            .raw_offset = le.raw_offset,
            .bytes = bytes,
            .text = text,
            .replaced = rep,
            .spans = spans,
            .truncated = le.truncated,
            .line_len = le.line_len,
            .window_start = le.window_start,
            .binary_status = le.binary_status,
        };
    }

    pub fn event(self: *EventRecorder, ev: wg.Event) wg.Flow {
        switch (ev) {
            .begin => self.begin_count += 1,
            .match => |le| {
                const copy = self.copyLine(le) catch {
                    self.oom = true;
                    return .stop;
                };
                self.match_lines.append(self.allocator, copy) catch {
                    var tmp = copy;
                    tmp.deinit(self.allocator);
                    self.oom = true;
                    return .stop;
                };
            },
            .context => |le| {
                const copy = self.copyLine(le) catch {
                    self.oom = true;
                    return .stop;
                };
                self.context_lines.append(self.allocator, copy) catch {
                    var tmp = copy;
                    tmp.deinit(self.allocator);
                    self.oom = true;
                    return .stop;
                };
            },
            .context_break => self.context_breaks += 1,
            .progress => self.progress_count += 1,
            .heartbeat => {},
            .end => |e| {
                self.end_count += 1;
                self.last_end = .{
                    .source_id = "",
                    .binary_status = e.binary_status,
                    .binary_offset = e.binary_offset,
                    .matched_lines = e.matched_lines,
                    .matches = e.matches,
                    .bytes_read = e.bytes_read,
                    .outcome = e.outcome,
                    .limit_hit = e.limit_hit,
                    .partial = e.partial,
                    .resume_at = e.resume_at,
                    .soft_error = e.soft_error,
                };
            },
            .summary => self.summary_count += 1,
        }
        return .cont;
    }

    /// Asserts two recorded event streams produced byte-identical match lines, offsets, line numbers, and spans.
    pub fn expectEqualMatches(expected: *const EventRecorder, actual: *const EventRecorder) !void {
        try std.testing.expect(!expected.oom);
        try std.testing.expect(!actual.oom);
        try std.testing.expectEqual(expected.match_lines.items.len, actual.match_lines.items.len);
        for (expected.match_lines.items, actual.match_lines.items) |a, b| {
            try std.testing.expectEqual(a.line_number, b.line_number);
            try std.testing.expectEqual(a.line_number_known, b.line_number_known);
            try std.testing.expectEqual(a.absolute_offset, b.absolute_offset);
            try std.testing.expectEqual(a.column, b.column);
            try std.testing.expectEqual(a.u16_column, b.u16_column);
            try std.testing.expectEqualStrings(a.bytes, b.bytes);
            try std.testing.expectEqual(a.spans.len, b.spans.len);
            for (a.spans, b.spans) |sa, sb| {
                try std.testing.expectEqual(sa.start, sb.start);
                try std.testing.expectEqual(sa.end, sb.end);
                try std.testing.expectEqual(sa.pattern_id, sb.pattern_id);
            }
        }
    }
};

/// Controlled Zig 0.17.1 `*std.Io.Reader` yielding at most `max_chunk` bytes per stream call.
/// Supports optional failure injection via `fail_at_call` to verify `SoftError.read_failed`.
pub const ChunkedReader = struct {
    data: []const u8,
    pos: usize = 0,
    max_chunk: usize,
    read_calls: usize = 0,
    fail_at_call: ?usize = null,
    interface: std.Io.Reader,

    pub fn init(data: []const u8, max_chunk: usize, buf: []u8) ChunkedReader {
        return .{
            .data = data,
            .max_chunk = @max(1, max_chunk),
            .interface = .{
                .vtable = &.{ .stream = stream },
                .buffer = buf,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *ChunkedReader = @alignCast(@fieldParentPtr("interface", r));
        self.read_calls += 1;
        if (self.fail_at_call) |fail_idx| {
            if (self.read_calls >= fail_idx) return error.ReadFailed;
        }
        if (self.pos >= self.data.len) return error.EndOfStream;
        const rem = self.data.len - self.pos;
        const max_n = @min(rem, self.max_chunk);
        const slice = limit.sliceConst(self.data[self.pos .. self.pos + max_n]);
        if (slice.len == 0) return 0;
        const written = try w.write(slice);
        self.pos += written;
        return written;
    }
};

/// Wrapping allocator counting heap allocations to verify zero-allocation steady-state `Scratch` reuse.
pub const CountingAllocator = struct {
    child: std.mem.Allocator,
    alloc_calls: usize = 0,
    resize_calls: usize = 0,
    remap_calls: usize = 0,
    free_calls: usize = 0,
    bytes_allocated: usize = 0,

    pub fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    pub fn resetCounts(self: *CountingAllocator) void {
        self.alloc_calls = 0;
        self.resize_calls = 0;
        self.remap_calls = 0;
        self.free_calls = 0;
        self.bytes_allocated = 0;
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const res = self.child.rawAlloc(len, alignment, ret_addr);
        if (res != null) {
            self.alloc_calls += 1;
            self.bytes_allocated += len;
        }
        return res;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.resize_calls += 1;
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.remap_calls += 1;
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.free_calls += 1;
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

/// Arena-backed in-memory `source.Memory` tree mirroring a host directory (for testing `searchTree`).
pub const LoadedMemoryTree = struct {
    arena: std.heap.ArenaAllocator,
    root_node: *const wg.source.Node,
    memory: wg.source.Memory,

    pub fn loadFromDir(gpa: std.mem.Allocator, io: std.Io, dir_path: []const u8) !LoadedMemoryTree {
        var arena = std.heap.ArenaAllocator.init(gpa);
        errdefer arena.deinit();
        const aa = arena.allocator();

        var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
        defer dir.close(io);

        const root = try loadDirRecursive(aa, io, dir, "");
        return .{
            .arena = arena,
            .root_node = root,
            .memory = .{ .root = root },
        };
    }

    pub fn source(self: *LoadedMemoryTree) wg.source.Source {
        return self.memory.source();
    }

    pub fn deinit(self: *LoadedMemoryTree) void {
        self.arena.deinit();
    }

    fn loadDirRecursive(
        aa: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        name: []const u8,
    ) !*const wg.source.Node {
        var children: std.ArrayList(*const wg.source.Node) = .empty;
        var scratch: [wg.walk_list.buffer_len]u8 align(@alignOf(usize)) = undefined;
        var lister = wg.walk_list.Lister.init(dir, &scratch);
        var entries: [64]std.Io.Dir.Entry = undefined;

        while (true) {
            const n = try lister.fill(io, &entries);
            if (n == 0) break;
            for (entries[0..n]) |ent| {
                const name_copy = try aa.dupe(u8, ent.name);
                switch (ent.kind) {
                    .directory => {
                        var sub = try dir.openDir(io, ent.name, .{ .iterate = true });
                        defer sub.close(io);
                        const child_dir = try loadDirRecursive(aa, io, sub, name_copy);
                        try children.append(aa, child_dir);
                    },
                    .file => {
                        const data = try dir.readFileAlloc(io, ent.name, aa, .limited(4 * 1024 * 1024));
                        const fnode = try aa.create(wg.source.Node);
                        fnode.* = .{
                            .name = name_copy,
                            .kind = .file,
                            .bytes = data,
                        };
                        try children.append(aa, fnode);
                    },
                    else => {},
                }
            }
        }

        // Sort children deterministically by name for reproducible tree traversal
        std.mem.sort(*const wg.source.Node, children.items, {}, struct {
            fn lessThan(_: void, a: *const wg.source.Node, b: *const wg.source.Node) bool {
                return std.mem.order(u8, a.name, b.name) == .lt;
            }
        }.lessThan);

        const dnode = try aa.create(wg.source.Node);
        dnode.* = .{
            .name = name,
            .kind = .directory,
            .children = try children.toOwnedSlice(aa),
        };
        return dnode;
    }
};
