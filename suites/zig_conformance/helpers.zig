//! Shared test helpers for the Zig conformance & service-API test suite.
//!
//! Provides:
//! - Fixture I/O (`readFixture`, `readOptionalFile`)
//! - Ground-truth `ExpectedCounts` loader for `corpus/fixtures/expected_counts.json`
//! - `CountEventSink` and owned `EventRecorder` with full-field stream/reverse/pull comparison
//! - Adversarial `ChunkedReader` (`*std.Io.Reader`) with fault injection
//! - Scripted `LiveMockReader` and deterministic `StepClock` for `live`/`heartbeat`/`deadline` tests
//! - `assertEightWayEquivalence` differential oracle across all 8 public search APIs
//! - `CountingAllocator` for zero-allocation steady-state `Scratch` assertions
//! - `LoadedMemoryTree` in-memory `source.Memory` directory loader for `searchTree`

const std = @import("std");
const wg = @import("libwebgrep");

pub const max_fixture_bytes: usize = 64 * 1024 * 1024;
pub const expected_counts_path: []const u8 = "corpus/fixtures/expected_counts.json";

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

/// Ground-truth JSON loader for `corpus/fixtures/expected_counts.json`.
/// Uses dynamic `std.json.Value` traversal so newly added fixture keys parse without schema churn.
pub const ExpectedCounts = struct {
    allocator: std.mem.Allocator,
    raw: []u8,
    parsed: std.json.Parsed(std.json.Value),

    pub fn load(allocator: std.mem.Allocator, io: std.Io) !ExpectedCounts {
        const raw = try readFixture(allocator, io, expected_counts_path);
        errdefer allocator.free(raw);
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        return .{
            .allocator = allocator,
            .raw = raw,
            .parsed = parsed,
        };
    }

    pub fn deinit(self: *ExpectedCounts) void {
        self.parsed.deinit();
        self.allocator.free(self.raw);
    }

    pub fn resolve(self: *const ExpectedCounts, path: []const []const u8) !std.json.Value {
        var cur = self.parsed.value;
        for (path) |key| {
            switch (cur) {
                .object => |obj| {
                    cur = obj.get(key) orelse return error.ExpectedCountKeyNotFound;
                },
                else => return error.ExpectedCountInvalidType,
            }
        }
        return cur;
    }

    pub fn getU64(self: *const ExpectedCounts, path: []const []const u8) !u64 {
        const val = try self.resolve(path);
        return switch (val) {
            .integer => |i| if (i >= 0) @intCast(i) else return error.ExpectedCountInvalidType,
            else => return error.ExpectedCountInvalidType,
        };
    }

    pub fn getBool(self: *const ExpectedCounts, path: []const []const u8) !bool {
        const val = try self.resolve(path);
        return switch (val) {
            .bool => |b| b,
            else => return error.ExpectedCountInvalidType,
        };
    }

    pub fn getString(self: *const ExpectedCounts, path: []const []const u8) ![]const u8 {
        const val = try self.resolve(path);
        return switch (val) {
            .string => |s| s,
            else => return error.ExpectedCountInvalidType,
        };
    }

    /// Returns a freshly allocated slice of borrowed string slices from the JSON tree.
    /// Caller frees the outer slice with `allocator.free(...)`.
    pub fn getStringSlice(self: *const ExpectedCounts, allocator: std.mem.Allocator, path: []const []const u8) ![][]const u8 {
        const val = try self.resolve(path);
        const arr = switch (val) {
            .array => |a| a,
            else => return error.ExpectedCountInvalidType,
        };
        const out = try allocator.alloc([]const u8, arr.items.len);
        errdefer allocator.free(out);
        for (arr.items, out) |item, *dst| {
            dst.* = switch (item) {
                .string => |s| s,
                else => return error.ExpectedCountInvalidType,
            };
        }
        return out;
    }

    /// Returns a freshly allocated slice of u64 values from a JSON array.
    pub fn getU64Slice(self: *const ExpectedCounts, allocator: std.mem.Allocator, path: []const []const u8) ![]u64 {
        const val = try self.resolve(path);
        const arr = switch (val) {
            .array => |a| a,
            else => return error.ExpectedCountInvalidType,
        };
        const out = try allocator.alloc(u64, arr.items.len);
        errdefer allocator.free(out);
        for (arr.items, out) |item, *dst| {
            dst.* = switch (item) {
                .integer => |i| if (i >= 0) @intCast(i) else return error.ExpectedCountInvalidType,
                else => return error.ExpectedCountInvalidType,
            };
        }
        return out;
    }

    /// Reads `<category>.<fixture>.counts.<needle>` from `expected_counts.json`.
    pub fn fixtureCount(self: *const ExpectedCounts, category: []const u8, fixture: []const u8, needle: []const u8) !u64 {
        return self.getU64(&.{ category, fixture, "counts", needle });
    }

    /// Reads `<category>.<fixture>.line_count` from `expected_counts.json`.
    pub fn fixtureLineCount(self: *const ExpectedCounts, category: []const u8, fixture: []const u8) !u64 {
        return self.getU64(&.{ category, fixture, "line_count" });
    }

    pub fn expectFixtureCount(
        self: *const ExpectedCounts,
        category: []const u8,
        fixture: []const u8,
        needle: []const u8,
        actual: u64,
    ) !void {
        const expected = try self.fixtureCount(category, fixture, needle);
        try std.testing.expectEqual(expected, actual);
    }

    pub fn expectFixtureLineCount(
        self: *const ExpectedCounts,
        category: []const u8,
        fixture: []const u8,
        actual: u64,
    ) !void {
        const expected = try self.fixtureLineCount(category, fixture);
        try std.testing.expectEqual(expected, actual);
    }
};

/// Minimal service `Event` sink counting events without retaining line payloads.
pub const CountEventSink = struct {
    begins: u64 = 0,
    matches: u64 = 0,
    contexts: u64 = 0,
    context_breaks: u64 = 0,
    progress_events: u64 = 0,
    heartbeats: u64 = 0,
    ends: u64 = 0,
    summaries: u64 = 0,
    last_end: ?wg.EndEvent = null,
    last_summary: ?wg.Summary = null,

    pub fn event(self: *CountEventSink, ev: wg.Event) wg.Flow {
        switch (ev) {
            .begin => self.begins += 1,
            .match => self.matches += 1,
            .context => self.contexts += 1,
            .context_break => self.context_breaks += 1,
            .progress => self.progress_events += 1,
            .heartbeat => self.heartbeats += 1,
            .end => |e| {
                self.ends += 1;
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
            .summary => |s| {
                self.summaries += 1;
                self.last_summary = .{
                    .source_id = "",
                    .elapsed = s.elapsed,
                    .searches = s.searches,
                    .searches_with_match = s.searches_with_match,
                    .bytes_searched = s.bytes_searched,
                    .bytes_printed = s.bytes_printed,
                    .matched_lines = s.matched_lines,
                    .matches = s.matches,
                    .bytes_read_raw = s.bytes_read_raw,
                    .sources_failed = s.sources_failed,
                };
            },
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

/// Service `Event` sink copying all delivered lines, spans, context, progress, heartbeat,
/// end, and summary metadata into owned memory for strict assertions.
pub const EventRecorder = struct {
    allocator: std.mem.Allocator,
    begin_count: u64 = 0,
    end_count: u64 = 0,
    summary_count: u64 = 0,
    context_breaks: u64 = 0,
    progress_count: u64 = 0,
    heartbeat_count: u64 = 0,
    match_lines: std.ArrayList(RecordedLine) = .empty,
    context_lines: std.ArrayList(RecordedLine) = .empty,
    progress_bytes: std.ArrayList(u64) = .empty,
    last_end: ?wg.EndEvent = null,
    last_summary: ?wg.Summary = null,
    oom: bool = false,

    pub fn init(allocator: std.mem.Allocator) EventRecorder {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *EventRecorder) void {
        for (self.match_lines.items) |*l| l.deinit(self.allocator);
        self.match_lines.deinit(self.allocator);
        for (self.context_lines.items) |*l| l.deinit(self.allocator);
        self.context_lines.deinit(self.allocator);
        self.progress_bytes.deinit(self.allocator);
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

    fn copyPullLine(self: *EventRecorder, pev: wg.PullEvent) !RecordedLine {
        const sid = try self.allocator.dupe(u8, pev.source_id);
        errdefer self.allocator.free(sid);
        const bytes = try self.allocator.dupe(u8, pev.bytes);
        errdefer self.allocator.free(bytes);
        // PullEvent carries raw `bytes` (not lossy `text`); keep empty slice so pull checks skip `text`.
        const text = try self.allocator.dupe(u8, "");
        errdefer self.allocator.free(text);
        const rep = if (pev.replaced) |r| try self.allocator.dupe(u8, r) else null;
        errdefer if (rep) |r| self.allocator.free(r);
        const spans = try self.allocator.alloc(RecordedSpan, pev.spans.len);
        errdefer self.allocator.free(spans);
        for (pev.spans, spans) |m, *dst| {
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
            .line_number = pev.line_number,
            .line_number_known = pev.line_number_known,
            .column = pev.column,
            .u16_column = pev.u16_column,
            .absolute_offset = pev.absolute_offset,
            .raw_offset = pev.raw_offset,
            .bytes = bytes,
            .text = text,
            .replaced = rep,
            .spans = spans,
            .truncated = pev.truncated,
            .line_len = pev.line_len,
            .window_start = pev.window_start,
            .binary_status = pev.binary_status,
        };
    }

    pub fn recordPullEvent(self: *EventRecorder, pev: wg.PullEvent) !void {
        switch (pev.kind) {
            .begin => self.begin_count += 1,
            .match => {
                const copy = try self.copyPullLine(pev);
                errdefer {
                    var tmp = copy;
                    tmp.deinit(self.allocator);
                }
                try self.match_lines.append(self.allocator, copy);
            },
            .context => {
                const copy = try self.copyPullLine(pev);
                errdefer {
                    var tmp = copy;
                    tmp.deinit(self.allocator);
                }
                try self.context_lines.append(self.allocator, copy);
            },
            .context_break => self.context_breaks += 1,
            .progress => {
                self.progress_count += 1;
                try self.progress_bytes.append(self.allocator, pev.bytes_searched);
            },
            .heartbeat => self.heartbeat_count += 1,
            .end => {
                self.end_count += 1;
                self.last_end = .{
                    .source_id = "",
                    .binary_status = pev.binary_status,
                    .binary_offset = pev.binary_offset,
                    .matched_lines = pev.matched_lines,
                    .matches = pev.matches,
                    .bytes_read = pev.bytes_read,
                    .outcome = pev.outcome,
                    .limit_hit = pev.limit_hit,
                    .partial = pev.partial,
                    .resume_at = pev.resume_at,
                    .soft_error = pev.soft_error,
                };
            },
            .summary => {
                self.summary_count += 1;
                self.last_summary = .{
                    .source_id = "",
                    .elapsed = pev.elapsed,
                    .searches = pev.searches,
                    .searches_with_match = pev.searches_with_match,
                    .bytes_searched = pev.bytes_searched,
                    .bytes_printed = pev.bytes_printed,
                    .matched_lines = pev.matched_lines,
                    .matches = pev.matches,
                    .bytes_read_raw = pev.bytes_read_raw,
                    .sources_failed = pev.sources_failed,
                };
            },
        }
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
            .progress => |p| {
                self.progress_count += 1;
                self.progress_bytes.append(self.allocator, p.bytes_searched) catch {
                    self.oom = true;
                    return .stop;
                };
            },
            .heartbeat => self.heartbeat_count += 1,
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
            .summary => |s| {
                self.summary_count += 1;
                self.last_summary = .{
                    .source_id = "",
                    .elapsed = s.elapsed,
                    .searches = s.searches,
                    .searches_with_match = s.searches_with_match,
                    .bytes_searched = s.bytes_searched,
                    .bytes_printed = s.bytes_printed,
                    .matched_lines = s.matched_lines,
                    .matches = s.matches,
                    .bytes_read_raw = s.bytes_read_raw,
                    .sources_failed = s.sources_failed,
                };
            },
        }
        return .cont;
    }

    pub const CompareOpts = struct {
        check_line_number: bool = true,
        check_text: bool = true,
        check_raw_offset: bool = true,
    };

    pub fn expectEqualLine(a: RecordedLine, b: RecordedLine, opts: CompareOpts) !void {
        if (opts.check_line_number) {
            try std.testing.expectEqual(a.line_number, b.line_number);
            try std.testing.expectEqual(a.line_number_known, b.line_number_known);
        }
        try std.testing.expectEqual(a.absolute_offset, b.absolute_offset);
        if (opts.check_raw_offset) {
            try std.testing.expectEqual(a.raw_offset, b.raw_offset);
        }
        try std.testing.expectEqual(a.column, b.column);
        try std.testing.expectEqual(a.u16_column, b.u16_column);
        try std.testing.expectEqualStrings(a.bytes, b.bytes);
        if (opts.check_text) {
            try std.testing.expectEqualStrings(a.text, b.text);
        }
        if (a.replaced) |ra| {
            const rb = b.replaced orelse return error.ExpectedReplacement;
            try std.testing.expectEqualStrings(ra, rb);
        } else {
            try std.testing.expect(b.replaced == null);
        }
        try std.testing.expectEqual(a.truncated, b.truncated);
        try std.testing.expectEqual(a.line_len, b.line_len);
        try std.testing.expectEqual(a.window_start, b.window_start);
        try std.testing.expectEqual(a.binary_status, b.binary_status);
        try std.testing.expectEqual(a.spans.len, b.spans.len);
        for (a.spans, b.spans) |sa, sb| {
            try std.testing.expectEqual(sa.start, sb.start);
            try std.testing.expectEqual(sa.end, sb.end);
            try std.testing.expectEqual(sa.u16_start, sb.u16_start);
            try std.testing.expectEqual(sa.u16_end, sb.u16_end);
            try std.testing.expectEqual(sa.pattern_id, sb.pattern_id);
        }
    }

    /// Asserts two recorded event streams produced identical match lines across all line & span fields
    /// (`line_number`, `line_number_known`, `absolute_offset`, `raw_offset`, `column`, `u16_column`,
    /// `bytes`, `text`, `replaced`, `truncated`, `line_len`, `window_start`, `binary_status`, and
    /// span `start`/`end`/`u16_start`/`u16_end`/`pattern_id`).
    pub fn expectEqualMatches(expected: *const EventRecorder, actual: *const EventRecorder) !void {
        try std.testing.expect(!expected.oom);
        try std.testing.expect(!actual.oom);
        try std.testing.expectEqual(expected.match_lines.items.len, actual.match_lines.items.len);
        for (expected.match_lines.items, actual.match_lines.items) |a, b| {
            try expectEqualLine(a, b, .{});
        }
    }

    /// Asserts full stream equivalence: matches, context lines, context breaks, lifecycle counts,
    /// `EndEvent` stats, and `Summary` stats.
    pub fn expectEqualStream(expected: *const EventRecorder, actual: *const EventRecorder, opts: CompareOpts) !void {
        try std.testing.expect(!expected.oom);
        try std.testing.expect(!actual.oom);
        try std.testing.expectEqual(expected.begin_count, actual.begin_count);
        try std.testing.expectEqual(expected.end_count, actual.end_count);
        try std.testing.expectEqual(expected.summary_count, actual.summary_count);
        try std.testing.expectEqual(expected.context_breaks, actual.context_breaks);

        try std.testing.expectEqual(expected.match_lines.items.len, actual.match_lines.items.len);
        for (expected.match_lines.items, actual.match_lines.items) |a, b| {
            try expectEqualLine(a, b, opts);
        }
        try std.testing.expectEqual(expected.context_lines.items.len, actual.context_lines.items.len);
        for (expected.context_lines.items, actual.context_lines.items) |a, b| {
            try expectEqualLine(a, b, opts);
        }

        if (expected.last_end) |ea| {
            const eb = actual.last_end orelse return error.ExpectedEndEvent;
            try std.testing.expectEqual(ea.matched_lines, eb.matched_lines);
            try std.testing.expectEqual(ea.matches, eb.matches);
            try std.testing.expectEqual(ea.outcome, eb.outcome);
            try std.testing.expectEqual(ea.limit_hit, eb.limit_hit);
            try std.testing.expectEqual(ea.partial, eb.partial);
            try std.testing.expectEqual(ea.binary_status, eb.binary_status);
            try std.testing.expectEqual(ea.binary_offset, eb.binary_offset);
            try std.testing.expectEqual(ea.soft_error, eb.soft_error);
        } else {
            try std.testing.expect(actual.last_end == null);
        }

        if (expected.last_summary) |sa| {
            const sb = actual.last_summary orelse return error.ExpectedSummaryEvent;
            try std.testing.expectEqual(sa.searches, sb.searches);
            try std.testing.expectEqual(sa.searches_with_match, sb.searches_with_match);
            try std.testing.expectEqual(sa.matched_lines, sb.matched_lines);
            try std.testing.expectEqual(sa.matches, sb.matches);
            try std.testing.expectEqual(sa.sources_failed, sb.sources_failed);
        } else {
            try std.testing.expect(actual.last_summary == null);
        }
    }

    /// Asserts `reverse.match_lines` is the exact reverse of `forward.match_lines` across offsets,
    /// columns, UTF-16 columns, bytes, text, replacement, and all span fields.
    pub fn expectEqualReverseMatches(forward: *const EventRecorder, reverse: *const EventRecorder) !void {
        try std.testing.expect(!forward.oom);
        try std.testing.expect(!reverse.oom);
        const n = forward.match_lines.items.len;
        try std.testing.expectEqual(n, reverse.match_lines.items.len);
        for (0..n) |i| {
            const fwd_item = forward.match_lines.items[n - 1 - i];
            const rev_item = reverse.match_lines.items[i];
            try expectEqualLine(fwd_item, rev_item, .{ .check_line_number = false });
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

/// Deterministic monotonic clock hook for `time_budget_ns` (`LimitHit.deadline`) and `idle_timeout_ns` (`Event.heartbeat`).
pub const StepClock = struct {
    ticks: i128 = 0,
    step_ns: i128 = 10_000_000,
    calls: usize = 0,

    pub fn now(ctx: ?*anyopaque) i128 {
        const self: *StepClock = @ptrCast(@alignCast(ctx.?));
        const cur = self.ticks;
        self.ticks += self.step_ns;
        self.calls += 1;
        return cur;
    }
};

/// Scripted `*std.Io.Reader` for testing `SearchConfig.live` streaming, `idle_timeout_ns` heartbeats,
/// and `live_closed` clean EOF termination.
///
/// Each element of `chunks` is delivered in order:
/// - A non-empty chunk yields its bytes (respecting `limit`).
/// - An empty chunk `""` returns `error.EndOfStream` once (causing `readSliceShort` to return 0,
///   which `libwebgrep` treats as an idle poll on a live stream) and advances to the next entry.
/// - Once all chunks are exhausted, if `close_on_exhaust` is true and `live_closed` is non-null,
///   `live_closed` is set to `true` before returning `error.EndOfStream`.
pub const LiveMockReader = struct {
    chunks: []const []const u8,
    idx: usize = 0,
    chunk_off: usize = 0,
    live_closed: ?*std.atomic.Value(bool) = null,
    close_on_exhaust: bool = true,
    read_calls: usize = 0,
    idle_polls: usize = 0,
    interface: std.Io.Reader,

    pub fn init(
        chunks: []const []const u8,
        buf: []u8,
        live_closed: ?*std.atomic.Value(bool),
        close_on_exhaust: bool,
    ) LiveMockReader {
        return .{
            .chunks = chunks,
            .live_closed = live_closed,
            .close_on_exhaust = close_on_exhaust,
            .interface = .{
                .vtable = &.{ .stream = stream },
                .buffer = buf,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *LiveMockReader = @alignCast(@fieldParentPtr("interface", r));
        self.read_calls += 1;
        if (self.idx >= self.chunks.len) {
            if (self.close_on_exhaust) {
                if (self.live_closed) |flag| flag.store(true, .release);
            }
            return error.EndOfStream;
        }
        const cur = self.chunks[self.idx];
        if (cur.len == 0) {
            self.idx += 1;
            self.chunk_off = 0;
            self.idle_polls += 1;
            return error.EndOfStream;
        }
        const slice = limit.sliceConst(cur[self.chunk_off..]);
        if (slice.len == 0) return 0;
        const written = try w.write(slice);
        self.chunk_off += written;
        if (self.chunk_off >= cur.len) {
            self.idx += 1;
            self.chunk_off = 0;
        }
        return written;
    }
};

/// Differential 8-way API equivalence oracle over an in-memory `haystack`.
/// Verifies identical match/context/span/offset/summary results across:
///   1. `searchSourceSlice` (reference)
///   2. `searchSource` via `ChunkedReader(chunk_size)`
///   3. `searchSourceRange` via `RandomAccess.fromSlice` (`0..null`)
///   4. `searchSourceReverseSlice` (exact reverse order when context/multiline/passthru disabled)
///   5. `searchSourceSliceParallel` (`workers = 2`, when context/multiline/passthru disabled)
///   6. `openSourcePull`
///   7. `openReaderPull` via `ChunkedReader(chunk_size)`
///   8. `Flow.pause` + `resumeSourceSlice` (pausing on every match line; `begin` emitted once)
pub fn assertEightWayEquivalence(
    allocator: std.mem.Allocator,
    io: std.Io,
    haystack: []const u8,
    matcher: anytype,
    config: wg.SearchConfig,
    chunk_size: usize,
) !wg.Result {
    var base_cfg = config;
    if (base_cfg.allocator == null) base_cfg.allocator = allocator;

    // 1. Reference: searchSourceSlice
    var rec_slice = EventRecorder.init(allocator);
    defer rec_slice.deinit();
    const res_slice = try wg.searchSourceSlice(EventRecorder, &rec_slice, "eq8", haystack, matcher, base_cfg);

    // 2. Streaming searchSource with ChunkedReader
    {
        var rbuf: [64]u8 = undefined;
        var chunked = ChunkedReader.init(haystack, chunk_size, &rbuf);
        var stream_cfg = base_cfg;
        if (stream_cfg.buffer_size == wg.SearchConfig.default_buffer_size) {
            stream_cfg.buffer_size = 512;
        }
        var rec_stream = EventRecorder.init(allocator);
        defer rec_stream.deinit();
        const res_stream = try wg.searchSource(EventRecorder, allocator, &rec_stream, &chunked.interface, "eq8", matcher, stream_cfg);
        try std.testing.expectEqual(res_slice.matched_lines, res_stream.matched_lines);
        try std.testing.expectEqual(res_slice.matches, res_stream.matches);
        try EventRecorder.expectEqualStream(&rec_slice, &rec_stream, .{});
    }

    // 3. RandomAccess searchSourceRange(0..null)
    {
        const hay_ro: []const u8 = haystack;
        const ra = wg.RandomAccess.fromSlice(&hay_ro);
        var rec_range = EventRecorder.init(allocator);
        defer rec_range.deinit();
        const res_range = try wg.searchSourceRange(EventRecorder, allocator, &rec_range, ra, .{ .start = 0, .end = null }, "eq8", matcher, base_cfg);
        try std.testing.expectEqual(res_slice.matched_lines, res_range.matched_lines);
        try std.testing.expectEqual(res_slice.matches, res_range.matches);
        try EventRecorder.expectEqualStream(&rec_slice, &rec_range, .{});
    }

    const has_context = base_cfg.context > 0 or (base_cfg.before orelse 0) > 0 or (base_cfg.after orelse 0) > 0;
    const is_plain_forward = !has_context and !base_cfg.multiline and !base_cfg.passthru;

    // 4. Reverse searchSourceReverseSlice (exact reverse order)
    if (is_plain_forward) {
        var rec_rev = EventRecorder.init(allocator);
        defer rec_rev.deinit();
        const res_rev = try wg.searchSourceReverseSlice(EventRecorder, &rec_rev, "eq8", haystack, matcher, base_cfg);
        try std.testing.expectEqual(res_slice.matched_lines, res_rev.matched_lines);
        try std.testing.expectEqual(res_slice.matches, res_rev.matches);
        try EventRecorder.expectEqualReverseMatches(&rec_slice, &rec_rev);
    }

    // 5. Intra-source parallel searchSourceSliceParallel (2 workers)
    if (is_plain_forward) {
        var rec_par = EventRecorder.init(allocator);
        defer rec_par.deinit();
        const par_opts = wg.ParallelOptions{
            .workers = 2,
            .chunk_size = 4096,
            .min_parallel_bytes = 256,
        };
        const res_par = try wg.searchSourceSliceParallel(EventRecorder, allocator, io, &rec_par, "eq8", haystack, matcher, base_cfg, par_opts);
        try std.testing.expectEqual(res_slice.matched_lines, res_par.matched_lines);
        try std.testing.expectEqual(res_slice.matches, res_par.matches);
        try EventRecorder.expectEqualStream(&rec_slice, &rec_par, .{});
    }

    // 6. Pull iterator: openSourcePull
    {
        var spull = wg.openSourcePull(allocator, matcher, "eq8", haystack, base_cfg);
        defer spull.deinit();
        var rec_spull = EventRecorder.init(allocator);
        defer rec_spull.deinit();
        while (try spull.next()) |pev| {
            try rec_spull.recordPullEvent(pev);
        }
        try EventRecorder.expectEqualStream(&rec_slice, &rec_spull, .{ .check_text = false });
    }

    // 7. Streaming pull iterator: openReaderPull via ChunkedReader
    {
        var rbuf: [64]u8 = undefined;
        var chunked = ChunkedReader.init(haystack, chunk_size, &rbuf);
        var stream_cfg = base_cfg;
        if (stream_cfg.buffer_size == wg.SearchConfig.default_buffer_size) {
            stream_cfg.buffer_size = 512;
        }
        var rpull = try wg.openReaderPull(allocator, matcher, "eq8", &chunked.interface, stream_cfg);
        defer rpull.deinit();
        var rec_rpull = EventRecorder.init(allocator);
        defer rec_rpull.deinit();
        while (try rpull.next()) |pev| {
            try rec_rpull.recordPullEvent(pev);
        }
        try EventRecorder.expectEqualStream(&rec_slice, &rec_rpull, .{ .check_text = false });
    }

    // 8. Flow.pause + resumeSourceSlice (pause on every match line)
    if (is_plain_forward and base_cfg.encoding == .auto and base_cfg.compression == .none) {
        const PauseRecorder = struct {
            inner: EventRecorder,

            pub fn event(self: *@This(), ev: wg.Event) wg.Flow {
                const flow = self.inner.event(ev);
                if (flow != .cont) return flow;
                return if (ev == .match) .pause else .cont;
            }
        };
        var pr = PauseRecorder{ .inner = EventRecorder.init(allocator) };
        defer pr.inner.deinit();

        var res_p = try wg.searchSourceSlice(PauseRecorder, &pr, "eq8", haystack, matcher, base_cfg);
        var steps: usize = 0;
        const max_steps = rec_slice.match_lines.items.len + 16;
        while (res_p.paused) : (steps += 1) {
            try std.testing.expect(steps < max_steps);
            res_p = try wg.resumeSourceSlice(PauseRecorder, &pr, "eq8", haystack, matcher, base_cfg, res_p);
        }
        try std.testing.expectEqual(@as(u64, 1), pr.inner.begin_count);
        try std.testing.expectEqual(@as(u64, 1), pr.inner.end_count);
        try std.testing.expectEqual(@as(u64, 1), pr.inner.summary_count);
        try EventRecorder.expectEqualStream(&rec_slice, &pr.inner, .{});
    }

    return res_slice;
}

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

test "helpers: ExpectedCounts, LiveMockReader, and 8-way equivalence self-check" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. ExpectedCounts loader
    var expected = try ExpectedCounts.load(gpa, io);
    defer expected.deinit();
    try std.testing.expectEqual(@as(u64, 18), try expected.fixtureLineCount("encodings", "utf8_multilingual.txt"));
    try std.testing.expectEqual(@as(u64, 3), try expected.fixtureCount("encodings", "utf8_multilingual.txt", "Kelvin"));

    // 2. 8-way equivalence helper across Finder & Regex
    const doc =
        "line 1 alpha\n" ++
        "line 2 TARGET \u{1F600} match one\n" ++
        "line 3 beta\n" ++
        "line 4 TARGET match two\n";
    var f = try wg.Finder.init("TARGET", .{});
    const res = try assertEightWayEquivalence(gpa, io, doc, &f, .{}, 7);
    try std.testing.expectEqual(@as(u64, 2), res.matched_lines);

    // 3. LiveMockReader + StepClock heartbeat + clean live_closed termination
    var closed = std.atomic.Value(bool).init(false);
    const chunks = [_][]const u8{
        "first TARGET line\n",
        "",
        "",
        "second TARGET line\n",
    };
    var lbuf: [64]u8 = undefined;
    var live = LiveMockReader.init(&chunks, &lbuf, &closed, true);
    var clk = StepClock{ .step_ns = 20_000_000 };
    var rec = EventRecorder.init(gpa);
    defer rec.deinit();
    const lres = try wg.searchSource(EventRecorder, gpa, &rec, &live.interface, "live", &f, .{
        .live = true,
        .idle_timeout_ns = 10_000_000,
        .live_closed = &closed,
        .clock = StepClock.now,
        .clock_ctx = &clk,
        .buffer_size = 64,
    });
    try std.testing.expectEqual(@as(u64, 2), lres.matched_lines);
    try std.testing.expect(rec.heartbeat_count >= 1);
    try std.testing.expect(closed.load(.acquire));
}

