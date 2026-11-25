//! Conformance Tests: Domain 6 (Walk Building Blocks, `walk_tree` & `walk_tree_extended`,
//! full `TreeConfig`, `walk_file_id` Symlink-Cycle Guard, `Scheduler`/`walk_deque`,
//! Intra-Source Parallel `searchSourceSliceParallel`/`searchParallelAt`/`searchSourceParallelAt`)
//! and Domain 7 (8-Way API Equivalence, Chunk-Boundary Invariance across Encodings/Codecs/Context/Multiline,
//! `Flow` Pause/Resume/SkipTo/Stop, `ByteRange`/`LineNumberMode`/`seek_input`/`read_at`/`stream_offset`,
//! `live` + `heartbeat`, `progress_interval`, Budgets/`BudgetExceeded`/`BufferLimit`/`DecodeLimit`/`close_input`,
//! `probeLineAtBuf` Truncation, `AnySink`/`anyVtable` & Legacy Entry Points, `NgramBloom.merge`/CRC32 Corrupt,
//! Multi-Threaded Shared-Matcher Stress, Live Cross-Thread `CancelToken`, and OOM Fault Injection).

const builtin = @import("builtin");
const std = @import("std");
const wg = @import("libwebgrep");
const helpers = @import("helpers.zig");

/// Collects unique `source_id` strings from `.begin` or `.match` events to verify exact file visitation.
const SourceSetSink = struct {
    allocator: std.mem.Allocator,
    seen_begins: std.StringHashMapUnmanaged(void) = .empty,
    seen_matches: std.StringHashMapUnmanaged(void) = .empty,
    match_count: u64 = 0,
    oom: bool = false,

    fn init(allocator: std.mem.Allocator) SourceSetSink {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *SourceSetSink) void {
        var it1 = self.seen_begins.keyIterator();
        while (it1.next()) |k| self.allocator.free(k.*);
        self.seen_begins.deinit(self.allocator);
        var it2 = self.seen_matches.keyIterator();
        while (it2.next()) |k| self.allocator.free(k.*);
        self.seen_matches.deinit(self.allocator);
    }

    fn addUnique(self: *SourceSetSink, map: *std.StringHashMapUnmanaged(void), key: []const u8) void {
        if (map.contains(key)) return;
        const copy = self.allocator.dupe(u8, key) catch {
            self.oom = true;
            return;
        };
        map.put(self.allocator, copy, {}) catch {
            self.allocator.free(copy);
            self.oom = true;
        };
    }

    pub fn event(self: *SourceSetSink, ev: wg.Event) wg.Flow {
        switch (ev) {
            .begin => |b| self.addUnique(&self.seen_begins, b.source_id),
            .match => |le| {
                self.match_count += 1;
                self.addUnique(&self.seen_matches, le.source_id);
            },
            else => {},
        }
        return if (self.oom) .stop else .cont;
    }
};

// ============================================================================
// Domain 6: Walk Building Blocks, Virtual Tree Search, Scheduler & Parallel
// ============================================================================

test "Domain 6: walk_types (172 built-in types), walk_glob, and layered walk_ignore" {
    const gpa = std.testing.allocator;

    // 1. walk_types: exact 172 built-in types, sorted order, key extensions, custom override
    try std.testing.expectEqual(@as(usize, 172), wg.walk_types.builtin.len);
    for (1..wg.walk_types.builtin.len) |i| {
        try std.testing.expect(std.mem.order(u8, wg.walk_types.builtin[i - 1].name, wg.walk_types.builtin[i].name) == .lt);
    }
    const key_types = [_][]const u8{
        "zig",      "rust",       "c",    "cpp",  "py", "ts",   "js",   "json",
        "markdown", "dockerfile", "make", "lock", "sh", "zstd", "gzip",
    };
    for (key_types) |tname| {
        const found = wg.walk_types.find(tname) orelse return error.MissingBuiltinType;
        try std.testing.expect(found.patterns.len > 0);
    }

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const aa = arena.allocator();

    const custom = [_]wg.walk_types.Type{
        .{ .name = "wgcustom", .patterns = &.{ "*.wgc", "WGFile" } },
    };
    try std.testing.expect(wg.walk_types.findInTable(&custom, "wgcustom") != null);
    const type_globs = try wg.walk_types.expandTypesToGlobs(aa, &custom, &.{ "zig", "wgcustom" }, &.{"py"});
    try std.testing.expect(wg.walk_glob.matchGlobs(type_globs, "src/main.zig", "main.zig", false));
    try std.testing.expect(wg.walk_glob.matchGlobs(type_globs, "a/foo.wgc", "foo.wgc", false));
    try std.testing.expect(!wg.walk_glob.matchGlobs(type_globs, "app.py", "app.py", false));

    // 2. walk_glob: nested braces, negation precedence, case-insensitivity, and safety caps
    const compiled = try wg.walk_glob.compileGlobs(aa, &.{ "*.{zig,{c,h}}", "!*.gen.c" }, .{});
    try std.testing.expect(wg.walk_glob.matchGlobs(compiled, "src/core.c", "core.c", false));
    try std.testing.expect(wg.walk_glob.matchGlobs(compiled, "src/core.h", "core.h", false));
    try std.testing.expect(wg.walk_glob.matchGlobs(compiled, "src/main.zig", "main.zig", false));
    try std.testing.expect(!wg.walk_glob.matchGlobs(compiled, "src/foo.gen.c", "foo.gen.c", false));

    const iglobs = try wg.walk_glob.compileGlobs(aa, &.{"*.MD"}, .{ .case_insensitive = true });
    try std.testing.expect(wg.walk_glob.matchGlobs(iglobs, "README.md", "README.md", false));

    try std.testing.expectError(
        error.GlobBraceDepthExceeded,
        wg.walk_glob.compileGlobs(aa, &.{"{a,{b,{c,d}}}"}, .{ .max_brace_depth = 2 }),
    );
    try std.testing.expectError(
        error.GlobTooLong,
        wg.walk_glob.compileGlobs(aa, &.{"aaaaaaaaaa"}, .{ .max_rule_len = 5 }),
    );

    // 3. walk_ignore: compound extensions, !negation, parent/child hierarchy, dir-only finality
    var parent_rules: std.ArrayList(wg.walk_glob.Glob) = .empty;
    try wg.walk_ignore.parseLayerInto(aa, .{
        .gitignore = "*.gen.c\n*.local.log\nbuild/\n!build/keep.txt\n*.bak\n",
    }, .{}, &parent_rules);
    const parent_set = try wg.walk_ignore.build(aa, gpa, null, 0, "", parent_rules.items);

    var child_rules: std.ArrayList(wg.walk_glob.Glob) = .empty;
    try wg.walk_ignore.parseLayerInto(aa, .{
        .gitignore = "!keep.bak\n",
    }, .{}, &child_rules);
    const child_set = try wg.walk_ignore.build(aa, gpa, &parent_set, "sub".len, "", child_rules.items);

    var scratch: [256]u8 = undefined;
    try std.testing.expect(wg.walk_ignore.isIgnored(&parent_set, "src/foo.gen.c", false, &scratch));
    try std.testing.expect(!wg.walk_ignore.isIgnored(&parent_set, "src/foo.c", false, &scratch));
    try std.testing.expect(wg.walk_ignore.isIgnored(&parent_set, "logs/app.local.log", false, &scratch));
    // Once parent directory `build/` is ignored, files inside it cannot be re-included
    try std.testing.expect(wg.walk_ignore.isIgnored(&parent_set, "build/keep.txt", false, &scratch));
    // Nested child .gitignore `!keep.bak` overrides parent `*.bak` while `drop.bak` remains ignored
    try std.testing.expect(wg.walk_ignore.isIgnored(&child_set, "sub/drop.bak", false, &scratch));
    try std.testing.expect(!wg.walk_ignore.isIgnored(&child_set, "sub/keep.bak", false, &scratch));
}

test "Domain 6: Exact walk_tree (13 visible / 7 ignored) & walk_tree_extended + full TreeConfig options" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    // ------------------------------------------------------------------------
    // Part A: Exact ground-truth checks on `corpus/fixtures/walk_tree/`
    // ------------------------------------------------------------------------
    {
        var mem_tree = try helpers.LoadedMemoryTree.loadFromDir(gpa, io, "corpus/fixtures/walk_tree");
        defer mem_tree.deinit();

        const exp_vis_cnt = try ec.getU64(&.{ "walk_tree", "visible_default_count" });
        const exp_needle_cnt = try ec.getU64(&.{ "walk_tree", "needle_in_visible_default" });
        const exp_vis_files = try ec.getStringSlice(gpa, &.{ "walk_tree", "visible_default_files" });
        defer gpa.free(exp_vis_files);
        const exp_ign_files = try ec.getStringSlice(gpa, &.{ "walk_tree", "ignored_files" });
        defer gpa.free(exp_ign_files);
        const exp_dotfiles = try ec.getStringSlice(gpa, &.{ "walk_tree", "dotfiles" });
        defer gpa.free(exp_dotfiles);

        var f_wt = try wg.Finder.init("WALK_TREE_NEEDLE", .{});
        var sset = SourceSetSink.init(gpa);
        defer sset.deinit();
        const sum_def = try wg.searchTree(SourceSetSink, gpa, io, &sset, mem_tree.source(), "", &f_wt, .{
            .respect_gitignore = true,
            .respect_ignore = true,
            .respect_rgignore = true,
            .hidden = false,
        });
        try std.testing.expect(!sset.oom);
        try std.testing.expectEqual(exp_vis_cnt, sum_def.searches);
        try std.testing.expectEqual(exp_needle_cnt, sum_def.matches);
        try std.testing.expectEqual(exp_vis_files.len, sset.seen_begins.count());

        for (exp_vis_files) |vf| {
            try std.testing.expect(sset.seen_begins.contains(vf));
        }
        for (exp_ign_files) |ig| {
            try std.testing.expect(!sset.seen_begins.contains(ig));
        }
        for (exp_dotfiles) |df| {
            try std.testing.expect(!sset.seen_begins.contains(df));
        }

        // Disabling ignore & enabling hidden sees all 13 + 7 + 6 = 26 files
        var s_all = SourceSetSink.init(gpa);
        defer s_all.deinit();
        const sum_all = try wg.searchTree(SourceSetSink, gpa, io, &s_all, mem_tree.source(), "", &f_wt, .{
            .read_ignore = false,
            .hidden = true,
        });
        try std.testing.expectEqual(@as(u64, exp_vis_files.len + exp_ign_files.len + exp_dotfiles.len), sum_all.searches);

        // types & types_not
        var s_zig = SourceSetSink.init(gpa);
        defer s_zig.deinit();
        const sum_zig = try wg.searchTree(SourceSetSink, gpa, io, &s_zig, mem_tree.source(), "", &f_wt, .{
            .types = &.{"zig"},
        });
        try std.testing.expectEqual(@as(u64, 1), sum_zig.searches);
        try std.testing.expect(s_zig.seen_begins.contains("main.zig"));

        var s_not = SourceSetSink.init(gpa);
        defer s_not.deinit();
        const sum_not = try wg.searchTree(SourceSetSink, gpa, io, &s_not, mem_tree.source(), "", &f_wt, .{
            .types_not = &.{ "zig", "py", "c" },
        });
        try std.testing.expect(!s_not.seen_begins.contains("main.zig"));
        try std.testing.expect(!s_not.seen_begins.contains("app.py"));
        try std.testing.expect(!s_not.seen_begins.contains("core.c"));
        try std.testing.expect(!s_not.seen_begins.contains("core.h"));
        try std.testing.expectEqual(exp_vis_cnt - 4, sum_not.searches);

        // custom_types, globs, iglobs, ignore_texts, files=true
        const custom = [_]wg.walk_types.Type{
            .{ .name = "bakonly", .patterns = &.{"*.bak"} },
        };
        var s_ct = SourceSetSink.init(gpa);
        defer s_ct.deinit();
        const sum_ct = try wg.searchTree(SourceSetSink, gpa, io, &s_ct, mem_tree.source(), "", &f_wt, .{
            .custom_types = &custom,
            .types = &.{"bakonly"},
        });
        try std.testing.expectEqual(@as(u64, 1), sum_ct.searches);
        try std.testing.expect(s_ct.seen_begins.contains("sub/keep.bak"));

        var s_glob = SourceSetSink.init(gpa);
        defer s_glob.deinit();
        const sum_glob = try wg.searchTree(SourceSetSink, gpa, io, &s_glob, mem_tree.source(), "", &f_wt, .{
            .globs = &.{ "*.{c,h,rs}", "!core.h" },
        });
        try std.testing.expectEqual(@as(u64, 2), sum_glob.searches);
        try std.testing.expect(s_glob.seen_begins.contains("core.c"));
        try std.testing.expect(s_glob.seen_begins.contains("lib.rs"));
        try std.testing.expect(!s_glob.seen_begins.contains("core.h"));

        var s_iglob = SourceSetSink.init(gpa);
        defer s_iglob.deinit();
        const sum_iglob = try wg.searchTree(SourceSetSink, gpa, io, &s_iglob, mem_tree.source(), "", &f_wt, .{
            .iglobs = &.{ "dockerfile", "makefile" },
        });
        try std.testing.expectEqual(@as(u64, 2), sum_iglob.searches);
        try std.testing.expect(s_iglob.seen_begins.contains("Dockerfile"));
        try std.testing.expect(s_iglob.seen_begins.contains("Makefile"));

        var s_itxt = SourceSetSink.init(gpa);
        defer s_itxt.deinit();
        const sum_itxt = try wg.searchTree(SourceSetSink, gpa, io, &s_itxt, mem_tree.source(), "", &f_wt, .{
            .ignore_texts = &.{"*.rs\n*.ts\n"},
        });
        try std.testing.expectEqual(exp_vis_cnt - 2, sum_itxt.searches);
        try std.testing.expect(!s_itxt.seen_begins.contains("lib.rs"));
        try std.testing.expect(!s_itxt.seen_begins.contains("index.ts"));

        // files = true enumerates all 13 visible paths without requiring pattern hits
        var f_miss = try wg.Finder.init("NEVER_MATCH_ANYTHING_999", .{});
        var s_files = SourceSetSink.init(gpa);
        defer s_files.deinit();
        const sum_files = try wg.searchTree(SourceSetSink, gpa, io, &s_files, mem_tree.source(), "", &f_miss, .{
            .files = true,
        });
        try std.testing.expectEqual(exp_vis_cnt, sum_files.searches);
        try std.testing.expectEqual(@as(usize, @intCast(exp_vis_cnt)), s_files.seen_begins.count());

        // Multi-threaded searchTree (max_concurrency = 4) parity
        var s_par = helpers.CountEventSink{};
        const sum_par = try wg.searchTree(helpers.CountEventSink, gpa, io, &s_par, mem_tree.source(), "", &f_wt, .{
            .max_concurrency = 4,
        });
        try std.testing.expectEqual(sum_def.searches, sum_par.searches);
        try std.testing.expectEqual(sum_def.matched_lines, sum_par.matched_lines);
        try std.testing.expectEqual(sum_def.matches, sum_par.matches);
    }

    // ------------------------------------------------------------------------
    // Part B: Exact ground-truth & TreeConfig limits on `walk_tree_extended/`
    // ------------------------------------------------------------------------
    {
        var ext_tree = try helpers.LoadedMemoryTree.loadFromDir(gpa, io, "corpus/fixtures/walk_tree_extended");
        defer ext_tree.deinit();

        const exp_all_cnt = try ec.getU64(&.{ "walk_tree_extended", "visible_default_all_count" });
        const exp_text_hits = try ec.getU64(&.{ "walk_tree_extended", "needle_in_visible_text_files" });
        const exp_all_files = try ec.getStringSlice(gpa, &.{ "walk_tree_extended", "visible_default_all_files" });
        defer gpa.free(exp_all_files);
        const exp_ign = try ec.getStringSlice(gpa, &.{ "walk_tree_extended", "ignored_files" });
        defer gpa.free(exp_ign);
        const exp_hid = try ec.getStringSlice(gpa, &.{ "walk_tree_extended", "hidden_files" });
        defer gpa.free(exp_hid);

        var f_ext = try wg.Finder.init("WALK_EXT_NEEDLE", .{});
        var s_ext = SourceSetSink.init(gpa);
        defer s_ext.deinit();
        const sum_ext = try wg.searchTree(SourceSetSink, gpa, io, &s_ext, ext_tree.source(), "", &f_ext, .{});
        try std.testing.expectEqual(exp_all_cnt, sum_ext.searches);
        try std.testing.expectEqual(exp_all_files.len, s_ext.seen_begins.count());

        for (exp_all_files) |vf| try std.testing.expect(s_ext.seen_begins.contains(vf));
        for (exp_ign) |ig| try std.testing.expect(!s_ext.seen_begins.contains(ig));
        for (exp_hid) |hf| try std.testing.expect(!s_ext.seen_begins.contains(hf));

        // Explicit verification of tricky visible paths: spaces, Unicode, anchored/negated/.ignore override
        try std.testing.expect(s_ext.seen_matches.contains("dir with spaces/file name.txt"));
        try std.testing.expect(s_ext.seen_matches.contains("unicode_文件.txt"));
        try std.testing.expect(s_ext.seen_matches.contains("negated_root.ignored_ext"));
        try std.testing.expect(s_ext.seen_matches.contains("nested/root_only_ignored.txt"));
        try std.testing.expect(s_ext.seen_matches.contains("unignored_by_dotignore.override_test"));
        try std.testing.expect(s_ext.seen_matches.contains("deep/a/b/c/d/leaf.txt"));
        // visible_binary.bin has WALK_EXT_NEEDLE before NUL, so it also matches once under default .quit!
        try std.testing.expect(sum_ext.matches >= exp_text_hits);

        // max_depth = 3 excludes depth-6 `deep/a/b/c/d/leaf.txt`; max_depth = 8 includes it
        var s_d3 = SourceSetSink.init(gpa);
        defer s_d3.deinit();
        _ = try wg.searchTree(SourceSetSink, gpa, io, &s_d3, ext_tree.source(), "", &f_ext, .{
            .max_depth = 3,
        });
        try std.testing.expect(!s_d3.seen_begins.contains("deep/a/b/c/d/leaf.txt"));
        try std.testing.expect(s_d3.seen_begins.contains("nested/root_only_ignored.txt"));

        // max_filesize = 1024 skips `big_visible.txt` (11365 bytes): excluded from summary.searches and matches
        var s_sz = SourceSetSink.init(gpa);
        defer s_sz.deinit();
        const sum_sz = try wg.searchTree(SourceSetSink, gpa, io, &s_sz, ext_tree.source(), "", &f_ext, .{
            .max_filesize = 1024,
        });
        try std.testing.expectEqual(exp_all_cnt - 1, sum_sz.searches);
        try std.testing.expect(!s_sz.seen_matches.contains("big_visible.txt"));
        try std.testing.expect(s_sz.seen_matches.contains("unicode_文件.txt"));

        // max_entries = 3 caps traversal entries
        var s_ent = SourceSetSink.init(gpa);
        defer s_ent.deinit();
        const sum_ent = try wg.searchTree(SourceSetSink, gpa, io, &s_ent, ext_tree.source(), "", &f_ext, .{
            .max_entries = 3,
        });
        try std.testing.expect(sum_ent.searches <= 3);

        // Parallel searchTree (max_concurrency = 4) parity on walk_tree_extended
        var s_epar = helpers.CountEventSink{};
        const sum_epar = try wg.searchTree(helpers.CountEventSink, gpa, io, &s_epar, ext_tree.source(), "", &f_ext, .{
            .max_concurrency = 4,
        });
        try std.testing.expectEqual(sum_ext.searches, sum_epar.searches);
        try std.testing.expectEqual(sum_ext.matches, sum_epar.matches);
    }

    // ------------------------------------------------------------------------
    // Part C: `skip_git = true` vs `skip_git = false` on synthetic in-memory tree
    // ------------------------------------------------------------------------
    {
        const git_cfg_file = wg.source.Node{ .name = "config", .kind = .file, .bytes = "GIT_INTERNAL_NEEDLE\n" };
        const git_dir = wg.source.Node{ .name = ".git", .kind = .directory, .children = &.{&git_cfg_file} };
        const app_file = wg.source.Node{ .name = "app.txt", .kind = .file, .bytes = "GIT_INTERNAL_NEEDLE\n" };
        const root_node = wg.source.Node{ .name = "", .kind = .directory, .children = &.{ &git_dir, &app_file } };
        var mem = wg.source.Memory{ .root = &root_node };

        var f_git = try wg.Finder.init("GIT_INTERNAL_NEEDLE", .{});
        var s_skip = SourceSetSink.init(gpa);
        defer s_skip.deinit();
        const r_skip = try wg.searchTree(SourceSetSink, gpa, io, &s_skip, mem.source(), "", &f_git, .{
            .hidden = true,
            .skip_git = true,
        });
        try std.testing.expectEqual(@as(u64, 1), r_skip.searches);
        try std.testing.expect(!s_skip.seen_begins.contains(".git/config"));

        var s_noskip = SourceSetSink.init(gpa);
        defer s_noskip.deinit();
        const r_noskip = try wg.searchTree(SourceSetSink, gpa, io, &s_noskip, mem.source(), "", &f_git, .{
            .hidden = true,
            .skip_git = false,
        });
        try std.testing.expectEqual(@as(u64, 2), r_noskip.searches);
        try std.testing.expect(s_noskip.seen_begins.contains(".git/config"));
    }
}

test "Domain 6: Dynamic temp-dir walk_file_id symlink-cycle guard, walk_deque, and Scheduler" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. Dynamic temp-dir symlink-cycle identity guard (cleaned up via defer)
    if (builtin.os.tag != .windows) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        try tmp.dir.createDir(io, "sub", .default_dir);
        try tmp.dir.writeFile(io, .{ .sub_path = "sub/a.txt", .data = "hello" });
        try tmp.dir.writeFile(io, .{ .sub_path = "sub/b.txt", .data = "world" });
        try tmp.dir.symLink(io, "..", "sub/loop", .{ .is_directory = true });

        const root_id = try wg.walk_file_id.fromDir(tmp.dir);
        var sub_dir = try tmp.dir.openDir(io, "sub", .{});
        defer sub_dir.close(io);
        const sub_id = try wg.walk_file_id.fromDir(sub_dir);
        try std.testing.expect(!root_id.eql(sub_id));

        // Opening the symlink cycle `sub/loop` resolves back to `root_id` -> cycle detected!
        var loop_dir = try tmp.dir.openDir(io, "sub/loop", .{});
        defer loop_dir.close(io);
        const loop_id = try wg.walk_file_id.fromDir(loop_dir);
        try std.testing.expect(root_id.eql(loop_id));

        // File identity equality for same file vs inequality for distinct files
        const fa1 = try tmp.dir.openFile(io, "sub/a.txt", .{});
        defer fa1.close(io);
        const fa2 = try tmp.dir.openFile(io, "sub/a.txt", .{});
        defer fa2.close(io);
        const fb = try tmp.dir.openFile(io, "sub/b.txt", .{});
        defer fb.close(io);
        try std.testing.expect((try wg.walk_file_id.fromFile(io, fa1)).eql(try wg.walk_file_id.fromFile(io, fa2)));
        try std.testing.expect(!(try wg.walk_file_id.fromFile(io, fa1)).eql(try wg.walk_file_id.fromFile(io, fb)));
    }

    // 2. walk_deque Chase-Lev LIFO owner / FIFO stealer + buffer growth (>64 items)
    {
        const Item = struct { id: usize };
        const Q = wg.walk_deque.Deque(Item);
        var q = try Q.init(gpa, 8);
        defer q.deinit();

        var items: [128]Item = undefined;
        for (&items, 0..) |*it, i| {
            it.* = .{ .id = i };
            try q.push(it);
        }
        // Stealer takes FIFO from top (0, 1, 2)
        try std.testing.expectEqual(@as(usize, 0), q.steal().?.id);
        try std.testing.expectEqual(@as(usize, 1), q.steal().?.id);
        try std.testing.expectEqual(@as(usize, 2), q.steal().?.id);
        // Owner takes LIFO from bottom (127, 126)
        try std.testing.expectEqual(@as(usize, 127), q.pop().?.id);
        try std.testing.expectEqual(@as(usize, 126), q.pop().?.id);
        var remaining: usize = 0;
        while (q.pop() != null) remaining += 1;
        try std.testing.expectEqual(@as(usize, 123), remaining);
        try std.testing.expect(q.pop() == null);
        try std.testing.expect(q.steal() == null);
    }

    // 3. Scheduler: single-worker inline (1T) vs multi-worker work-stealing (4T) + cooperative cancel
    {
        const Task = struct { depth: u32, weight: usize };
        const Ctx = struct {
            sum: std.atomic.Value(usize) = .init(0),
            tasks_run: std.atomic.Value(usize) = .init(0),

            pub fn run(self: *@This(), task: Task, handle: anytype) !void {
                _ = self.tasks_run.fetchAdd(1, .monotonic);
                _ = self.sum.fetchAdd(task.weight, .monotonic);
                if (task.depth > 0 and !handle.isStopped()) {
                    try handle.spawn(.{ .depth = task.depth - 1, .weight = task.weight + 1 });
                    try handle.spawn(.{ .depth = task.depth - 1, .weight = task.weight + 2 });
                }
            }
        };

        const S = wg.Scheduler(Task, Ctx);
        const roots = [_]Task{ .{ .depth = 6, .weight = 1 }, .{ .depth = 6, .weight = 2 } };

        var ctx1 = Ctx{};
        try S.run(gpa, io, .{ .max_threads = 1 }, &ctx1, &roots);

        var ctx4 = Ctx{};
        try S.run(gpa, io, .{ .max_threads = 4 }, &ctx4, &roots);

        try std.testing.expectEqual(@as(usize, 2 * ((1 << 7) - 1)), ctx1.tasks_run.load(.acquire));
        try std.testing.expectEqual(ctx1.tasks_run.load(.acquire), ctx4.tasks_run.load(.acquire));
        try std.testing.expectEqual(ctx1.sum.load(.acquire), ctx4.sum.load(.acquire));

        // Pre-triggered cancel token skips all work cleanly
        var cancel = std.atomic.Value(bool).init(true);
        var ctx_can = Ctx{};
        try S.run(gpa, io, .{ .max_threads = 4, .cancel = &cancel }, &ctx_can, &roots);
        try std.testing.expectEqual(@as(usize, 0), ctx_can.tasks_run.load(.acquire));
    }
}

test "Domain 6: Intra-source parallel (Finder/Multi/Regex, Slice & RandomAccess, max_count/cancel/max_inflight)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const total_lines: usize = 16384;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    var line_tmp: [128]u8 = undefined;
    for (0..total_lines) |i| {
        const line = if (i % 137 == 0)
            try std.fmt.bufPrint(&line_tmp, "line={d:0>6} status=ERROR_SHARD_MATCH req=00{x:0>6} payload=alpha_beta\n", .{ i, i })
        else if (i % 251 == 0)
            try std.fmt.bufPrint(&line_tmp, "line={d:0>6} status=FATAL_SHARD_ALERT req=00{x:0>6} payload=gamma_delta\n", .{ i, i })
        else
            try std.fmt.bufPrint(&line_tmp, "line={d:0>6} status=OK_NORMAL_TRAFFIC req=00{x:0>6} payload=lorem_ipsum\n", .{ i, i });
        try buf.appendSlice(gpa, line);
    }
    const hay: []const u8 = buf.items;
    const ra = wg.RandomAccess.fromSlice(&hay);

    const cfg = wg.SearchConfig{
        .max_source_bytes = 32 * 1024 * 1024,
        .max_request_bytes = 32 * 1024 * 1024,
        .max_output_bytes = 8 * 1024 * 1024,
    };
    const par_opts = wg.ParallelOptions{
        .workers = 4,
        .chunk_size = 64 * 1024,
        .min_parallel_bytes = 128 * 1024,
        .max_inflight = 2,
        .max_buffered_bytes = 256 * 1024,
    };

    var f = try wg.Finder.init("ERROR_SHARD_MATCH", .{});
    const mpats = [_][]const u8{ "ERROR_SHARD_MATCH", "FATAL_SHARD_ALERT" };
    var m = try wg.Multi.init(gpa, &mpats, .{});
    defer m.deinit();
    var re = try wg.Regex.init(gpa, "(?:ERROR_SHARD_MATCH|FATAL_SHARD_ALERT) req=00[0-9a-f]{6}", .{});
    defer re.deinit();

    // Verify exact serial == searchSourceSliceParallel == searchSourceParallelAt == countSliceParallel == countParallelAt
    inline for (.{ &f, &m, &re }) |matcher| {
        var rec_ser = helpers.EventRecorder.init(gpa);
        defer rec_ser.deinit();
        const r_ser = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ser, "par", hay, matcher, cfg);

        var rec_sp = helpers.EventRecorder.init(gpa);
        defer rec_sp.deinit();
        const r_sp = try wg.searchSourceSliceParallel(helpers.EventRecorder, gpa, io, &rec_sp, "par", hay, matcher, cfg, par_opts);

        var rec_ra = helpers.EventRecorder.init(gpa);
        defer rec_ra.deinit();
        const r_ra = try wg.searchSourceParallelAt(helpers.EventRecorder, gpa, io, &rec_ra, ra, "par", matcher, cfg, par_opts);

        const r_cs = try wg.countSliceParallel(gpa, io, hay, matcher, cfg, par_opts);
        const r_cr = try wg.countParallelAt(gpa, io, ra, matcher, cfg, par_opts);

        try std.testing.expectEqual(r_ser.matched_lines, r_sp.matched_lines);
        try std.testing.expectEqual(r_ser.matched_lines, r_ra.matched_lines);
        try std.testing.expectEqual(r_ser.matched_lines, r_cs.matched_lines);
        try std.testing.expectEqual(r_ser.matched_lines, r_cr.matched_lines);
        try helpers.EventRecorder.expectEqualStream(&rec_ser, &rec_sp, .{});
        try helpers.EventRecorder.expectEqualStream(&rec_ser, &rec_ra, .{ .check_bytes_read = false });
    }

    // Legacy searchSliceParallel & searchParallelAt ordered byte delivery
    const LegacyCount = struct {
        lines: u64 = 0,
        last_off: u64 = 0,
        ordered: bool = true,
        pub fn matched(self: *@This(), line: wg.Line) bool {
            if (self.lines > 0 and line.offset <= self.last_off) self.ordered = false;
            self.last_off = line.offset;
            self.lines += 1;
            return true;
        }
    };
    var lc1 = LegacyCount{};
    const r_l1 = try wg.searchSliceParallel(LegacyCount, gpa, io, &lc1, hay, "p", &f, cfg, par_opts);
    var lc2 = LegacyCount{};
    const r_l2 = try wg.searchParallelAt(LegacyCount, gpa, io, &lc2, ra, "p", &f, cfg, par_opts);
    try std.testing.expect(lc1.ordered and lc2.ordered);
    try std.testing.expectEqual(r_l1.matched_lines, r_l2.matched_lines);
    try std.testing.expectEqual(lc1.lines, lc2.lines);

    // Parallel max_count, max_results, and pre-triggered cancel parity
    {
        var cfg_mc = cfg;
        cfg_mc.max_count = 7;
        var rec_mc_s = helpers.EventRecorder.init(gpa);
        defer rec_mc_s.deinit();
        var rec_mc_p = helpers.EventRecorder.init(gpa);
        defer rec_mc_p.deinit();
        const rs = try wg.searchSourceSlice(helpers.EventRecorder, &rec_mc_s, "mc", hay, &f, cfg_mc);
        const rp = try wg.searchSourceSliceParallel(helpers.EventRecorder, gpa, io, &rec_mc_p, "mc", hay, &f, cfg_mc, par_opts);
        try std.testing.expectEqual(@as(u64, 7), rs.matched_lines);
        try std.testing.expectEqual(@as(u64, 7), rp.matched_lines);
        try helpers.EventRecorder.expectEqualMatches(&rec_mc_s, &rec_mc_p);

        var cfg_mr = cfg;
        cfg_mr.max_results = 5;
        var rec_mr_p = helpers.EventRecorder.init(gpa);
        defer rec_mr_p.deinit();
        const r_mr = try wg.searchSourceParallelAt(helpers.EventRecorder, gpa, io, &rec_mr_p, ra, "mr", &f, cfg_mr, par_opts);
        try std.testing.expectEqual(wg.LimitHit.max_results, r_mr.limit_hit);
        try std.testing.expectEqual(@as(u64, 5), r_mr.matched_lines);

        var cancel = std.atomic.Value(bool).init(true);
        var cfg_can = cfg;
        cfg_can.cancel = &cancel;
        var s_can = helpers.CountEventSink{};
        const r_can = try wg.searchSourceParallelAt(helpers.CountEventSink, gpa, io, &s_can, ra, "can", &f, cfg_can, par_opts);
        try std.testing.expectEqual(wg.LimitHit.cancelled, r_can.limit_hit);
        try std.testing.expect(r_can.partial);
    }
}

// ============================================================================
// Domain 7: 8-Way Equivalence, Chunk Invariance, Live/Progress/Budgets/Probe/Bloom/MT/OOM
// ============================================================================

test "Domain 7: 8-way API equivalence across Finder, Multi, and Regex on real fixtures" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var ec = try helpers.ExpectedCounts.load(gpa, io);
    defer ec.deinit();

    const sample = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt");
    defer gpa.free(sample);
    const crlf = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/crlf_mixed.txt");
    defer gpa.free(crlf);
    const utf8 = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8);

    // 1. Finder on sample.txt
    {
        var f = try wg.Finder.init("COMPRESS_NEEDLE_ALPHA", .{});
        const r = try helpers.assertEightWayEquivalence(gpa, io, sample, &f, .{}, 17);
        try ec.expectFixtureCount("compressed", "sample.txt", "COMPRESS_NEEDLE_ALPHA", r.matches);
    }

    // 2. Multi on crlf_mixed.txt
    {
        const pats = [_][]const u8{ "BOUNDARY_HIT", "CRLF" };
        var m = try wg.Multi.init(gpa, &pats, .{});
        defer m.deinit();
        const r = try helpers.assertEightWayEquivalence(gpa, io, crlf, &m, .{}, 7);
        try std.testing.expect(r.matches >= try ec.fixtureCount("boundaries", "crlf_mixed.txt", "BOUNDARY_HIT"));
    }

    // 3. Regex on utf8_multilingual.txt
    {
        var re = try wg.Regex.init(gpa, "(?:caf\u{00E9}|\\p{Han}+)", .{});
        defer re.deinit();
        const r = try helpers.assertEightWayEquivalence(gpa, io, utf8, &re, .{}, 11);
        try std.testing.expect(r.matched_lines >= 4);
    }
}

test "Domain 7: Chunk-boundary invariance (1B, 7B, 17B) on UTF-8, GBK, UTF-16LE, .gz, .zst, context, and multiline" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var re = try wg.Regex.init(gpa, "[A-Za-z]{4,}", .{});
    defer re.deinit();

    // 1. utf8_chunk_boundary.txt (multibyte UTF-8 straddling 4K/8K/16K/32K/64K) at 7B, 17B, 4096B
    {
        const u8cb = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_chunk_boundary.txt");
        defer gpa.free(u8cb);
        var f_zh = try wg.Finder.init("中文边界", .{});
        var rec_ref = helpers.EventRecorder.init(gpa);
        defer rec_ref.deinit();
        const r_ref = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ref, "u8cb", u8cb, &f_zh, .{});
        try std.testing.expectEqual(@as(u64, 5), r_ref.matches);

        for ([_]usize{ 17, 4096 }) |csz| {
            var rbuf: [64]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(u8cb, csz, &rbuf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, "u8cb", &f_zh, .{
                .buffer_size = 4096,
            });
            try helpers.EventRecorder.expectEqualStream(&rec_ref, &rec, .{});
        }
    }

    // 2. GBK & UTF-16LE BOM split at 1B, 7B, 17B boundaries
    const enc_cases = [_]struct { path: []const u8, enc: wg.Encoding }{
        .{ .path = "corpus/fixtures/encodings/gbk_sample.txt", .enc = .gbk },
        .{ .path = "corpus/fixtures/encodings/utf16le_bom.txt", .enc = .auto },
    };
    var f_zh2 = try wg.Finder.init("检索引擎", .{});
    for (enc_cases) |ecase| {
        const data = try helpers.readFixture(gpa, io, ecase.path);
        defer gpa.free(data);

        var rec_ref = helpers.EventRecorder.init(gpa);
        defer rec_ref.deinit();
        const r_ref = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ref, ecase.path, data, &f_zh2, .{
            .encoding = ecase.enc,
            .allocator = gpa,
        });
        try std.testing.expectEqual(@as(u64, 4), r_ref.matches);

        for ([_]usize{ 1, 7, 17 }) |csz| {
            var rbuf: [32]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(data, csz, &rbuf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, ecase.path, &f_zh2, .{
                .encoding = ecase.enc,
                .buffer_size = 128,
            });
            try helpers.EventRecorder.expectEqualStream(&rec_ref, &rec, .{ .check_bytes_read = false });
        }
    }

    // 3. Compressed .gz and .zst split at 7B and 17B boundaries
    for ([_][]const u8{
        "corpus/fixtures/compressed/sample.txt.gz",
        "corpus/fixtures/compressed/sample.txt.zst",
    }) |cpath| {
        const comp = try helpers.readFixture(gpa, io, cpath);
        defer gpa.free(comp);

        var full_rdr = std.Io.Reader.fixed(comp);
        var rec_ref = helpers.EventRecorder.init(gpa);
        defer rec_ref.deinit();
        _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec_ref, &full_rdr, cpath, &re, .{
            .compression = .auto,
        });

        for ([_]usize{ 7, 17 }) |csz| {
            var rbuf: [32]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(comp, csz, &rbuf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, cpath, &re, .{
                .compression = .auto,
                .buffer_size = 1024,
            });
            try helpers.EventRecorder.expectEqualStream(&rec_ref, &rec, .{ .check_raw_offset = false });
        }
    }

    // 4. Context lines (-B 2 -A 2) and Multiline (-U) chunk-boundary invariance at 1B, 7B, 17B
    {
        const ml_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/adversarial/multiline_blocks.txt");
        defer gpa.free(ml_fix);

        // Context (-B 2 -A 2)
        var f_sw = try wg.Finder.init("SearchWindow", .{});
        var rec_ctx_ref = helpers.EventRecorder.init(gpa);
        defer rec_ctx_ref.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ctx_ref, "ctx", ml_fix, &f_sw, .{
            .before = 2,
            .after = 2,
        });
        for ([_]usize{ 1, 7, 17 }) |csz| {
            var rbuf: [32]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(ml_fix, csz, &rbuf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, "ctx", &f_sw, .{
                .before = 2,
                .after = 2,
                .buffer_size = 256,
            });
            try helpers.EventRecorder.expectEqualStream(&rec_ctx_ref, &rec, .{});
        }

        // Multiline (-U)
        var re_ml = try wg.Regex.init(gpa, "[A-Za-z_][A-Za-z0-9_ ]*\\{\\n[^\\}]*\\}", .{ .multiline = true });
        defer re_ml.deinit();
        var rec_ml_ref = helpers.EventRecorder.init(gpa);
        defer rec_ml_ref.deinit();
        _ = try wg.searchSourceSlice(helpers.EventRecorder, &rec_ml_ref, "ml", ml_fix, &re_ml, .{
            .multiline = true,
        });
        try std.testing.expect(rec_ml_ref.match_lines.items.len > 0);
        for ([_]usize{ 1, 7, 17 }) |csz| {
            var rbuf: [32]u8 = undefined;
            var chunked = helpers.ChunkedReader.init(ml_fix, csz, &rbuf);
            var rec = helpers.EventRecorder.init(gpa);
            defer rec.deinit();
            _ = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &chunked.interface, "ml", &re_ml, .{
                .multiline = true,
                .buffer_size = 512,
            });
            try helpers.EventRecorder.expectEqualStream(&rec_ml_ref, &rec, .{});
        }
    }
}

test "Domain 7: Flow.pause/resume/skipTo/stop, ByteRange, LineNumberMode, seek_input, read_at, stream_offset" {
    const gpa = std.testing.allocator;

    const doc =
        "line 1 alpha\n" ++
        "line 2 HIT one\n" ++
        "line 3 beta\n" ++
        "line 4 HIT two\n" ++
        "line 5 gamma\n" ++
        "line 6 HIT three\n" ++
        "line 7 HIT four\n";

    var f = try wg.Finder.init("HIT", .{});

    // 1. Flow.stop: end emitted once, summary OMITTED (not scanned_all), outcome == .stopped
    {
        const StopOnFirst = struct {
            begins: u64 = 0,
            matches: u64 = 0,
            ends: u64 = 0,
            summaries: u64 = 0,
            pub fn event(self: *@This(), ev: wg.Event) wg.Flow {
                switch (ev) {
                    .begin => self.begins += 1,
                    .match => {
                        self.matches += 1;
                        return .stop;
                    },
                    .end => self.ends += 1,
                    .summary => self.summaries += 1,
                    else => {},
                }
                return .cont;
            }
        };
        var ss = StopOnFirst{};
        const r = try wg.searchSourceSlice(StopOnFirst, &ss, "stop", doc, &f, .{});
        try std.testing.expectEqual(wg.Outcome.stopped, r.outcome);
        try std.testing.expectEqual(@as(u64, 1), ss.begins);
        try std.testing.expectEqual(@as(u64, 1), ss.matches);
        try std.testing.expectEqual(@as(u64, 1), ss.ends);
        try std.testing.expectEqual(@as(u64, 0), ss.summaries);
    }

    // 2. Flow.pause + resumeSource (over *std.Io.Reader) and Flow.skipTo
    {
        const PauseSink = struct {
            begins: u64 = 0,
            ends: u64 = 0,
            summaries: u64 = 0,
            line_nums: [8]u64 = @splat(0),
            count: usize = 0,

            pub fn event(self: *@This(), ev: wg.Event) wg.Flow {
                switch (ev) {
                    .begin => self.begins += 1,
                    .match => |le| {
                        self.line_nums[self.count] = le.line_number;
                        self.count += 1;
                        return .pause;
                    },
                    .end => self.ends += 1,
                    .summary => self.summaries += 1,
                    else => {},
                }
                return .cont;
            }
        };

        var ps = PauseSink{};
        var rdr1 = std.Io.Reader.fixed(doc);
        var res = try wg.searchSource(PauseSink, gpa, &ps, &rdr1, "pr", &f, .{});
        try std.testing.expect(res.paused);
        try std.testing.expectEqual(@as(u64, 0), ps.ends);
        try std.testing.expectEqual(@as(u64, 0), ps.summaries);
        while (res.paused) {
            var rdr_next = std.Io.Reader.fixed(doc);
            res = try wg.resumeSource(PauseSink, gpa, &ps, &rdr_next, "pr", &f, .{}, res);
        }
        try std.testing.expectEqual(@as(u64, 1), ps.begins);
        try std.testing.expectEqual(@as(u64, 1), ps.ends);
        try std.testing.expectEqual(@as(u64, 1), ps.summaries);
        try std.testing.expectEqualSlices(u64, &.{ 2, 4, 6, 7 }, ps.line_nums[0..ps.count]);

        // 2B. Explicit `wg.ResumeState` pagination conformance (direct `SearchConfig.continuation` + `resumeSourceSlice` + UTF-16LE BOM `raw_resume_at`)
        {
            var rec_full = helpers.EventRecorder.init(gpa);
            defer rec_full.deinit();
            const r_full = try wg.searchSourceSlice(helpers.EventRecorder, &rec_full, "rs_doc", doc, &f, .{});
            try std.testing.expectEqual(@as(u64, 4), r_full.matched_lines);

            // Paginate 2 matches per page via `max_results = 2`, explicitly carrying `wg.ResumeState`
            var rec_paged = helpers.EventRecorder.init(gpa);
            defer rec_paged.deinit();
            const page_res = try wg.searchSourceSlice(helpers.EventRecorder, &rec_paged, "rs_doc", doc, &f, .{
                .max_results = 2,
            });
            try std.testing.expectEqual(wg.LimitHit.max_results, page_res.limit_hit);
            try std.testing.expect(page_res.partial);
            const first_resume_at = page_res.resume_at orelse return error.ExpectedResumeAt;
            try std.testing.expect(first_resume_at > 0 and first_resume_at < doc.len);

            var state: wg.ResumeState = page_res.resume_state;
            try std.testing.expectEqual(@as(u64, 2), state.matched_lines);
            try std.testing.expectEqual(@as(u64, 2), state.matches);
            try std.testing.expect(state.bytes_searched > 0);
            try std.testing.expect(state.line_number >= 5);
            try std.testing.expect(state.output_bytes > 0);
            state.skip_begin = true;
            state.results_out = 0; // reset per-page max_results counter for page 2

            // Page 1 stopped on `max_results = 2` before EOF, so no final summary was emitted yet.
            try std.testing.expectEqual(@as(u64, 0), rec_paged.summary_count);

            const page2 = try wg.searchSourceSlice(helpers.EventRecorder, &rec_paged, "rs_doc", doc, &f, .{
                .max_results = 10,
                .resume_from = first_resume_at,
                .continuation = &state,
            });
            try std.testing.expectEqual(wg.Outcome.complete, page2.outcome);
            try std.testing.expectEqual(wg.LimitHit.none, page2.limit_hit);
            try std.testing.expectEqual(@as(u64, 4), page2.matched_lines);
            try std.testing.expectEqual(@as(u64, 4), page2.matches);
            try std.testing.expectEqual(@as(u64, 1), rec_paged.begin_count);
            try std.testing.expectEqual(@as(u64, 1), rec_paged.summary_count);
            try helpers.EventRecorder.expectEqualMatches(&rec_full, &rec_paged);

            // Pause-driven pagination via `wg.ResumeState` on transcoded UTF-16LE BOM input (`raw_resume_at` continuity)
            const u16_doc = [_]u8{
                0xFF, 0xFE, // BOM (2 B)
                'a',  0x00, 'H',  0x00, 'I',  0x00, 'T', 0x00, '\n', 0x00, // line 1
                'b',  0x00, 'o',  0x00, 'k',  0x00, '\n', 0x00, // line 2
                'c',  0x00, 'H',  0x00, 'I',  0x00, 'T', 0x00, '\n', 0x00, // line 3
                'd',  0x00, 'H',  0x00, 'I',  0x00, 'T', 0x00, '\n', 0x00, // line 4
            };
            const u16_cfg = wg.SearchConfig{ .encoding = .auto, .allocator = gpa };
            var rec_u16_ref = helpers.EventRecorder.init(gpa);
            defer rec_u16_ref.deinit();
            const r_u16_ref = try wg.searchSourceSlice(helpers.EventRecorder, &rec_u16_ref, "u16rs", &u16_doc, &f, u16_cfg);
            try std.testing.expectEqual(@as(u64, 3), r_u16_ref.matched_lines);

            const PauseRecSink = struct {
                rec: helpers.EventRecorder,
                pub fn event(self: *@This(), ev: wg.Event) wg.Flow {
                    const fl = self.rec.event(ev);
                    if (fl != .cont) return fl;
                    return if (ev == .match) .pause else .cont;
                }
            };
            var pr = PauseRecSink{ .rec = helpers.EventRecorder.init(gpa) };
            defer pr.rec.deinit();
            var cur = try wg.searchSourceSlice(PauseRecSink, &pr, "u16rs", &u16_doc, &f, u16_cfg);
            var pauses: usize = 0;
            while (cur.paused) {
                pauses += 1;
                const saved_rs: wg.ResumeState = cur.resume_state;
                try std.testing.expect(saved_rs.raw_resume_at >= 2);
                try std.testing.expectEqual(@as(u64, pauses), saved_rs.matched_lines);
                cur = try wg.resumeSourceSlice(PauseRecSink, &pr, "u16rs", &u16_doc, &f, u16_cfg, cur);
            }
            try std.testing.expectEqual(@as(usize, 3), pauses);
            try std.testing.expectEqual(@as(u64, 1), pr.rec.begin_count);
            try std.testing.expectEqual(@as(u64, 1), pr.rec.end_count);
            try std.testing.expectEqual(@as(u64, 1), pr.rec.summary_count);
            try helpers.EventRecorder.expectEqualMatches(&rec_u16_ref, &pr.rec);
        }
    }

    // 3. seek_input & read_at hooks with byte_range and Flow.skipTo
    {
        const line6_off: u64 = @intCast(std.mem.find(u8, doc, "line 6").?);
        const SeekState = struct {
            data: []const u8,
            pos: usize = 0,
            seek_calls: usize = 0,
            last_seek: u64 = 0,
            interface: std.Io.Reader,

            fn init(data: []const u8, buf: []u8) @This() {
                return .{
                    .data = data,
                    .interface = .{
                        .vtable = &.{ .stream = stream },
                        .buffer = buf,
                        .seek = 0,
                        .end = 0,
                    },
                };
            }

            fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("interface", r));
                if (self.pos >= self.data.len) return error.EndOfStream;
                const slice = limit.sliceConst(self.data[self.pos..]);
                const n = try w.write(slice);
                self.pos += n;
                return n;
            }

            fn seekFn(ctx: ?*anyopaque, off: u64) anyerror!void {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                self.seek_calls += 1;
                self.last_seek = off;
                self.pos = @min(@as(usize, @intCast(off)), self.data.len);
                self.interface.seek = 0;
                self.interface.end = 0;
            }
        };

        var rbuf: [64]u8 = undefined;
        var seeker = SeekState.init(doc, &rbuf);
        const SkipSink = struct {
            target: u64,
            jumped: bool = false,
            hits: [4]u64 = @splat(0),
            n: usize = 0,
            pub fn event(self: *@This(), ev: wg.Event) wg.FlowAction {
                switch (ev) {
                    .match => |le| {
                        self.hits[self.n] = le.absolute_offset;
                        self.n += 1;
                        if (!self.jumped) {
                            self.jumped = true;
                            return wg.Flow.skipTo(self.target);
                        }
                    },
                    else => {},
                }
                return .cont;
            }
        };
        var ss = SkipSink{ .target = line6_off };
        const res = try wg.searchSource(SkipSink, gpa, &ss, &seeker.interface, "seek", &f, .{
            .buffer_size = 32,
            .seek_input = SeekState.seekFn,
            .seek_ctx = &seeker,
        });
        try std.testing.expectEqual(wg.Outcome.complete, res.outcome);
        try std.testing.expectEqual(@as(usize, 3), ss.n); // lines 2, 6, 7
        try std.testing.expectEqual(line6_off, ss.hits[1]);
        try std.testing.expect(seeker.seek_calls >= 1);

        // read_at hook in SearchConfig
        const ReadAtCtx = struct {
            data: []const u8,
            calls: usize = 0,
            fn readAt(raw: ?*anyopaque, off: u64, out: []u8) anyerror!usize {
                const self: *@This() = @ptrCast(@alignCast(raw.?));
                self.calls += 1;
                if (off >= self.data.len) return 0;
                const s: usize = @intCast(off);
                const n = @min(out.len, self.data.len - s);
                @memcpy(out[0..n], self.data[s .. s + n]);
                return n;
            }
        };
        var ractx = ReadAtCtx{ .data = doc };
        var dummy_rdr = std.Io.Reader.fixed("");
        var rec_ra = helpers.EventRecorder.init(gpa);
        defer rec_ra.deinit();
        const r_ra = try wg.searchSource(helpers.EventRecorder, gpa, &rec_ra, &dummy_rdr, "rat", &f, .{
            .byte_range = .{ .start = line6_off, .end = null },
            .read_at = ReadAtCtx.readAt,
            .read_at_ctx = &ractx,
            .initial_line_number = 6,
        });
        try std.testing.expect(ractx.calls >= 1);
        try std.testing.expectEqual(@as(u64, 2), r_ra.matched_lines);
        try std.testing.expectEqual(@as(u64, 6), rec_ra.match_lines.items[0].line_number);
        try std.testing.expectEqual(@as(u64, 7), rec_ra.match_lines.items[1].line_number);
    }

    // 4. stream_offset + initial_line_number on pre-positioned reader
    {
        const line4_off: usize = std.mem.find(u8, doc, "line 4").?;
        var pre_rdr = std.Io.Reader.fixed(doc[line4_off..]);
        var rec_so = helpers.EventRecorder.init(gpa);
        defer rec_so.deinit();
        const r_so = try wg.searchSource(helpers.EventRecorder, gpa, &rec_so, &pre_rdr, "so", &f, .{
            .stream_offset = @intCast(line4_off),
            .initial_line_number = 4,
        });
        try std.testing.expectEqual(@as(u64, 3), r_so.matched_lines);
        try std.testing.expectEqual(@as(u64, 4), rec_so.match_lines.items[0].line_number);
        try std.testing.expectEqual(@as(u64, @intCast(line4_off)), rec_so.match_lines.items[0].absolute_offset);
        try std.testing.expectEqual(@as(u64, 6), rec_so.match_lines.items[1].line_number);
        try std.testing.expectEqual(@as(u64, 7), rec_so.match_lines.items[2].line_number);
    }

    // 5. ByteRange + range_align_lines + LineNumberMode (.auto / .from_one / .unknown)
    {
        const doc_slice: []const u8 = doc;
        const ra = wg.RandomAccess.fromSlice(&doc_slice);
        const mid_l2: u64 = @intCast(std.mem.find(u8, doc, "HIT one").?);
        const mid_l6: u64 = @intCast(std.mem.find(u8, doc, "HIT three").?);
        const range = wg.ByteRange{ .start = mid_l2, .end = mid_l6 };

        var rec_auto = helpers.EventRecorder.init(gpa);
        defer rec_auto.deinit();
        const r_auto = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_auto, ra, range, "rng", &f, .{
            .range_align_lines = true,
            .line_number_mode = .auto,
        });
        try std.testing.expectEqual(@as(u64, 2), r_auto.matched_lines);
        try std.testing.expect(!rec_auto.match_lines.items[0].line_number_known);
        try std.testing.expectEqual(@as(u64, 0), rec_auto.match_lines.items[0].line_number);

        var rec_f1 = helpers.EventRecorder.init(gpa);
        defer rec_f1.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_f1, ra, range, "rng", &f, .{
            .range_align_lines = true,
            .line_number_mode = .from_one,
        });
        try std.testing.expect(rec_f1.match_lines.items[0].line_number_known);
        try std.testing.expectEqual(@as(u64, 2), rec_f1.match_lines.items[0].line_number);

        var rec_unk = helpers.EventRecorder.init(gpa);
        defer rec_unk.deinit();
        _ = try wg.searchSourceRange(helpers.EventRecorder, gpa, &rec_unk, ra, .{ .start = 0, .end = null }, "rng", &f, .{
            .line_number_mode = .unknown,
        });
        try std.testing.expect(!rec_unk.match_lines.items[0].line_number_known);
    }
}

test "Domain 7: live stream + heartbeat + live_closed, progress_interval, budgets, BudgetExceeded/BufferLimit/DecodeLimit, close_input" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var f = try wg.Finder.init("HIT", .{});

    // 1. Live stream (`LiveMockReader` + `StepClock`): idle polls emit `heartbeat`, then `live_closed` ends cleanly
    {
        var live_closed = std.atomic.Value(bool).init(false);
        const chunks = [_][]const u8{
            "event 1 HIT alpha\n",
            "",
            "",
            "event 2 HIT beta\n",
            "",
        };
        var rbuf: [64]u8 = undefined;
        var live_rdr = helpers.LiveMockReader.init(&chunks, &rbuf, &live_closed, true);
        var clk = helpers.StepClock{ .ticks = 0, .step_ns = 50_000_000 }; // +50ms per tick

        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSource(helpers.EventRecorder, gpa, &rec, &live_rdr.interface, "live", &f, .{
            .live = true,
            .idle_timeout_ns = 10_000_000, // 10ms
            .live_closed = &live_closed,
            .clock = helpers.StepClock.now,
            .clock_ctx = &clk,
            .time_budget_ns = 60 * std.time.ns_per_s,
        });
        try std.testing.expectEqual(wg.Outcome.complete, r.outcome);
        try std.testing.expectEqual(@as(u64, 2), r.matched_lines);
        try std.testing.expect(rec.heartbeat_count >= 1);
        try std.testing.expect(live_rdr.idle_polls >= 2);
        try std.testing.expectEqual(@as(u64, 1), rec.end_count);
    }

    // 2. progress_interval monotonicity over sample.txt
    {
        const sample = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt");
        defer gpa.free(sample);
        var f_sh = try wg.Finder.init("Sherlock Holmes", .{});
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceSlice(helpers.EventRecorder, &rec, "prog", sample, &f_sh, .{
            .progress_interval = 2048,
        });
        try std.testing.expectEqual(@as(u64, 6), r.matches);
        try std.testing.expect(rec.progress_count >= 4);
        var prev_b: u64 = 0;
        for (rec.progress_bytes.items) |pb| {
            try std.testing.expect(pb >= prev_b);
            try std.testing.expect(pb <= sample.len);
            prev_b = pb;
        }
    }

    // 3. Budgets: max_source_bytes, max_request_bytes, max_output_bytes, max_results, deadline, cancel, SoftError
    {
        const payload =
            "2026-11-25 INFO req=001 ok\n" ++
            "2026-11-25 HIT req=002 fail\n" ++
            "2026-11-25 HIT req=003 fail\n" ++
            "2026-11-25 HIT req=004 fail\n" ++
            "2026-11-25 HIT req=005 fail\n";

        // max_request_bytes < max_source_bytes takes precedence -> LimitHit.max_bytes
        var s_req = helpers.CountEventSink{};
        const r_req = try wg.searchSourceSlice(helpers.CountEventSink, &s_req, "req", payload, &f, .{
            .max_source_bytes = 1024,
            .max_request_bytes = 45,
        });
        try std.testing.expectEqual(wg.LimitHit.max_bytes, r_req.limit_hit);
        try std.testing.expect(r_req.partial);

        // max_output_bytes stops emission once output budget is hit
        var rec_out = helpers.EventRecorder.init(gpa);
        defer rec_out.deinit();
        const r_out = try wg.searchSourceSlice(helpers.EventRecorder, &rec_out, "out", payload, &f, .{
            .max_output_bytes = 35,
        });
        try std.testing.expect(r_out.matched_lines < 4);
        try std.testing.expect(r_out.partial or r_out.outcome == .stopped);

        // max_results -> LimitHit.max_results + resume_at
        var s_res = helpers.CountEventSink{};
        const r_res = try wg.searchSourceSlice(helpers.CountEventSink, &s_res, "mr", payload, &f, .{
            .max_results = 2,
        });
        try std.testing.expectEqual(wg.LimitHit.max_results, r_res.limit_hit);
        try std.testing.expectEqual(@as(u64, 2), r_res.matched_lines);
        try std.testing.expect(r_res.resume_at != null);

        // Deterministic StepClock deadline -> LimitHit.deadline
        var clk = helpers.StepClock{ .ticks = 0, .step_ns = 10_000_000 };
        var s_dl = helpers.CountEventSink{};
        const r_dl = try wg.searchSourceSlice(helpers.CountEventSink, &s_dl, "dl", payload, &f, .{
            .time_budget_ns = 1_000_000,
            .clock = helpers.StepClock.now,
            .clock_ctx = &clk,
        });
        try std.testing.expectEqual(wg.LimitHit.deadline, r_dl.limit_hit);
        try std.testing.expect(r_dl.partial);

        // BudgetExceeded & BufferLimit & DecodeLimit errors
        var s_err = helpers.CountEventSink{};
        try std.testing.expectError(
            error.BudgetExceeded,
            wg.searchSourceSlice(helpers.CountEventSink, &s_err, "be1", payload, &f, .{
                .max_line_len = std.math.maxInt(usize),
            }),
        );
        try std.testing.expectError(
            error.BudgetExceeded,
            wg.searchSourceSlice(helpers.CountEventSink, &s_err, "be2", payload, &f, .{
                .max_compression_ratio = 0,
            }),
        );
        try std.testing.expectError(
            error.BufferLimit,
            wg.searchSourceSlice(helpers.CountEventSink, &s_err, "bl", payload, &f, .{
                .before = 2,
                .max_line_len = 1024,
                .max_before_bytes = 512,
            }),
        );

        const gbk = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/gbk_sample.txt");
        defer gpa.free(gbk);
        try std.testing.expectError(
            error.DecodeLimit,
            wg.searchSourceSlice(helpers.CountEventSink, &s_err, "dlm", gbk, &f, .{
                .encoding = .gbk,
                .allocator = gpa,
                .max_decode_bytes = 16,
            }),
        );

        // close_input callback invoked on max_count, exists, and cancel
        const CloseTracker = struct {
            closed: usize = 0,
            fn close(raw: ?*anyopaque) void {
                const self: *@This() = @ptrCast(@alignCast(raw.?));
                self.closed += 1;
            }
        };
        var ct = CloseTracker{};
        _ = try wg.searchSourceSlice(helpers.CountEventSink, &s_err, "c1", payload, &f, .{
            .max_count = 1,
            .close_input = CloseTracker.close,
            .close_ctx = &ct,
        });
        try std.testing.expectEqual(@as(usize, 1), ct.closed);

        _ = try wg.searchSourceSlice(helpers.CountEventSink, &s_err, "c2", payload, &f, .{
            .exists = true,
            .close_input = CloseTracker.close,
            .close_ctx = &ct,
        });
        try std.testing.expectEqual(@as(usize, 2), ct.closed);

        var cancel = std.atomic.Value(bool).init(true);
        _ = try wg.searchSourceSlice(helpers.CountEventSink, &s_err, "c3", payload, &f, .{
            .cancel = &cancel,
            .close_input = CloseTracker.close,
            .close_ctx = &ct,
        });
        try std.testing.expectEqual(@as(usize, 3), ct.closed);

        // Upstream read error -> SoftError.read_failed
        var rbuf: [16]u8 = undefined;
        var failing = helpers.ChunkedReader.init(payload, 10, &rbuf);
        failing.fail_at_call = 2;
        var rec_err = helpers.EventRecorder.init(gpa);
        defer rec_err.deinit();
        const r_err = try wg.searchSource(helpers.EventRecorder, gpa, &rec_err, &failing.interface, "err", &f, .{
            .buffer_size = 16,
        });
        try std.testing.expectEqual(@as(?wg.SoftError, .read_failed), r_err.soft_error);
        try std.testing.expectEqual(@as(u64, 1), rec_err.end_count);
    }
}

test "Domain 7: probeLineAtBuf zero-alloc truncation, AnySink/anyVtable & legacy entry points, Scratch 0-alloc" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. probeLineAtBuf zero-heap-allocation & truncated_left / truncated_right on long_lines.txt (64 KiB line)
    {
        const long_lines = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/long_lines.txt");
        defer gpa.free(long_lines);
        const long_ro: []const u8 = long_lines;
        const ra = wg.RandomAccess.fromSlice(&long_ro);

        // Find start of line 2 (the 65,536-byte line)
        const line2_start: u64 = @intCast(std.mem.findScalar(u8, long_lines, '\n').? + 1);
        const line2_end: u64 = @intCast(std.mem.findScalarPos(u8, long_lines, @intCast(line2_start), '\n').?);
        try std.testing.expectEqual(@as(u64, 65536), line2_end - line2_start);

        var stack_buf: [64]u8 = undefined;

        // Near start -> truncated_left == false, truncated_right == true
        const lp_left = (try wg.probeLineAtBuf(ra, line2_start + 5, &stack_buf, .{})) orelse return error.ExpectedProbe;
        try std.testing.expect(!lp_left.truncated_left);
        try std.testing.expect(lp_left.truncated_right);
        try std.testing.expectEqual(line2_start, lp_left.start_offset);
        try std.testing.expect(lp_left.start_offset <= line2_start + 5 and line2_start + 5 < lp_left.raw_end_offset);

        // Middle -> truncated_left == true, truncated_right == true
        const mid = line2_start + 32768;
        const lp_mid = (try wg.probeLineAtBuf(ra, mid, &stack_buf, .{})) orelse return error.ExpectedProbe;
        try std.testing.expect(lp_mid.truncated_left);
        try std.testing.expect(lp_mid.truncated_right);
        try std.testing.expect(lp_mid.start_offset <= mid and mid < lp_mid.raw_end_offset);
        try std.testing.expectEqual(@as(usize, 64), lp_mid.bytes.len);

        // Near end -> truncated_left == true, truncated_right == false
        const near_end = line2_end - 4;
        const lp_right = (try wg.probeLineAtBuf(ra, near_end, &stack_buf, .{})) orelse return error.ExpectedProbe;
        try std.testing.expect(lp_right.truncated_left);
        try std.testing.expect(!lp_right.truncated_right);
        try std.testing.expectEqual(line2_end, lp_right.end_offset);
        try std.testing.expect(lp_right.start_offset <= near_end and near_end < lp_right.raw_end_offset);

        // Full partition invariant over crlf_mixed.txt via probeLineSlice & probeLineAtBuf
        const crlf = try helpers.readFixture(gpa, io, "corpus/fixtures/boundaries/crlf_mixed.txt");
        defer gpa.free(crlf);
        const crlf_ro: []const u8 = crlf;
        const ra_crlf = wg.RandomAccess.fromSlice(&crlf_ro);
        var line_buf: [256]u8 = undefined;
        var cursor: u64 = 0;
        while (cursor < crlf.len) {
            const lp_s = wg.probeLineSlice(crlf, cursor, .{}) orelse return error.ExpectedProbe;
            const lp_b = (try wg.probeLineAtBuf(ra_crlf, cursor, &line_buf, .{})) orelse return error.ExpectedProbe;
            try std.testing.expectEqual(lp_s.start_offset, lp_b.start_offset);
            try std.testing.expectEqual(lp_s.end_offset, lp_b.end_offset);
            try std.testing.expectEqual(lp_s.raw_end_offset, lp_b.raw_end_offset);
            try std.testing.expectEqualStrings(lp_s.bytes, lp_b.bytes);
            cursor = lp_s.raw_end_offset;
        }
        try std.testing.expectEqual(@as(u64, crlf.len), cursor);
    }

    // 2. AnySink, anyVtable, & all legacy entry points (searchSlice, searchReader, searchRange, searchReverseSlice, searchReverseAt)
    {
        const doc =
            "row 001 ok\n" ++
            "row 002 EVENT alpha\n" ++
            "row 003 ok\n" ++
            "row 004 EVENT beta\n" ++
            "row 005 EVENT gamma\n" ++
            "row 006 ok\n";
        var f = try wg.Finder.init("EVENT", .{});

        const LegacyRec = struct {
            begins: u64 = 0,
            finishes: u64 = 0,
            offsets: [8]u64 = @splat(0),
            count: usize = 0,
            pub fn begin(self: *@This(), _: []const u8) bool {
                self.begins += 1;
                return true;
            }
            pub fn matched(self: *@This(), line: wg.Line) bool {
                self.offsets[self.count] = line.offset;
                self.count += 1;
                return true;
            }
            pub fn finish(self: *@This(), _: wg.Result) bool {
                self.finishes += 1;
                return true;
            }
        };

        const vt = wg.anyVtable(LegacyRec);

        var r1 = LegacyRec{};
        var as1 = wg.AnySink{ .ctx = &r1, .vtable = &vt };
        _ = try wg.searchSlice(wg.AnySink, &as1, doc, "s", &f, .{});
        try std.testing.expectEqual(@as(usize, 3), r1.count);
        try std.testing.expectEqual(@as(u64, 1), r1.begins);
        try std.testing.expectEqual(@as(u64, 1), r1.finishes);

        var r2 = LegacyRec{};
        var as2 = wg.AnySink.init(LegacyRec, &r2);
        var rdr = std.Io.Reader.fixed(doc);
        _ = try wg.searchReader(wg.AnySink, gpa, &as2, &rdr, "r", &f, .{});
        try std.testing.expectEqualSlices(u64, r1.offsets[0..3], r2.offsets[0..3]);

        const doc_ro: []const u8 = doc;
        const ra = wg.RandomAccess.fromSlice(&doc_ro);
        var r3 = LegacyRec{};
        var as3 = wg.AnySink.init(LegacyRec, &r3);
        _ = try wg.searchRange(wg.AnySink, gpa, &as3, ra, .{ .start = 0, .end = null }, "rng", &f, .{});
        try std.testing.expectEqualSlices(u64, r1.offsets[0..3], r3.offsets[0..3]);

        var r4 = LegacyRec{};
        var as4 = wg.AnySink.init(LegacyRec, &r4);
        _ = try wg.searchReverseSlice(wg.AnySink, &as4, doc, "rs", &f, .{});
        var r5 = LegacyRec{};
        var as5 = wg.AnySink.init(LegacyRec, &r5);
        _ = try wg.searchReverseAt(wg.AnySink, gpa, &as5, ra, "ra", &f, .{});
        try std.testing.expectEqual(@as(usize, 3), r4.count);
        try std.testing.expectEqualSlices(u64, r4.offsets[0..3], r5.offsets[0..3]);
        for (0..3) |i| {
            try std.testing.expectEqual(r1.offsets[2 - i], r4.offsets[i]);
        }
    }

    // 3. Scratch pool zero-allocation steady-state + AnyMatcher/AnyEventSink polymorphism
    {
        const payload = "a\nERROR 1\nERROR 2\nERROR 3\nb\n";
        var f_err = try wg.Finder.init("ERROR", .{});
        var counting = helpers.CountingAllocator{ .child = gpa };
        const ca = counting.allocator();
        var scratch = wg.Scratch.init(ca);
        defer scratch.deinit();

        var rdr_warm = std.Io.Reader.fixed(payload);
        var s_warm = helpers.CountEventSink{};
        _ = try wg.searchSource(helpers.CountEventSink, ca, &s_warm, &rdr_warm, "warm", &f_err, .{
            .scratch_pool = &scratch,
            .buffer_size = 4096,
        });

        counting.resetCounts();
        for (0..10) |_| {
            var rdr = std.Io.Reader.fixed(payload);
            var s = helpers.CountEventSink{};
            const r = try wg.searchSource(helpers.CountEventSink, ca, &s, &rdr, "steady", &f_err, .{
                .scratch_pool = &scratch,
                .buffer_size = 4096,
            });
            try std.testing.expectEqual(@as(u64, 3), r.matched_lines);
        }
        try std.testing.expectEqual(@as(usize, 0), counting.alloc_calls);

        const any_f = wg.AnyMatcher.init(wg.Finder, &f_err);
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        var any_s = wg.AnyEventSink.init(helpers.EventRecorder, &rec);
        const r_any = try wg.searchSourceSlice(wg.AnyEventSink, &any_s, "any", payload, any_f, .{});
        try std.testing.expectEqual(@as(u64, 3), r_any.matched_lines);
    }
}

test "Domain 7: NgramBloom zero-FN, merge, IncompatibleConfig, initBorrowed, and CRC32 corruption rejection" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const utf8_fix = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/utf8_multilingual.txt");
    defer gpa.free(utf8_fix);

    const extra = "\n2026 WARN \u{212A}elvin_probe \u{017F}ocket_io STRA\u{1E9E}E_ROAD shard_42\n";
    const corpus = try std.mem.concat(gpa, u8, &.{ utf8_fix, extra });
    defer gpa.free(corpus);

    for ([_]bool{ true, false }) |ascii_lower| {
        const cfg = wg.BloomConfig{
            .bit_count = 32768,
            .num_hashes = 3,
            .ngram_len = 3,
            .ascii_lower = ascii_lower,
        };
        var bloom = try wg.NgramBloom.init(gpa, cfg);
        defer bloom.deinit();
        bloom.addSlice(corpus);

        // Streaming chunk writer at 7B boundaries -> bit-identical Bloom bits
        var bloom_stream = try wg.NgramBloom.init(gpa, cfg);
        defer bloom_stream.deinit();
        var w = bloom_stream.writer();
        var pos: usize = 0;
        while (pos < corpus.len) {
            const end = @min(pos + 7, corpus.len);
            w.addChunk(corpus[pos..end]);
            pos = end;
        }
        try std.testing.expectEqualSlices(u8, bloom.bits, bloom_stream.bits);

        // Merge two halves (with overlap of ngram_len-1 across split) -> bit-identical to full bloom
        const mid = corpus.len / 2;
        var b1 = try wg.NgramBloom.init(gpa, cfg);
        defer b1.deinit();
        var b2 = try wg.NgramBloom.init(gpa, cfg);
        defer b2.deinit();
        b1.addSlice(corpus[0 .. mid + 2]);
        b2.addSlice(corpus[mid..]);
        try b1.merge(&b2);
        try std.testing.expectEqualSlices(u8, bloom.bits, b1.bits);

        // IncompatibleConfig error when merging mismatched configs
        var b_diff = try wg.NgramBloom.init(gpa, .{
            .bit_count = 16384,
            .num_hashes = 3,
            .ngram_len = 3,
            .ascii_lower = ascii_lower,
        });
        defer b_diff.deinit();
        try std.testing.expectError(error.IncompatibleConfig, b1.merge(&b_diff));

        // initBorrowed stack buffer without heap allocation
        var stack_bits: [4096]u8 = @splat(0);
        var borrowed = try wg.NgramBloom.initBorrowed(&stack_bits, cfg);
        borrowed.addSlice(corpus);
        try std.testing.expectEqualSlices(u8, bloom.bits, borrowed.bits);

        // CRC32 serialize / deserialize round-trip & corruption rejections
        const ser = try bloom.serializeAlloc(gpa);
        defer gpa.free(ser);
        var deser = try wg.NgramBloom.deserialize(gpa, ser);
        defer deser.deinit();
        try std.testing.expectEqualSlices(u8, bloom.bits, deser.bits);

        try std.testing.expectError(error.CorruptBloom, wg.NgramBloom.deserialize(gpa, ser[0..10]));
        const bad_magic = try gpa.dupe(u8, ser);
        defer gpa.free(bad_magic);
        bad_magic[0] ^= 0xFF;
        try std.testing.expectError(error.CorruptBloom, wg.NgramBloom.deserialize(gpa, bad_magic));

        const bad_payload = try gpa.dupe(u8, ser);
        defer gpa.free(bad_payload);
        bad_payload[24] ^= 0x80;
        try std.testing.expectError(error.CorruptBloom, wg.NgramBloom.deserialize(gpa, bad_payload));

        const bad_crc = try gpa.dupe(u8, ser);
        defer gpa.free(bad_crc);
        bad_crc[bad_crc.len - 1] ^= 0x01;
        try std.testing.expectError(error.CorruptBloom, wg.NgramBloom.deserialize(gpa, bad_crc));

        // Zero-false-negative invariant across Finder, Multi, Regex, RegexSet + Unicode folding
        const finder_cases = [_]struct { pat: []const u8, opt: wg.FindOptions }{
            .{ .pat = "kelvin_probe", .opt = .{ .case = .insensitive, .unicode_case = true } },
            .{ .pat = "socket_io", .opt = .{ .case = .insensitive, .unicode_case = true } },
            .{ .pat = "stra\u{00DF}e_road", .opt = .{ .case = .insensitive, .unicode_case = true } },
            .{ .pat = "shard_42", .opt = .{ .case = .sensitive } },
        };
        for (finder_cases) |fc| {
            const f = try wg.Finder.init(fc.pat, fc.opt);
            if (f.find(corpus, 0, .earliest) != null) {
                try std.testing.expect(deser.mayContainFinder(&f));
                try std.testing.expect(deser.mayContainMatcher(&f));
            }
        }

        const pats = [_][]const u8{ "nonexistent_aaa", "kelvin_probe", "nonexistent_bbb" };
        var m = try wg.Multi.init(gpa, &pats, .{ .case = .insensitive, .unicode_case = true });
        defer m.deinit();
        try std.testing.expect(deser.mayContainMulti(&m));

        var re = try wg.Regex.init(gpa, "shard_[0-9]{2}", .{});
        defer re.deinit();
        try std.testing.expect(deser.mayContainRegex(&re));

        const rpats = [_][]const u8{ "DOES_NOT_EXIST_99", "WARN .*shard_[0-9]{2}" };
        var rs = try wg.RegexSet.init(gpa, &rpats, .{});
        defer rs.deinit();
        try std.testing.expect(deser.mayContainRegexSet(&rs));

        const f_absent = try wg.Finder.init("QXJ_IMPOSSIBLE_ABSENT_TOKEN_777123", .{});
        try std.testing.expect(!deser.mayContainFinder(&f_absent));
    }
}

test "Domain 7: Multi-threaded shared-matcher stress and live cross-thread CancelToken" {
    if (builtin.single_threaded) return;

    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const sample = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt");
    defer gpa.free(sample);

    // 1. Multi-threaded shared-matcher stress (4 threads x 30 iters across Finder, Multi, Regex, RegexSet)
    {
        const f = try wg.Finder.init("Sherlock Holmes", .{});
        const mpats = [_][]const u8{ "Sherlock Holmes", "COMPRESS_NEEDLE_ALPHA", "ERROR [http]" };
        var m = try wg.Multi.init(gpa, &mpats, .{});
        defer m.deinit();
        var re = try wg.Regex.init(gpa, "(?:Sherlock|COMPRESS_NEEDLE_[A-Z]+)", .{});
        defer re.deinit();
        const rpats = [_][]const u8{ "Sherlock\\s+Holmes", "COMPRESS_NEEDLE_ALPHA", "ERROR\\s+\\[http\\]" };
        var rs = try wg.RegexSet.init(gpa, &rpats, .{});
        defer rs.deinit();

        // Compute single-threaded reference totals
        var sf = helpers.CountEventSink{};
        var sm = helpers.CountEventSink{};
        var sr = helpers.CountEventSink{};
        var srs = helpers.CountEventSink{};
        const exp_f = (try wg.searchSourceSlice(helpers.CountEventSink, &sf, "f", sample, &f, .{})).matches;
        const exp_m = (try wg.searchSourceSlice(helpers.CountEventSink, &sm, "m", sample, &m, .{})).matches;
        const exp_r = (try wg.searchSourceSlice(helpers.CountEventSink, &sr, "r", sample, &re, .{})).matches;
        const exp_rs = (try wg.searchSourceSlice(helpers.CountEventSink, &srs, "rs", sample, &rs, .{})).matched_lines;

        const WorkerCtx = struct {
            hay: []const u8,
            f: *const wg.Finder,
            m: *const wg.Multi,
            re: *const wg.Regex,
            rs: *const wg.RegexSet,
            exp_f: u64,
            exp_m: u64,
            exp_r: u64,
            exp_rs: u64,
            failed: std.atomic.Value(bool) = .init(false),

            fn run(self: *@This()) void {
                var scratch = wg.Scratch.init(std.heap.page_allocator);
                defer scratch.deinit();
                const cfg = wg.SearchConfig{ .scratch_pool = &scratch };
                for (0..30) |_| {
                    var s1 = helpers.CountEventSink{};
                    const r1 = wg.searchSourceSlice(helpers.CountEventSink, &s1, "f", self.hay, self.f, cfg) catch {
                        self.failed.store(true, .release);
                        return;
                    };
                    var s2 = helpers.CountEventSink{};
                    const r2 = wg.searchSourceSlice(helpers.CountEventSink, &s2, "m", self.hay, self.m, cfg) catch {
                        self.failed.store(true, .release);
                        return;
                    };
                    var s3 = helpers.CountEventSink{};
                    const r3 = wg.searchSourceSlice(helpers.CountEventSink, &s3, "r", self.hay, self.re, cfg) catch {
                        self.failed.store(true, .release);
                        return;
                    };
                    var s4 = helpers.CountEventSink{};
                    const r4 = wg.searchSourceSlice(helpers.CountEventSink, &s4, "rs", self.hay, self.rs, cfg) catch {
                        self.failed.store(true, .release);
                        return;
                    };
                    if (r1.matches != self.exp_f or r2.matches != self.exp_m or r3.matches != self.exp_r or r4.matched_lines != self.exp_rs) {
                        self.failed.store(true, .release);
                        return;
                    }
                }
            }
        };

        var wctx = WorkerCtx{
            .hay = sample,
            .f = &f,
            .m = &m,
            .re = &re,
            .rs = &rs,
            .exp_f = exp_f,
            .exp_m = exp_m,
            .exp_r = exp_r,
            .exp_rs = exp_rs,
        };
        var threads: [4]std.Thread = undefined;
        for (&threads) |*t| {
            t.* = try std.Thread.spawn(.{}, WorkerCtx.run, .{&wctx});
        }
        for (threads) |t| t.join();
        try std.testing.expect(!wctx.failed.load(.acquire));
    }

    // 2. Live cross-thread CancelToken: worker actively streams chunks; main thread cancels mid-flight
    {
        const InfiniteLineReader = struct {
            started: *std.atomic.Value(bool),
            chunks_served: std.atomic.Value(usize) = .init(0),
            interface: std.Io.Reader,

            fn init(started: *std.atomic.Value(bool), buf: []u8) @This() {
                return .{
                    .started = started,
                    .interface = .{
                        .vtable = &.{ .stream = stream },
                        .buffer = buf,
                        .seek = 0,
                        .end = 0,
                    },
                };
            }

            fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("interface", r));
                const line = "live_cancel_probe_line_without_hit_0123456789abcdef\n";
                const n = try w.write(limit.sliceConst(line));
                _ = self.chunks_served.fetchAdd(1, .monotonic);
                self.started.store(true, .release);
                std.Thread.yield() catch {};
                return n;
            }
        };

        const CancelWorker = struct {
            started: std.atomic.Value(bool) = .init(false),
            cancel: std.atomic.Value(bool) = .init(false),
            limit_hit: wg.LimitHit = .none,
            partial: bool = false,
            err_flag: bool = false,

            fn run(self: *@This()) void {
                var f_miss = wg.Finder.init("NEVER_APPEARS_LIVE_CANCEL", .{}) catch {
                    self.err_flag = true;
                    return;
                };
                var rbuf: [128]u8 = undefined;
                var inf = InfiniteLineReader.init(&self.started, &rbuf);
                var sink = helpers.CountEventSink{};
                const res = wg.searchSource(helpers.CountEventSink, std.heap.page_allocator, &sink, &inf.interface, "live_can", &f_miss, .{
                    .buffer_size = 256,
                    .max_source_bytes = 64 * 1024 * 1024,
                    .max_request_bytes = 64 * 1024 * 1024,
                    .cancel = &self.cancel,
                }) catch {
                    self.err_flag = true;
                    return;
                };
                self.limit_hit = res.limit_hit;
                self.partial = res.partial;
            }
        };

        var cw = CancelWorker{};
        const worker = try std.Thread.spawn(.{}, CancelWorker.run, .{&cw});
        while (!cw.started.load(.acquire)) {
            std.Thread.yield() catch {};
        }
        cw.cancel.store(true, .release);
        worker.join();

        try std.testing.expect(!cw.err_flag);
        try std.testing.expectEqual(wg.LimitHit.cancelled, cw.limit_hit);
        try std.testing.expect(cw.partial);
    }
}

test "Domain 7: Zero-disk Virtual5GiBSource (>4 GiB u64 offsets: searchSourceRange, probeLineAt, ZstdSeekTable)" {
    const gpa = std.testing.allocator;

    const four_gib: u64 = 0x1_0000_0000;
    const five_gib: u64 = 5 * 1024 * 1024 * 1024;
    const total_virtual_size: u64 = five_gib + 131_072; // 5 GiB + 128 KiB
    const line_stride: u64 = 64;

    const PlantedLine = struct {
        offset: u64,
        text: *const [64]u8,
    };
    const planted = [_]PlantedLine{
        .{ .offset = four_gib + 4096, .text = "V5G_ALPHA_NEEDLE_PAST_4GIB_001_00000000000000000000000000000000\n" },
        .{ .offset = four_gib + 16384, .text = "V5G_BETA_NEEDLE_STRADDLE_4GIB_002_00000000000000000000000000000\n" },
        .{ .offset = four_gib + 65472, .text = "V5G_GAMMA_NEEDLE_TAIL_4GIB_003_00000000000000000000000000000000\n" },
        .{ .offset = five_gib + 65536, .text = "V5G_OMEGA_NEEDLE_PAST_5GIB_004_00000000000000000000000000000000\n" },
    };

    const Virtual5GiBSource = struct {
        size: u64 = total_virtual_size,
        reads: usize = 0,

        const pad_line: *const [64]u8 = "pad_line_000000000000000000000000000000000000000000000000000000\n";

        fn lineBytesAt(line_base: u64) *const [64]u8 {
            for (planted) |pl| {
                if (pl.offset == line_base) return pl.text;
            }
            return pad_line;
        }

        fn readAt(raw: ?*anyopaque, offset: u64, dest: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.reads += 1;
            if (offset >= self.size or dest.len == 0) return 0;
            const avail = @min(@as(u64, dest.len), self.size - offset);
            const n: usize = @intCast(avail);
            var written: usize = 0;
            while (written < n) {
                const cur = offset + written;
                const line_base = (cur / line_stride) * line_stride;
                const in_line: usize = @intCast(cur - line_base);
                const take = @min(n - written, @as(usize, @intCast(line_stride)) - in_line);
                const src = lineBytesAt(line_base);
                @memcpy(dest[written .. written + take], src[in_line .. in_line + take]);
                written += take;
            }
            return n;
        }

        fn randomAccess(self: *@This()) wg.RandomAccess {
            return .{
                .ctx = self,
                .read_at = readAt,
                .size = self.size,
            };
        }
    };

    var vsrc = Virtual5GiBSource{};
    const ra = vsrc.randomAccess();

    // 1. searchSourceRange past 4 GiB: [4 GiB + 4096 .. 4 GiB + 65536) finds all 3 needles with exact u64 offsets
    {
        var f = try wg.Finder.init("NEEDLE", .{});
        var rec = helpers.EventRecorder.init(gpa);
        defer rec.deinit();
        const r = try wg.searchSourceRange(
            helpers.EventRecorder,
            gpa,
            &rec,
            ra,
            .{ .start = four_gib + 4096, .end = four_gib + 65536 },
            "virtual_5gib",
            &f,
            .{ .buffer_size = 8192 },
        );
        try std.testing.expectEqual(wg.Outcome.complete, r.outcome);
        try std.testing.expectEqual(@as(u64, 3), r.matched_lines);
        try std.testing.expectEqual(@as(u64, 3), r.matches);
        try std.testing.expectEqual(@as(usize, 3), rec.match_lines.items.len);
        try std.testing.expectEqual(planted[0].offset, rec.match_lines.items[0].absolute_offset);
        try std.testing.expectEqual(planted[1].offset, rec.match_lines.items[1].absolute_offset);
        try std.testing.expectEqual(planted[2].offset, rec.match_lines.items[2].absolute_offset);
        try std.testing.expectEqualStrings(planted[0].text[0..63], rec.match_lines.items[0].bytes);
        try std.testing.expectEqualStrings(planted[1].text[0..63], rec.match_lines.items[1].bytes);
        try std.testing.expectEqualStrings(planted[2].text[0..63], rec.match_lines.items[2].bytes);
        // Verify u64 high bits were never truncated to u32
        for (rec.match_lines.items) |ev| {
            try std.testing.expect(ev.absolute_offset > four_gib);
        }
    }

    // 2. searchSource with custom read_at callback past 5 GiB
    {
        var f5 = try wg.Finder.init("V5G_OMEGA_NEEDLE_PAST_5GIB_004", .{});
        var dummy = std.Io.Reader.fixed("");
        var rec5 = helpers.EventRecorder.init(gpa);
        defer rec5.deinit();
        const r5 = try wg.searchSource(helpers.EventRecorder, gpa, &rec5, &dummy, "v5g_tail", &f5, .{
            .byte_range = .{ .start = five_gib + 65000, .end = total_virtual_size },
            .range_align_lines = true,
            .read_at = Virtual5GiBSource.readAt,
            .read_at_ctx = &vsrc,
            .buffer_size = 4096,
        });
        try std.testing.expectEqual(@as(u64, 1), r5.matched_lines);
        try std.testing.expectEqual(planted[3].offset, rec5.match_lines.items[0].absolute_offset);
    }

    // 3. probeLineAt & probeLineAtBuf at >4 GiB and >5 GiB offsets (partition invariant + exact bytes)
    {
        for (planted) |pl| {
            var lp = (try wg.probeLineAt(gpa, ra, pl.offset + 19, .{})) orelse return error.ExpectedProbe;
            defer lp.deinit(gpa);
            try std.testing.expectEqual(pl.offset, lp.start_offset);
            try std.testing.expectEqual(pl.offset + 63, lp.end_offset);
            try std.testing.expectEqual(pl.offset + 64, lp.raw_end_offset);
            try std.testing.expectEqualStrings(pl.text[0..63], lp.bytes);

            var stack_buf: [128]u8 = undefined;
            const lp_buf = (try wg.probeLineAtBuf(ra, pl.offset + 63, &stack_buf, .{})) orelse return error.ExpectedProbe;
            try std.testing.expectEqual(pl.offset, lp_buf.start_offset);
            try std.testing.expectEqual(pl.offset + 64, lp_buf.raw_end_offset);
            try std.testing.expectEqualStrings(pl.text[0..63], lp_buf.bytes);
        }
    }

    // 4. ZstdSeekTable multi-frame >4 GiB total_uncompressed_size (zero disk, <256 KiB RAM):
    //    5 virtual 1 GiB frames (5 GiB prefix) + 1 real compressed Zstd frame past 5 GiB!
    {
        // Build a ~4.2 KiB tail payload so `probeLineAt`'s 4 KiB backward scan stays inside frame 5.
        var tail_buf: std.ArrayList(u8) = .empty;
        defer tail_buf.deinit(gpa);
        for (0..66) |_| {
            try tail_buf.appendSlice(gpa, "frame5_pad_line_00000000000000000000000000000000000000000000000\n");
        }
        try tail_buf.appendSlice(gpa, "ZSTD_SEEKABLE_PAST_4GIB_NEEDLE_LINE\nfooter_past_5gib\n");
        const tail_plain = tail_buf.items;

        const real_seekable = try wg.seekable.compressSeekableZstdAlloc(gpa, tail_plain, 8192);
        defer gpa.free(real_seekable);

        var real_tbl = try wg.ZstdSeekTable.parseFromSlice(gpa, real_seekable);
        defer real_tbl.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), real_tbl.entries.len);
        const real_entry = real_tbl.entries[0];
        const real_frame_bytes = real_seekable[0..real_entry.compressed_size];

        const one_gib: u32 = 1024 * 1024 * 1024;
        const fake_comp_size: u32 = 4096;
        var entries: [6]wg.ZstdSeekTable.FrameEntry = undefined;
        var comp_off: u64 = 0;
        var uncomp_off: u64 = 0;
        for (0..5) |i| {
            entries[i] = .{
                .frame_index = @intCast(i),
                .comp_offset = comp_off,
                .compressed_size = fake_comp_size,
                .uncomp_offset = uncomp_off,
                .uncompressed_size = one_gib,
                .checksum = 0,
            };
            comp_off += fake_comp_size;
            uncomp_off += one_gib;
        }
        const tail_comp_off = comp_off;
        const tail_uncomp_off = uncomp_off;
        try std.testing.expectEqual(five_gib, tail_uncomp_off);

        entries[5] = .{
            .frame_index = 5,
            .comp_offset = tail_comp_off,
            .compressed_size = real_entry.compressed_size,
            .uncomp_offset = tail_uncomp_off,
            .uncompressed_size = real_entry.uncompressed_size,
            .checksum = real_entry.checksum,
        };

        const vtable = wg.ZstdSeekTable{
            .entries = &entries,
            .has_checksum = true,
            .total_compressed_size = tail_comp_off + real_entry.compressed_size,
            .total_uncompressed_size = tail_uncomp_off + real_entry.uncompressed_size,
        };
        const st_bytes = try vtable.serializeAlloc(gpa);
        defer gpa.free(st_bytes);

        const VirtualZstd5GiB = struct {
            tail_comp_off: u64,
            real_frame: []const u8,
            seek_table: []const u8,

            fn totalSize(self: @This()) u64 {
                return self.tail_comp_off + self.real_frame.len + self.seek_table.len;
            }

            fn readAt(raw: ?*anyopaque, offset: u64, dest: []u8) anyerror!usize {
                const self: *const @This() = @ptrCast(@alignCast(raw.?));
                const sz = self.totalSize();
                if (offset >= sz or dest.len == 0) return 0;
                const n: usize = @intCast(@min(@as(u64, dest.len), sz - offset));
                const frame_end = self.tail_comp_off + self.real_frame.len;
                for (0..n) |i| {
                    const pos = offset + i;
                    if (pos < self.tail_comp_off) {
                        dest[i] = 0;
                    } else if (pos < frame_end) {
                        dest[i] = self.real_frame[@intCast(pos - self.tail_comp_off)];
                    } else {
                        dest[i] = self.seek_table[@intCast(pos - frame_end)];
                    }
                }
                return n;
            }
        };

        var vz = VirtualZstd5GiB{
            .tail_comp_off = tail_comp_off,
            .real_frame = real_frame_bytes,
            .seek_table = st_bytes,
        };
        const ra_comp = wg.RandomAccess{
            .ctx = &vz,
            .read_at = VirtualZstd5GiB.readAt,
            .size = vz.totalSize(),
        };

        var parsed = try wg.ZstdSeekTable.parseFromRandomAccess(gpa, ra_comp);
        defer parsed.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 6), parsed.entries.len);
        try std.testing.expectEqual(five_gib + tail_plain.len, parsed.total_uncompressed_size);
        try std.testing.expect(parsed.total_uncompressed_size > four_gib);
        try std.testing.expectEqual(five_gib, parsed.entries[5].uncomp_offset);

        const sz_reader = wg.SeekableZstdReader.init(gpa, ra_comp, &parsed);
        const ra_uncomp = sz_reader.randomAccess();

        // Probe line inside frame 5 past 5 GiB
        const needle_rel: u64 = @intCast(std.mem.find(u8, tail_plain, "ZSTD_SEEKABLE_PAST_4GIB_NEEDLE_LINE").?);
        var lp_z = (try wg.probeLineAt(gpa, ra_uncomp, five_gib + needle_rel + 5, .{})) orelse return error.ExpectedProbe;
        defer lp_z.deinit(gpa);
        try std.testing.expectEqual(five_gib + needle_rel, lp_z.start_offset);
        try std.testing.expectEqualStrings("ZSTD_SEEKABLE_PAST_4GIB_NEEDLE_LINE", lp_z.bytes);

        // Search range across frame 5 past 5 GiB
        var f_z = try wg.Finder.init("ZSTD_SEEKABLE_PAST_4GIB_NEEDLE_LINE", .{});
        var rec_z = helpers.EventRecorder.init(gpa);
        defer rec_z.deinit();
        const rz = try wg.searchSourceRange(
            helpers.EventRecorder,
            gpa,
            &rec_z,
            ra_uncomp,
            .{ .start = five_gib, .end = five_gib + tail_plain.len },
            "vzstd_5gib",
            &f_z,
            .{},
        );
        try std.testing.expectEqual(@as(u64, 1), rz.matched_lines);
        try std.testing.expectEqual(five_gib + needle_rel, rec_z.match_lines.items[0].absolute_offset);
    }
}

test "Domain 7: OOM fault injection (full fail_index + resize_fail_index sweeps, transcoding & decompression OOM)" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const max_oom_sweep: usize = 16_384;

    const tar_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/archive.tar");
    defer gpa.free(tar_bytes);
    const mm_gz = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample_multimember.txt.gz");
    defer gpa.free(mm_gz);
    const sample_zst = try helpers.readFixture(gpa, io, "corpus/fixtures/compressed/sample.txt.zst");
    defer gpa.free(sample_zst);
    const gb18030_bytes = try helpers.readFixture(gpa, io, "corpus/fixtures/encodings/gb18030_4byte.txt");
    defer gpa.free(gb18030_bytes);

    // 1. Multi.init OOM + resize_fail_index safety
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn call(alloc: std.mem.Allocator) !void {
            const pats = [_][]const u8{ "ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT" };
            var m = try wg.Multi.init(alloc, &pats, .{});
            defer m.deinit();
            try std.testing.expect(m.find("xxxCHARLIEyyy", 0, .earliest) != null);
        }
    }.call, .{});
    {
        const pats = [_][]const u8{ "ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT" };
        var dry = std.testing.FailingAllocator.init(gpa, .{});
        {
            var m = try wg.Multi.init(dry.allocator(), &pats, .{});
            m.deinit();
        }
        var r_idx: usize = 0;
        while (r_idx <= dry.resize_index and r_idx < max_oom_sweep) : (r_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .resize_fail_index = r_idx });
            var m = wg.Multi.init(fa.allocator(), &pats, .{}) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            defer m.deinit();
            try std.testing.expect(m.find("xxxCHARLIEyyy", 0, .earliest) != null);
        }
    }

    // 2. Regex.init & RegexSet.init exhaustive OOM + resize_fail_index sweeps (until !has_induced_failure, ceiling 16_384)
    {
        var fail_idx: usize = 0;
        while (fail_idx < max_oom_sweep) : (fail_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_idx });
            var re = wg.Regex.init(fa.allocator(), "(?P<lvl>ERROR|WARN)\\s+[0-9]{3}", .{}) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            defer re.deinit();
            try std.testing.expect(re.find("WARN 404", 0, .earliest) != null);
            try std.testing.expect(re.find("INFO 200", 0, .earliest) == null);
            if (!fa.has_induced_failure) break;
        }
        try std.testing.expect(fail_idx < max_oom_sweep);

        var dry = std.testing.FailingAllocator.init(gpa, .{});
        {
            var re = try wg.Regex.init(dry.allocator(), "(?P<lvl>ERROR|WARN)\\s+[0-9]{3}", .{});
            re.deinit();
        }
        var r_idx: usize = 0;
        while (r_idx <= dry.resize_index and r_idx < max_oom_sweep) : (r_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .resize_fail_index = r_idx });
            var re = wg.Regex.init(fa.allocator(), "(?P<lvl>ERROR|WARN)\\s+[0-9]{3}", .{}) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            defer re.deinit();
            try std.testing.expect(re.find("WARN 404", 0, .earliest) != null);
        }
    }

    {
        const rpats = [_][]const u8{ "ERROR [0-9]+", "WARN [a-z]+", "FATAL" };
        var fail_idx: usize = 0;
        while (fail_idx < max_oom_sweep) : (fail_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_idx });
            var rs = wg.RegexSet.init(fa.allocator(), &rpats, .{}) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            defer rs.deinit();
            try std.testing.expect(rs.isMatch("WARN ok"));
            try std.testing.expect(!rs.isMatch("DEBUG none"));
            if (!fa.has_induced_failure) break;
        }
        try std.testing.expect(fail_idx < max_oom_sweep);

        var dry = std.testing.FailingAllocator.init(gpa, .{});
        {
            var rs = try wg.RegexSet.init(dry.allocator(), &rpats, .{});
            rs.deinit();
        }
        var r_idx: usize = 0;
        while (r_idx <= dry.resize_index and r_idx < max_oom_sweep) : (r_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .resize_fail_index = r_idx });
            var rs = wg.RegexSet.init(fa.allocator(), &rpats, .{}) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            defer rs.deinit();
            try std.testing.expect(rs.isMatch("WARN ok"));
        }
    }

    // 3. NgramBloom.init + serializeAlloc + deserialize OOM safety
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn call(alloc: std.mem.Allocator) !void {
            var b = try wg.NgramBloom.init(alloc, .{ .bit_count = 1024, .num_hashes = 3, .ngram_len = 3 });
            defer b.deinit();
            b.addSlice("oom_bloom_probe_payload");
            const ser = try b.serializeAlloc(alloc);
            defer alloc.free(ser);
            var b2 = try wg.NgramBloom.deserialize(alloc, ser);
            defer b2.deinit();
        }
    }.call, .{});

    // 4. Streaming searchSource OOM + resize_fail_index safety across plain+context, GB18030 transcoding+context,
    //    Gzip decompression+context, and Zstd decompression+context
    {
        const StreamOomCase = struct {
            data: []const u8,
            needle: []const u8,
            exp_lines: u64,
            cfg: wg.SearchConfig,
        };
        const cases = [_]StreamOomCase{
            .{
                .data = "line 1\nline 2 HIT\nline 3\n",
                .needle = "HIT",
                .exp_lines = 1,
                .cfg = .{ .buffer_size = 64, .before = 1, .after = 1 },
            },
            .{
                .data = gb18030_bytes,
                .needle = "GB18030_NEEDLE",
                .exp_lines = 3,
                .cfg = .{ .encoding = .gb18030, .buffer_size = 128, .before = 1, .after = 1 },
            },
            .{
                .data = mm_gz,
                .needle = "COMPRESS_NEEDLE_ALPHA",
                .exp_lines = 5,
                .cfg = .{ .compression = .gzip, .buffer_size = 512, .before = 1, .after = 1 },
            },
            .{
                .data = sample_zst,
                .needle = "COMPRESS_NEEDLE_ALPHA",
                .exp_lines = 5,
                .cfg = .{ .compression = .zstd, .buffer_size = 512, .before = 1, .after = 1 },
            },
        };

        for (cases) |sc| {
            var f = try wg.Finder.init(sc.needle, .{});

            // Full alloc fail_index sweep until !has_induced_failure
            var fail_idx: usize = 0;
            while (fail_idx < max_oom_sweep) : (fail_idx += 1) {
                var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_idx });
                var rdr = std.Io.Reader.fixed(sc.data);
                var sink = helpers.CountEventSink{};
                const res = wg.searchSource(helpers.CountEventSink, fa.allocator(), &sink, &rdr, "oom_s", &f, sc.cfg) catch |err| {
                    try std.testing.expectEqual(error.OutOfMemory, err);
                    continue;
                };
                if (!fa.has_induced_failure) {
                    try std.testing.expectEqual(sc.exp_lines, res.matched_lines);
                    break;
                }
            }
            try std.testing.expect(fail_idx < max_oom_sweep);

            // Resize failure sweep
            var dry = std.testing.FailingAllocator.init(gpa, .{});
            {
                var rdr = std.Io.Reader.fixed(sc.data);
                var sink = helpers.CountEventSink{};
                const res = try wg.searchSource(helpers.CountEventSink, dry.allocator(), &sink, &rdr, "oom_dry", &f, sc.cfg);
                try std.testing.expectEqual(sc.exp_lines, res.matched_lines);
            }
            var r_idx: usize = 0;
            while (r_idx <= dry.resize_index and r_idx < max_oom_sweep) : (r_idx += 1) {
                var fa = std.testing.FailingAllocator.init(gpa, .{ .resize_fail_index = r_idx });
                var rdr = std.Io.Reader.fixed(sc.data);
                var sink = helpers.CountEventSink{};
                const res = wg.searchSource(helpers.CountEventSink, fa.allocator(), &sink, &rdr, "oom_r", &f, sc.cfg) catch |err| {
                    try std.testing.expectEqual(error.OutOfMemory, err);
                    continue;
                };
                try std.testing.expectEqual(sc.exp_lines, res.matched_lines);
            }
        }
    }

    // 5. ArchiveTree.initFromSlice OOM + resize_fail_index safety
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn call(alloc: std.mem.Allocator, bytes: []const u8) !void {
            var tree = try wg.ArchiveTree.initFromSlice(alloc, bytes, .{});
            defer tree.deinit();
        }
    }.call, .{tar_bytes});
    {
        var dry = std.testing.FailingAllocator.init(gpa, .{});
        {
            var tree = try wg.ArchiveTree.initFromSlice(dry.allocator(), tar_bytes, .{});
            tree.deinit();
        }
        var r_idx: usize = 0;
        while (r_idx <= dry.resize_index and r_idx < max_oom_sweep) : (r_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .resize_fail_index = r_idx });
            var tree = wg.ArchiveTree.initFromSlice(fa.allocator(), tar_bytes, .{}) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            tree.deinit();
        }
    }

    // 6. GzipIndex.buildFromSlice + serializeAlloc + deserialize OOM + resize_fail_index safety
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn call(alloc: std.mem.Allocator, bytes: []const u8) !void {
            var gidx = try wg.GzipIndex.buildFromSlice(alloc, bytes, 0);
            defer gidx.deinit(alloc);
            const ser = try gidx.serializeAlloc(alloc);
            defer alloc.free(ser);
            var gidx2 = try wg.GzipIndex.deserialize(alloc, ser);
            defer gidx2.deinit(alloc);
        }
    }.call, .{mm_gz});
    {
        var dry = std.testing.FailingAllocator.init(gpa, .{});
        {
            var gidx = try wg.GzipIndex.buildFromSlice(dry.allocator(), mm_gz, 0);
            gidx.deinit(dry.allocator());
        }
        var r_idx: usize = 0;
        while (r_idx <= dry.resize_index and r_idx < max_oom_sweep) : (r_idx += 1) {
            var fa = std.testing.FailingAllocator.init(gpa, .{ .resize_fail_index = r_idx });
            var gidx = wg.GzipIndex.buildFromSlice(fa.allocator(), mm_gz, 0) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            gidx.deinit(fa.allocator());
        }
    }
}
