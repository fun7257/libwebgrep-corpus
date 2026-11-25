//! Standalone Randomized Property & Metamorphic Conformance Suite (`suites/property/main.zig`)
//!
//! Public-API-only (`@import("libwebgrep")`) deterministic property testing with PRNG seed
//! `0x5EED_C0DE_2026` covering four high-leverage engine invariants:
//!   (a) Random `Multi` pattern sets (1..256 patterns, overlapping prefixes, sensitive/insensitive/smart,
//!       ASCII + Unicode simple case folding) vs independent naive `bruteForceMultiFind` across
//!       `.earliest` and `.leftmost_first`.
//!   (b) Metamorphic `Regex` & `RegexSet` equivalence: pure PikeVM (`max_dfa_states = 0`) vs
//!       default AOT DFAs vs forced `LazySetDfa` / low-state cache thrash on >= 20 KiB haystacks,
//!       including `findCaptures` slot-by-slot parity on nested/optional groups up to 32 groups.
//!   (c) `NgramBloom` zero-false-negative invariant (`matcher.find != null => mayContainMatcher == true`)
//!       across 220+ randomized UTF-8 haystacks including `k/K`, `s/ſ`, `ß/ẞ`, `İ/ı`.
//!   (d) Randomized chunk-size (1..513 B) streaming + `Flow.pause`/`resumeSourceSlice` +
//!       `Flow.skipTo` vs single-slice `searchSourceSlice` equivalence.

const std = @import("std");
const wg = @import("libwebgrep");

pub const default_seed: u64 = 0x5EED_C0DE_2026;

// ============================================================================
// Independent Scalar Reference Helpers (Zero Shared Code With libwebgrep)
// ============================================================================

/// Canonicalizes codepoints in our property-test Unicode folding alphabet under Unicode Simple Case Folding (C+S).
fn foldScalarCodepoint(cp: u21, unicode_case: bool) u21 {
    if (cp >= 'A' and cp <= 'Z') return cp + 32;
    if (!unicode_case) return cp;
    return switch (cp) {
        0x212A => 'k', // Kelvin sign 'K' -> 'k'
        0x017F => 's', // Long s 'ſ' -> 's'
        0x1E9E => 0x00DF, // Capital sharp S 'ẞ' -> 'ß'
        0x00C9 => 0x00E9, // 'É' -> 'é'
        0x03A3, 0x03C2 => 0x03C3, // Greek 'Σ' / final 'ς' -> 'σ'
        0x03A9 => 0x03C9, // Greek 'Ω' -> 'ω'
        0x041F => 0x043F, // Cyrillic 'П' -> 'п'
        else => cp,
    };
}

fn scalarPatternHasUpper(pat: []const u8, unicode_case: bool) bool {
    var i: usize = 0;
    while (i < pat.len) {
        const b = pat[i];
        if (b < 0x80) {
            if (b >= 'A' and b <= 'Z') return true;
            i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
            i += 1;
            continue;
        };
        if (i + seq_len > pat.len) break;
        const cp = std.unicode.utf8Decode(pat[i .. i + seq_len]) catch {
            i += 1;
            continue;
        };
        if (unicode_case) {
            switch (cp) {
                0x212A, 0x1E9E, 0x00C9, 0x03A3, 0x03A9, 0x041F, 0x0130 => return true,
                else => {},
            }
        }
        i += seq_len;
    }
    return false;
}

/// Attempts to match `pat` at exact byte offset `pos` in `haystack`, returning end byte offset if matched.
fn scalarMatchAt(haystack: []const u8, pos: usize, pat: []const u8, ignore_case: bool, unicode_case: bool) ?usize {
    if (!ignore_case) {
        if (pos + pat.len > haystack.len) return null;
        if (std.mem.eql(u8, haystack[pos .. pos + pat.len], pat)) return pos + pat.len;
        return null;
    }
    if (!unicode_case) {
        if (pos + pat.len > haystack.len) return null;
        if (std.ascii.eqlIgnoreCase(haystack[pos .. pos + pat.len], pat)) return pos + pat.len;
        return null;
    }
    // Codepoint-by-codepoint Unicode simple case-folded comparison (lengths in UTF-8 bytes can differ, e.g. 'k' 1B vs 'K' 3B)
    var hi: usize = pos;
    var pi: usize = 0;
    while (pi < pat.len) {
        if (hi >= haystack.len) return null;
        const p_len = std.unicode.utf8ByteSequenceLength(pat[pi]) catch return null;
        const h_len = std.unicode.utf8ByteSequenceLength(haystack[hi]) catch return null;
        if (pi + p_len > pat.len or hi + h_len > haystack.len) return null;
        const p_cp = std.unicode.utf8Decode(pat[pi .. pi + p_len]) catch return null;
        const h_cp = std.unicode.utf8Decode(haystack[hi .. hi + h_len]) catch return null;
        if (foldScalarCodepoint(p_cp, true) != foldScalarCodepoint(h_cp, true)) return null;
        pi += p_len;
        hi += h_len;
    }
    return hi;
}

fn isBetterMatch(cand: wg.Match, cur_opt: ?wg.Match, mode: wg.MatchMode) bool {
    const cur = cur_opt orelse return true;
    return switch (mode) {
        .earliest => {
            if (cand.end != cur.end) return cand.end < cur.end;
            if (cand.start != cur.start) return cand.start < cur.start;
            return cand.pattern_id.? < cur.pattern_id.?;
        },
        .leftmost_first => {
            if (cand.start != cur.start) return cand.start < cur.start;
            return cand.pattern_id.? < cur.pattern_id.?;
        },
    };
}

fn bruteForceMultiFind(
    patterns: []const []const u8,
    haystack: []const u8,
    start: usize,
    mode: wg.MatchMode,
    opts: wg.FindOptions,
) ?wg.Match {
    if (start > haystack.len) return null;
    var best: ?wg.Match = null;
    for (patterns, 0..) |pat, pid_usize| {
        const pid: u32 = @intCast(pid_usize);
        if (pat.len == 0) {
            const cand = wg.Match{ .start = start, .end = start, .pattern_id = pid };
            if (isBetterMatch(cand, best, mode)) best = cand;
            continue;
        }
        const ignore_case = switch (opts.case) {
            .sensitive => false,
            .insensitive => true,
            .smart => !scalarPatternHasUpper(pat, opts.unicode_case),
        };
        var pos = start;
        while (pos < haystack.len) {
            if (scalarMatchAt(haystack, pos, pat, ignore_case, opts.unicode_case)) |end| {
                const cand = wg.Match{ .start = pos, .end = end, .pattern_id = pid };
                if (isBetterMatch(cand, best, mode)) best = cand;
                break;
            }
            if (ignore_case and opts.unicode_case) {
                const step = std.unicode.utf8ByteSequenceLength(haystack[pos]) catch 1;
                pos += if (pos + step <= haystack.len) step else 1;
            } else {
                pos += 1;
            }
        }
    }
    return best;
}

// ============================================================================
// Property (a): Random Multi Pattern Sets (1..256) vs bruteForceMultiFind
// ============================================================================

test "Property (a): Random Multi pattern sets (1..256, overlapping prefixes, ASCII+Unicode folding) vs bruteForceMultiFind" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(default_seed);
    const rand = prng.random();

    const ascii_tokens = [_][]const u8{ "a", "b", "c", "d", "k", "s", "A", "B", "K", "S", "0", "_" };
    const unicode_tokens = [_][]const u8{
        "a",        "b",        "k",        "K",        "\u{212A}", // k / K / Kelvin
        "s",        "S",        "\u{017F}", // s / S / long-s
        "\u{00DF}", "\u{1E9E}", // ß / ẞ
        "\u{00E9}", "\u{00C9}", // é / É
        "\u{03A3}", "\u{03C3}", "\u{03C2}", // Σ / σ / ς
        "\u{03A9}", "\u{03C9}", // Ω / ω
    };

    const pat_counts = [_]usize{ 1, 2, 3, 5, 9, 17, 32, 64, 128, 256 };
    const case_modes = [_]wg.CaseMode{ .sensitive, .insensitive, .smart };

    var total_verifications: usize = 0;

    for (pat_counts) |count| {
        for ([_]bool{ false, true }) |use_unicode| {
            // Keep Unicode variant expansion comfortably within Multi caps while hitting all 4 tiers on ASCII
            if (use_unicode and count > 32) continue;

            const tokens: []const []const u8 = if (use_unicode) &unicode_tokens else &ascii_tokens;
            const case_mode = case_modes[rand.uintLessThan(usize, case_modes.len)];
            const opts = wg.FindOptions{
                .case = case_mode,
                .unicode_case = use_unicode,
            };

            var pat_storage = try gpa.alloc([]u8, count);
            defer {
                for (pat_storage) |p| gpa.free(p);
                gpa.free(pat_storage);
            }
            var pat_slices = try gpa.alloc([]const u8, count);
            defer gpa.free(pat_slices);

            // Generate patterns with intentional overlapping prefixes on the first few entries
            var base_buf: std.ArrayList(u8) = .empty;
            defer base_buf.deinit(gpa);
            for (0..4) |_| {
                try base_buf.appendSlice(gpa, tokens[rand.uintLessThan(usize, tokens.len)]);
            }

            for (0..count) |i| {
                var pbuf: std.ArrayList(u8) = .empty;
                errdefer pbuf.deinit(gpa);
                if (i == 0 and count >= 4) {
                    // Base prefix
                    const n_toks = rand.intRangeAtMost(usize, 1, 2);
                    for (0..n_toks) |_| try pbuf.appendSlice(gpa, tokens[rand.uintLessThan(usize, 4)]);
                } else if (i < 4 and i > 0) {
                    // Overlapping extension of pattern 0
                    try pbuf.appendSlice(gpa, pat_storage[0]);
                    const extra = rand.intRangeAtMost(usize, 1, 3);
                    for (0..extra) |_| try pbuf.appendSlice(gpa, tokens[rand.uintLessThan(usize, tokens.len)]);
                } else {
                    const n_toks = if (use_unicode)
                        rand.intRangeAtMost(usize, 1, 4)
                    else
                        rand.intRangeAtMost(usize, 1, 8);
                    for (0..n_toks) |_| {
                        try pbuf.appendSlice(gpa, tokens[rand.uintLessThan(usize, tokens.len)]);
                    }
                }
                pat_storage[i] = try pbuf.toOwnedSlice(gpa);
                pat_slices[i] = pat_storage[i];
            }

            var multi = wg.Multi.init(gpa, pat_slices, opts) catch |err| switch (err) {
                error.PatternCountExceeded, error.PatternBytesExceeded => continue,
                else => return err,
            };
            defer multi.deinit();

            // Build randomized haystack with planted pattern occurrences + noise
            var hay: std.ArrayList(u8) = .empty;
            defer hay.deinit(gpa);
            const hay_toks = rand.intRangeAtMost(usize, 32, 160);
            for (0..hay_toks) |t| {
                if (t % 11 == 0) {
                    const pick = pat_slices[rand.uintLessThan(usize, pat_slices.len)];
                    try hay.appendSlice(gpa, pick);
                } else {
                    try hay.appendSlice(gpa, tokens[rand.uintLessThan(usize, tokens.len)]);
                }
            }
            const haystack = hay.items;

            for ([_]wg.MatchMode{ .earliest, .leftmost_first }) |mode| {
                var pos: usize = 0;
                while (pos <= haystack.len) {
                    const got = multi.find(haystack, pos, mode);
                    const want = bruteForceMultiFind(pat_slices, haystack, pos, mode, opts);
                    try std.testing.expectEqual(want, got);
                    total_verifications += 1;
                    if (got) |hit| {
                        pos = if (hit.end > hit.start) hit.end else hit.end + 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }
    try std.testing.expect(total_verifications >= 100);
}

// ============================================================================
// Property (b): Metamorphic Regex & RegexSet Equivalence (PikeVM vs AOT vs LazySetDfa >= 20 KiB + 32-group Captures)
// ============================================================================

test "Property (b): Metamorphic Regex & RegexSet equivalence (PikeVM vs AOT vs LazySetDfa >= 20 KiB + 32-group Captures)" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(default_seed ^ 0xBADC_0FFE_1234);
    const rand = prng.random();

    // Build a >= 20 KiB (~24 KiB) deterministic haystack containing ASCII, Unicode scripts, and structured tokens
    var big_hay: std.ArrayList(u8) = .empty;
    defer big_hay.deinit(gpa);
    const seed_lines = [_][]const u8{
        "2026-11-25 INFO worker=07 req=abc12345 latency=42ms status=ok alpha99\n",
        "2026-11-25 WARN worker=12 req=xyz98765 latency=105ms status=retry beta42\n",
        "2026-11-25 ERROR worker=03 req=err00404 latency=999ms caf\u{00E9} \u{4E2D}\u{6587}\u{68C0}\u{7D22} \u{03B1}\u{03B2}\u{03B3}\n",
        "payload aabbcdefghijklmnopqrstuvwxz end_marker_0123456789 trailing_word\n",
        "prefix_gamma777_suffix \u{212A}elvin \u{017F}ocket STRA\u{1E9E}E \u{03A3}igma\n",
    };
    while (big_hay.items.len < 22 * 1024) {
        const idx = rand.uintLessThan(usize, seed_lines.len);
        try big_hay.appendSlice(gpa, seed_lines[idx]);
    }
    // Plant a late match right near the end of the >20 KiB buffer so LazySetDfa scans >20 KiB before hitting!
    try big_hay.appendSlice(gpa, "TAIL_LATE_HIT_z9y8x7 abcdEfGhIjKlMnOpQrStUvWxYz\n");
    const hay = big_hay.items;
    try std.testing.expect(hay.len >= 20 * 1024);

    // 1. Single Regex metamorphic equivalence: PikeVM (max_dfa_states=0) vs default AOT vs forced LazySetDfa (aot_dfa_max_insts=0)
    const single_patterns = [_]struct { pat: []const u8, case: wg.CaseMode = .sensitive }{
        .{ .pat = "[a-z]{4,6}[0-9]{2,4}" },
        .{ .pat = "(?:alpha|beta|gamma)[0-9]+" },
        .{ .pat = "\\bworker=[0-9]{2}\\b" },
        .{ .pat = "latency=[0-9]{2,3}ms" },
        .{ .pat = "[a-z]{3}_[a-z]{4}_[0-9]{4}" },
        .{ .pat = "\\p{Han}+" },
        .{ .pat = "\\p{Greek}+" },
        .{ .pat = "(?:kelvin|socket|stra\u{00DF}e)", .case = .insensitive },
        .{ .pat = "TAIL_LATE_HIT_[a-z][0-9][a-z][0-9][a-z][0-9]" },
        .{ .pat = "(?:[a-f0-9]{4,8}|[A-Z]{5,}_[A-Z]{4,})" },
    };

    for (single_patterns) |sp| {
        var re_pike = try wg.Regex.init(gpa, sp.pat, .{
            .case = sp.case,
            .max_dfa_states = 0,
            .aot_dfa_max_insts = 0,
        });
        defer re_pike.deinit();

        var re_aot = try wg.Regex.init(gpa, sp.pat, .{
            .case = sp.case,
        });
        defer re_aot.deinit();

        var re_lazy = try wg.Regex.init(gpa, sp.pat, .{
            .case = sp.case,
            .aot_dfa_max_insts = 0,
            .max_dfa_states = 16,
        });
        defer re_lazy.deinit();

        for ([_]wg.MatchMode{ .earliest, .leftmost_first }) |mode| {
            var pos: usize = 0;
            var hits: usize = 0;
            while (pos <= hay.len and hits < 64) {
                const m_pike = re_pike.find(hay, pos, mode);
                const m_aot = re_aot.find(hay, pos, mode);
                const m_lazy = re_lazy.find(hay, pos, mode);
                try std.testing.expectEqual(m_pike, m_aot);
                try std.testing.expectEqual(m_pike, m_lazy);
                if (m_pike) |hit| {
                    hits += 1;
                    pos = if (hit.end > hit.start) hit.end else hit.end + 1;
                } else {
                    break;
                }
            }
        }
    }

    // 2. RegexSet metamorphic equivalence on >= 20 KiB haystack:
    //    PikeVM (`max_dfa_states = 0, aot_dfa_max_insts = 0`) vs AOT vs forced LazySetDfa (`aot_dfa_max_insts = 0, max_dfa_states = 16` & `256`)
    {
        const set_pats = [_][]const u8{
            "[a-z]{5,7}=[0-9]{3}ms",
            "(?:alpha|beta)[0-9]{2}",
            "TAIL_LATE_[A-Z]+_[a-z0-9]{6}",
            "[0-9]{4}-[0-9]{2}-[0-9]{2} ERROR",
            "\\b[a-z]{3}[0-9]{5}\\b",
            "(?:[x-z][0-9]){3}",
        };

        var rs_pike = try wg.RegexSet.init(gpa, &set_pats, .{
            .max_dfa_states = 0,
            .aot_dfa_max_insts = 0,
        });
        defer rs_pike.deinit();

        var rs_aot = try wg.RegexSet.init(gpa, &set_pats, .{});
        defer rs_aot.deinit();

        var rs_lazy_small = try wg.RegexSet.init(gpa, &set_pats, .{
            .aot_dfa_max_insts = 0,
            .max_dfa_states = 16,
        });
        defer rs_lazy_small.deinit();

        var rs_lazy_full = try wg.RegexSet.init(gpa, &set_pats, .{
            .aot_dfa_max_insts = 0,
            .max_dfa_states = 256,
        });
        defer rs_lazy_full.deinit();

        try std.testing.expectEqual(rs_pike.isMatch(hay), rs_aot.isMatch(hay));
        try std.testing.expectEqual(rs_pike.isMatch(hay), rs_lazy_small.isMatch(hay));
        try std.testing.expectEqual(rs_pike.isMatch(hay), rs_lazy_full.isMatch(hay));

        for ([_]wg.MatchMode{ .earliest, .leftmost_first }) |mode| {
            var pos: usize = 0;
            var checked: usize = 0;
            while (pos <= hay.len and checked < 48) {
                const m_pike = rs_pike.find(hay, pos, mode);
                const m_aot = rs_aot.find(hay, pos, mode);
                const m_l1 = rs_lazy_small.find(hay, pos, mode);
                const m_l2 = rs_lazy_full.find(hay, pos, mode);
                try std.testing.expectEqual(m_pike, m_aot);
                try std.testing.expectEqual(m_pike, m_l1);
                try std.testing.expectEqual(m_pike, m_l2);
                if (m_pike) |hit| {
                    checked += 1;
                    pos = if (hit.end > hit.start) hit.end else hit.end + 1;
                } else {
                    break;
                }
            }
            try std.testing.expect(checked > 0);
        }
    }

    // 3. `findCaptures` slot-by-slot parity (nested, optional, alternating, AND full 32-group boundary!)
    {
        // Exactly 32 capture groups: 10 * 3 (`((x)|(y))`) + 2 (`(z)(w)?`) = 32 groups!
        const pat32 =
            "((a)|(A))((b)|(B))((c)|(C))((d)|(D))((e)|(E))" ++
            "((f)|(F))((g)|(G))((h)|(H))((i)|(I))((j)|(J))" ++
            "(k)(l)?";

        const cap_cases = [_]struct { pat: []const u8, hay: []const u8 }{
            .{ .pat = pat32, .hay = "xxxAbCdEfGhIjklzzz" },
            .{ .pat = pat32, .hay = "xxxabCdefGHijkZZZ" },
            .{ .pat = "((?P<a>[a-z]+)|(?P<b>[0-9]+))-((x)?(y)+)", .hay = "123-yyy foo-xyy" },
            .{ .pat = "((a+)(b?))+c((d)|(e))?", .hay = "aaabacde aac" },
            .{ .pat = "(?:(foo)|(bar))_((baz)?([0-9]{2,4}))", .hay = "bar_baz42 foo_999" },
        };

        for (cap_cases) |cc| {
            var re_pike = try wg.Regex.init(gpa, cc.pat, .{ .max_dfa_states = 0, .aot_dfa_max_insts = 0 });
            defer re_pike.deinit();
            var re_def = try wg.Regex.init(gpa, cc.pat, .{});
            defer re_def.deinit();

            var pos: usize = 0;
            var found_any = false;
            while (pos <= cc.hay.len) {
                const c_pike = re_pike.findCaptures(cc.hay, pos, .leftmost_first);
                const c_def = re_def.findCaptures(cc.hay, pos, .leftmost_first);
                if (c_pike == null) {
                    try std.testing.expect(c_def == null);
                    break;
                }
                found_any = true;
                const cp = c_pike.?;
                const cd = c_def orelse return error.CaptureMismatch;
                try std.testing.expectEqual(cp.match, cd.match);
                for (0..32) |g| {
                    try std.testing.expectEqual(cp.groups[g], cd.groups[g]);
                }
                pos = if (cp.match.end > cp.match.start) cp.match.end else cp.match.end + 1;
            }
            try std.testing.expect(found_any);
        }
    }
}

// ============================================================================
// Property (c): NgramBloom Zero-False-Negative Invariant (220+ UTF-8 Haystacks)
// ============================================================================

test "Property (c): NgramBloom zero-false-negative invariant across 220+ UTF-8 haystacks (k/K, s/ſ, ß/ẞ, İ/ı)" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(default_seed ^ 0xB100_1111_2026);
    const rand = prng.random();

    const pool = [_][]const u8{
        "kelvin",       "Kelvin",       "\u{212A}elvin",
        "socket",       "Socket",       "\u{017F}ocket",
        "stra\u{00DF}e", "STRA\u{1E9E}E", "istanbul",
        "\u{0130}stanbul", "\u{0131}stanbul", "caf\u{00E9}",
        "CAF\u{00C9}",  "\u{4E2D}\u{6587}\u{68C0}\u{7D22}", "\u{03A3}\u{03AF}\u{03B3}\u{03BC}\u{03B1}",
        "\u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}", "error_404", "warn_503",
        "alpha_beta",   "gamma_delta",  "shard_99",
    };

    const query_literals = [_][]const u8{
        "kelvin",        "socket",      "stra\u{00DF}e", "istanbul",
        "caf\u{00E9}",   "error_404",   "shard_99",      "\u{4E2D}\u{6587}",
        "\u{043F}\u{0440}\u{0438}",
    };

    var positive_checks: usize = 0;

    for (0..220) |iter| {
        var hay: std.ArrayList(u8) = .empty;
        defer hay.deinit(gpa);
        const n_words = rand.intRangeAtMost(usize, 6, 24);
        for (0..n_words) |w| {
            if (w > 0) try hay.append(gpa, if (w % 5 == 0) '\n' else ' ');
            try hay.appendSlice(gpa, pool[rand.uintLessThan(usize, pool.len)]);
        }
        const haystack = hay.items;
        try std.testing.expect(std.unicode.utf8ValidateSlice(haystack));

        const ngram_lens = [_]u8{ 2, 3, 4 };
        const cfg = wg.BloomConfig{
            .bit_count = 4096,
            .num_hashes = 3,
            .ngram_len = ngram_lens[iter % ngram_lens.len],
            .ascii_lower = (iter & 1) == 0,
        };
        var bloom = try wg.NgramBloom.init(gpa, cfg);
        defer bloom.deinit();
        bloom.addSlice(haystack);

        // 1. Finder (sensitive / insensitive / smart x unicode_case)
        const q = query_literals[rand.uintLessThan(usize, query_literals.len)];
        const cm = ([_]wg.CaseMode{ .sensitive, .insensitive, .smart })[iter % 3];
        const uc = (iter % 2) == 0;
        const f = try wg.Finder.init(q, .{ .case = cm, .unicode_case = uc });
        if (f.find(haystack, 0, .earliest) != null) {
            try std.testing.expect(bloom.mayContainMatcher(&f));
            positive_checks += 1;
        }

        // 2. Multi
        const mpats = [_][]const u8{
            query_literals[iter % query_literals.len],
            query_literals[(iter + 3) % query_literals.len],
        };
        var m = try wg.Multi.init(gpa, &mpats, .{ .case = cm, .unicode_case = uc });
        defer m.deinit();
        if (m.find(haystack, 0, .earliest) != null) {
            try std.testing.expect(bloom.mayContainMatcher(&m));
            positive_checks += 1;
        }

        // 3. Regex (case-insensitive Unicode & literal-prefixed)
        if (iter % 4 == 0) {
            var re = try wg.Regex.init(gpa, "(?:kelvin|socket|error_[0-9]{3})", .{
                .case = .insensitive,
                .unicode_case = true,
            });
            defer re.deinit();
            if (re.find(haystack, 0, .earliest) != null) {
                try std.testing.expect(bloom.mayContainMatcher(&re));
                positive_checks += 1;
            }
        }

        // 4. RegexSet
        if (iter % 5 == 0) {
            const rpats = [_][]const u8{ "stra\u{00DF}e", "shard_[0-9]{2}", "caf\u{00E9}" };
            var rs = try wg.RegexSet.init(gpa, &rpats, .{
                .case = .insensitive,
                .unicode_case = true,
            });
            defer rs.deinit();
            if (rs.find(haystack, 0, .earliest) != null) {
                try std.testing.expect(bloom.mayContainMatcher(&rs));
                positive_checks += 1;
            }
        }
    }

    try std.testing.expect(positive_checks >= 150);
}

// ============================================================================
// Property (d): Randomized Chunk Sizes (1..513 B) + Flow.pause/resume + Flow.skipTo
// ============================================================================

const PropLine = struct {
    is_match: bool,
    line_number: u64,
    absolute_offset: u64,
    bytes: []u8,
    text: []u8,
    span_count: usize,
    first_span_start: usize,
    first_span_end: usize,

    fn deinit(self: *PropLine, alloc: std.mem.Allocator) void {
        alloc.free(self.bytes);
        alloc.free(self.text);
    }
};

const PropSink = struct {
    allocator: std.mem.Allocator,
    lines: std.ArrayList(PropLine) = .empty,
    begins: u64 = 0,
    ends: u64 = 0,
    summaries: u64 = 0,
    context_breaks: u64 = 0,
    oom: bool = false,

    fn deinit(self: *PropSink) void {
        for (self.lines.items) |*l| l.deinit(self.allocator);
        self.lines.deinit(self.allocator);
    }

    fn record(self: *PropSink, is_match: bool, le: wg.LineEvent) void {
        const b = self.allocator.dupe(u8, le.bytes) catch {
            self.oom = true;
            return;
        };
        const t = self.allocator.dupe(u8, le.text) catch {
            self.allocator.free(b);
            self.oom = true;
            return;
        };
        self.lines.append(self.allocator, .{
            .is_match = is_match,
            .line_number = le.line_number,
            .absolute_offset = le.absolute_offset,
            .bytes = b,
            .text = t,
            .span_count = le.matches.len,
            .first_span_start = if (le.matches.len > 0) le.matches[0].start else 0,
            .first_span_end = if (le.matches.len > 0) le.matches[0].end else 0,
        }) catch {
            self.allocator.free(b);
            self.allocator.free(t);
            self.oom = true;
        };
    }

    pub fn event(self: *PropSink, ev: wg.Event) wg.Flow {
        switch (ev) {
            .begin => self.begins += 1,
            .match => |le| self.record(true, le),
            .context => |le| self.record(false, le),
            .context_break => self.context_breaks += 1,
            .end => self.ends += 1,
            .summary => self.summaries += 1,
            else => {},
        }
        return if (self.oom) .stop else .cont;
    }

    fn expectEqual(a: *const PropSink, b: *const PropSink) !void {
        try std.testing.expect(!a.oom and !b.oom);
        try std.testing.expectEqual(a.begins, b.begins);
        try std.testing.expectEqual(a.ends, b.ends);
        try std.testing.expectEqual(a.summaries, b.summaries);
        try std.testing.expectEqual(a.context_breaks, b.context_breaks);
        try std.testing.expectEqual(a.lines.items.len, b.lines.items.len);
        for (a.lines.items, b.lines.items) |la, lb| {
            try std.testing.expectEqual(la.is_match, lb.is_match);
            try std.testing.expectEqual(la.line_number, lb.line_number);
            try std.testing.expectEqual(la.absolute_offset, lb.absolute_offset);
            try std.testing.expectEqualStrings(la.bytes, lb.bytes);
            try std.testing.expectEqualStrings(la.text, lb.text);
            try std.testing.expectEqual(la.span_count, lb.span_count);
            try std.testing.expectEqual(la.first_span_start, lb.first_span_start);
            try std.testing.expectEqual(la.first_span_end, lb.first_span_end);
        }
    }
};

const RandChunkReader = struct {
    data: []const u8,
    pos: usize = 0,
    max_chunk: usize,
    interface: std.Io.Reader,

    fn init(data: []const u8, max_chunk: usize, buf: []u8) RandChunkReader {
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
        const self: *RandChunkReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.pos >= self.data.len) return error.EndOfStream;
        const n = @min(self.data.len - self.pos, self.max_chunk);
        const slice = limit.sliceConst(self.data[self.pos .. self.pos + n]);
        if (slice.len == 0) return 0;
        const written = try w.write(slice);
        self.pos += written;
        return written;
    }
};

test "Property (d): Randomized chunk sizes (1..513 B) + Flow.pause/resumeSourceSlice + Flow.skipTo equivalence" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(default_seed ^ 0xC400_513B_2026);
    const rand = prng.random();

    const buf_sizes = [_]usize{ 64, 128, 256, 512, 1024 };
    var f = try wg.Finder.init("PROP_NEEDLE", .{});

    for (0..36) |trial| {
        // Generate randomized multi-line document with mixed LF/CRLF and UTF-8 payloads
        var doc_buf: std.ArrayList(u8) = .empty;
        defer doc_buf.deinit(gpa);
        const n_lines = rand.intRangeAtMost(usize, 12, 80);
        for (0..n_lines) |ln| {
            var tmp: [64]u8 = undefined;
            const prefix = try std.fmt.bufPrint(&tmp, "L{d:0>3}_", .{ln});
            try doc_buf.appendSlice(gpa, prefix);
            const pad_len = rand.intRangeAtMost(usize, 0, 40);
            for (0..pad_len) |_| try doc_buf.append(gpa, 'a' + @as(u8, @intCast(rand.uintLessThan(usize, 26))));
            if (rand.uintLessThan(usize, 4) == 0) {
                try doc_buf.appendSlice(gpa, "_PROP_NEEDLE_\u{4E2D}\u{6587}");
            }
            if (rand.boolean()) {
                try doc_buf.appendSlice(gpa, "\r\n");
            } else {
                try doc_buf.append(gpa, '\n');
            }
        }
        const doc = doc_buf.items;

        const ctx_n: u32 = @intCast(trial % 3); // 0, 1, 2
        const chunk_sz = rand.intRangeAtMost(usize, 1, 513);
        const bsz = buf_sizes[rand.uintLessThan(usize, buf_sizes.len)];

        // 1. Reference single-slice searchSourceSlice vs randomized chunk-size streaming searchSource
        var ref_sink = PropSink{ .allocator = gpa };
        defer ref_sink.deinit();
        const r_ref = try wg.searchSourceSlice(PropSink, &ref_sink, "prop", doc, &f, .{
            .before = ctx_n,
            .after = ctx_n,
        });

        var rbuf: [64]u8 = undefined;
        var cr = RandChunkReader.init(doc, chunk_sz, &rbuf);
        var stream_sink = PropSink{ .allocator = gpa };
        defer stream_sink.deinit();
        const r_stream = try wg.searchSource(PropSink, gpa, &stream_sink, &cr.interface, "prop", &f, .{
            .before = ctx_n,
            .after = ctx_n,
            .buffer_size = bsz,
        });
        try std.testing.expectEqual(r_ref.matched_lines, r_stream.matched_lines);
        try std.testing.expectEqual(r_ref.matches, r_stream.matches);
        try PropSink.expectEqual(&ref_sink, &stream_sink);

        // 2. Randomized Flow.pause + resumeSourceSlice equivalence (context = 0)
        if (ctx_n == 0) {
            const RandPauseSink = struct {
                inner: PropSink,
                rand: std.Random,
                pauses: usize = 0,

                pub fn event(self: *@This(), ev: wg.Event) wg.Flow {
                    const fl = self.inner.event(ev);
                    if (fl != .cont) return fl;
                    if (ev == .match and self.rand.boolean()) {
                        self.pauses += 1;
                        return .pause;
                    }
                    return .cont;
                }
            };
            var ps = RandPauseSink{
                .inner = .{ .allocator = gpa },
                .rand = rand,
            };
            defer ps.inner.deinit();
            var res = try wg.searchSourceSlice(RandPauseSink, &ps, "prop", doc, &f, .{});
            while (res.paused) {
                res = try wg.resumeSourceSlice(RandPauseSink, &ps, "prop", doc, &f, .{}, res);
            }
            try std.testing.expectEqual(r_ref.matched_lines, res.matched_lines);
            try std.testing.expectEqual(r_ref.matches, res.matches);
            try PropSink.expectEqual(&ref_sink, &ps.inner);

            // 3. Randomized Flow.skipTo(target) equivalence vs suffix of reference matches
            if (ref_sink.lines.items.len >= 3) {
                const target_idx = rand.intRangeAtMost(usize, 1, ref_sink.lines.items.len - 1);
                const skip_target = ref_sink.lines.items[target_idx].absolute_offset;

                const SkipSink = struct {
                    target: u64,
                    jumped: bool = false,
                    offsets: std.ArrayList(u64) = .empty,
                    allocator: std.mem.Allocator,

                    fn deinit(self: *@This()) void {
                        self.offsets.deinit(self.allocator);
                    }

                    pub fn event(self: *@This(), ev: wg.Event) wg.FlowAction {
                        switch (ev) {
                            .match => |le| {
                                self.offsets.append(self.allocator, le.absolute_offset) catch return .stop;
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

                var ss = SkipSink{ .target = skip_target, .allocator = gpa };
                defer ss.deinit();
                const r_skip = try wg.searchSourceSlice(SkipSink, &ss, "prop", doc, &f, .{});
                try std.testing.expectEqual(wg.Outcome.complete, r_skip.outcome);

                // First match (index 0) + every reference match with absolute_offset >= skip_target
                try std.testing.expect(ss.offsets.items.len >= 2);
                try std.testing.expectEqual(ref_sink.lines.items[0].absolute_offset, ss.offsets.items[0]);
                const expected_tail_len = ref_sink.lines.items.len - target_idx;
                try std.testing.expectEqual(1 + expected_tail_len, ss.offsets.items.len);
                for (0..expected_tail_len) |k| {
                    const got_off = ss.offsets.items[1 + k];
                    try std.testing.expect(got_off >= skip_target);
                    try std.testing.expectEqual(ref_sink.lines.items[target_idx + k].absolute_offset, got_off);
                }
            }
        }
    }
}
