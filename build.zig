const std = @import("std");

const TeddyIsa = enum { off, neon, ssse3, avx2, runtime };

fn resolveDefaultTeddy(target: std.Build.ResolvedTarget) TeddyIsa {
    return switch (target.result.cpu.arch) {
        .aarch64 => if (std.Target.aarch64.featureSetHas(target.result.cpu.features, .neon)) .neon else .off,
        .x86_64 => if (std.Target.x86.featureSetHas(target.result.cpu.features, .avx2))
            .avx2
        else if (std.Target.x86.featureSetHas(target.result.cpu.features, .ssse3))
            .ssse3
        else
            .off,
        else => .off,
    };
}

fn teddyMatchesTarget(target: std.Build.ResolvedTarget, teddy: TeddyIsa) bool {
    return switch (teddy) {
        .off => true,
        .neon => target.result.cpu.arch == .aarch64,
        .ssse3, .avx2, .runtime => target.result.cpu.arch == .x86_64,
    };
}

fn resolveCompileTarget(b: *std.Build, target: std.Build.ResolvedTarget, teddy: TeddyIsa) std.Build.ResolvedTarget {
    return switch (teddy) {
        .avx2 => blk: {
            var query = target.query;
            query.cpu_features_add.addFeature(@backingInt(std.Target.x86.Feature.avx2));
            break :blk b.resolveTargetQuery(query);
        },
        .ssse3 => blk: {
            var query = target.query;
            query.cpu_features_add.addFeature(@backingInt(std.Target.x86.Feature.ssse3));
            break :blk b.resolveTargetQuery(query);
        },
        else => target,
    };
}

fn resolveUseLlvm(target: std.Build.ResolvedTarget, teddy: TeddyIsa) ?bool {
    // On x86_64, Zig's self-hosted Debug backend does not encode pshufb/vpshufb used by Teddy.
    // Force the LLVM backend whenever Teddy is enabled on x86_64 (matching ../libwebgrep/build.zig).
    return if (target.result.cpu.arch == .x86_64 and teddy != .off) true else null;
}

const TestPair = struct {
    conformance: *std.Build.Step.Compile,
    property: *std.Build.Step.Compile,
    run_conformance: *std.Build.Step.Run,
    run_property: *std.Build.Step.Run,
};

fn addZigTestPair(
    b: *std.Build,
    suffix: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    teddy: TeddyIsa,
    mmap_windows: bool,
    sanitize_thread: bool,
    test_filters: []const []const u8,
) TestPair {
    const compile_target = resolveCompileTarget(b, target, teddy);
    const use_llvm = resolveUseLlvm(target, teddy);
    const dep = b.dependency("libwebgrep", .{
        .target = target,
        .optimize = optimize,
        .teddy = teddy,
        .@"mmap-windows" = mmap_windows,
        .@"sanitize-thread" = sanitize_thread,
    });
    const wg_mod = dep.module("libwebgrep");

    const conf_mod = b.createModule(.{
        .root_source_file = b.path("suites/zig_conformance/main.zig"),
        .target = compile_target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{
            .{ .name = "libwebgrep", .module = wg_mod },
        },
    });
    const conf_exe = b.addTest(.{
        .name = b.fmt("zig-conformance{s}", .{suffix}),
        .root_module = conf_mod,
        .filters = test_filters,
        .use_llvm = use_llvm,
    });
    const run_conf = b.addRunArtifact(conf_exe);
    run_conf.setCwd(b.path("."));

    const prop_mod = b.createModule(.{
        .root_source_file = b.path("suites/property/main.zig"),
        .target = compile_target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{
            .{ .name = "libwebgrep", .module = wg_mod },
        },
    });
    const prop_exe = b.addTest(.{
        .name = b.fmt("zig-property{s}", .{suffix}),
        .root_module = prop_mod,
        .filters = test_filters,
        .use_llvm = use_llvm,
    });
    const run_prop = b.addRunArtifact(prop_exe);
    run_prop.setCwd(b.path("."));

    return .{
        .conformance = conf_exe,
        .property = prop_exe,
        .run_conformance = run_conf,
        .run_property = run_prop,
    };
}

fn addCabiExe(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    teddy: TeddyIsa,
    mmap_windows: bool,
    sanitize_thread: bool,
    sanitize_c: bool,
    shared: bool,
) *std.Build.Step.Compile {
    const compile_target = resolveCompileTarget(b, target, teddy);
    const use_llvm = resolveUseLlvm(target, teddy);
    const dep = b.dependency("libwebgrep", .{
        .target = target,
        .optimize = optimize,
        .teddy = teddy,
        .@"mmap-windows" = mmap_windows,
        .@"sanitize-thread" = sanitize_thread,
        .@"sanitize-c" = sanitize_c,
        .@"link-libc" = sanitize_c,
    });

    const cabi_mod = b.createModule(.{
        .target = compile_target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
        .sanitize_c = if (sanitize_c) .full else null,
    });
    cabi_mod.addIncludePath(dep.path("include"));

    const flags: []const []const u8 = if (shared)
        &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-DWEBGREP_SHARED" }
    else
        &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" };
    cabi_mod.addCSourceFile(.{
        .file = b.path("suites/c_abi/cabi_suite.c"),
        .flags = flags,
    });

    cabi_mod.linkLibrary(if (shared) dep.artifact("webgrep-shared") else dep.artifact("webgrep"));
    if (target.result.os.tag == .linux or target.result.os.tag == .freebsd) {
        cabi_mod.linkSystemLibrary("pthread", .{});
    }

    return b.addExecutable(.{
        .name = name,
        .root_module = cabi_mod,
        .use_llvm = use_llvm,
    });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize_thread = b.option(bool, "sanitize-thread", "Enable ThreadSanitizer") orelse false;
    const mmap_windows = b.option(
        bool,
        "mmap-windows",
        "Map large files in 8 MiB windows before searching (forwarded to libwebgrep; default: false)",
    ) orelse false;
    const allow_debug_bench = b.option(
        bool,
        "allow-debug-bench",
        "Allow running bench-micro / bench-cabi without -Doptimize=ReleaseFast",
    ) orelse false;
    const test_filter = b.option([]const u8, "test-filter", "Run only Zig tests whose name contains this substring");
    const tier_opt = b.option([]const u8, "tier", "Corpus tier override for gen-corpus / verify-corpus (e.g. fixtures, smoke, standard, large, all)");

    const teddy_default = resolveDefaultTeddy(target);
    const teddy_request = b.option(
        TeddyIsa,
        "teddy",
        "Multi-pattern Teddy SIMD engine: off, neon, ssse3, avx2, runtime (default: auto-detected per target)",
    ) orelse teddy_default;
    const teddy_matches = teddyMatchesTarget(target, teddy_request);
    const teddy: TeddyIsa = if (teddy_matches) teddy_request else .off;
    const compile_target = resolveCompileTarget(b, target, teddy);
    const use_llvm = resolveUseLlvm(target, teddy);

    const wg = b.dependency("libwebgrep", .{
        .target = target,
        .optimize = optimize,
        .teddy = teddy,
        .@"mmap-windows" = mmap_windows,
        .@"sanitize-thread" = sanitize_thread,
    });
    const wg_mod = wg.module("libwebgrep");

    // ReleaseFast wg-cli built directly via Zig's build DAG (no out-of-band stale binary hazard).
    const wg_cli_dep = b.dependency("libwebgrep", .{
        .target = target,
        .optimize = .fast,
        .teddy = teddy,
        .@"mmap-windows" = mmap_windows,
        .cli = true,
    });
    const wg_cli = wg_cli_dep.artifact("wg-cli");

    const test_filters: []const []const u8 = if (test_filter) |f| &.{f} else &.{};

    // -------------------------------------------------------------------------
    // 1. Zig Conformance & Property Test Suites (`zig build test`, `test-prop`)
    // -------------------------------------------------------------------------
    const primary_pair = addZigTestPair(b, "", target, optimize, teddy, mmap_windows, sanitize_thread, test_filters);

    const test_prop_step = b.step("test-prop", "Run randomized property & metamorphic conformance suite");
    test_prop_step.dependOn(&primary_pair.run_property.step);

    const test_step = b.step("test", "Run Zig conformance (all domains) & property test suites");
    test_step.dependOn(&primary_pair.run_conformance.step);
    test_step.dependOn(&primary_pair.run_property.step);

    // -------------------------------------------------------------------------
    // 2. Fuzzing Suite (`zig build fuzz-smoke` & `zig build fuzz`)
    // -------------------------------------------------------------------------
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("suites/fuzz/main.zig"),
        .target = compile_target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{
            .{ .name = "libwebgrep", .module = wg_mod },
        },
    });
    const fuzz_tests = b.addTest(.{
        .name = "zig-fuzz",
        .root_module = fuzz_mod,
        .filters = test_filters,
        .use_llvm = use_llvm,
    });
    const run_fuzz_smoke = b.addRunArtifact(fuzz_tests);
    run_fuzz_smoke.setCwd(b.path("."));
    const fuzz_smoke_step = b.step("fuzz-smoke", "Run deterministic seed-corpus + mutation smoke fuzz tests (<2s)");
    fuzz_smoke_step.dependOn(&run_fuzz_smoke.step);

    const run_fuzz = b.addRunArtifact(fuzz_tests);
    run_fuzz.setCwd(b.path("."));
    run_fuzz.addPassthruArgs();
    const fuzz_step = b.step("fuzz", "Run coverage-guided fuzz tests (pass --fuzz or -- --fuzz args)");
    fuzz_step.dependOn(&run_fuzz.step);

    // -------------------------------------------------------------------------
    // 3. C11 ABI Verification Suites (static, shared, ASan/UBSan, & bench-cabi)
    // -------------------------------------------------------------------------
    const cabi_exe = addCabiExe(b, "cabi-suite", target, optimize, teddy, mmap_windows, sanitize_thread, false, false);
    const run_cabi = b.addRunArtifact(cabi_exe);
    run_cabi.setCwd(b.path("."));
    run_cabi.addPassthruArgs();

    const test_cabi_step = b.step("test-cabi", "Build and run C11 ABI conformance suite (static libwebgrep.a, 60/60 API)");
    test_cabi_step.dependOn(&run_cabi.step);

    const test_cabi_shared_step = b.step("test-cabi-shared", "Build and run C11 ABI suite linked against shared libwebgrep (-DWEBGREP_SHARED)");
    var cabi_shared_exe_opt: ?*std.Build.Step.Compile = null;
    if (target.result.os.tag != .wasi) {
        const cabi_shared_exe = addCabiExe(b, "cabi-suite-shared", target, optimize, teddy, mmap_windows, sanitize_thread, false, true);
        cabi_shared_exe_opt = cabi_shared_exe;
        const run_cabi_shared = b.addRunArtifact(cabi_shared_exe);
        run_cabi_shared.setCwd(b.path("."));
        run_cabi_shared.addPassthruArgs();
        test_cabi_shared_step.dependOn(&run_cabi_shared.step);
    } else {
        const fail_wasi = b.addFail("test-cabi-shared is not supported on wasm32-wasi");
        test_cabi_shared_step.dependOn(&fail_wasi.step);
    }

    const cabi_asan_exe = addCabiExe(b, "cabi-suite-asan", target, optimize, teddy, mmap_windows, false, true, false);
    const run_cabi_asan = b.addRunArtifact(cabi_asan_exe);
    run_cabi_asan.setCwd(b.path("."));
    run_cabi_asan.addPassthruArgs();
    const test_cabi_asan_step = b.step("test-cabi-asan", "Build and run C11 ABI suite with C sanitizer instrumentation (-Dsanitize-c=true)");
    test_cabi_asan_step.dependOn(&run_cabi_asan.step);

    // Gated FFI throughput benchmark (`cabi-suite --bench`)
    const bench_cabi_step = b.step("bench-cabi", "Run C11 ABI FFI throughput benchmark (requires -Doptimize=ReleaseFast)");
    if (optimize != .fast and !allow_debug_bench) {
        const fail_cabi_bench = b.addFail(
            "bench-cabi must be run with -Doptimize=ReleaseFast (or pass -Dallow-debug-bench=true to override)",
        );
        bench_cabi_step.dependOn(&fail_cabi_bench.step);
    } else {
        const run_bench_cabi = b.addRunArtifact(cabi_exe);
        run_bench_cabi.setCwd(b.path("."));
        run_bench_cabi.addArg("--bench");
        run_bench_cabi.addPassthruArgs();
        bench_cabi_step.dependOn(&run_bench_cabi.step);
    }

    // -------------------------------------------------------------------------
    // 4. ThreadSanitizer Suite (`zig build test-tsan`)
    // -------------------------------------------------------------------------
    const tsan_pair = addZigTestPair(b, "-tsan", target, optimize, teddy, mmap_windows, true, test_filters);
    const cabi_tsan_exe = addCabiExe(b, "cabi-suite-tsan", target, optimize, teddy, mmap_windows, true, false, false);
    const run_cabi_tsan = b.addRunArtifact(cabi_tsan_exe);
    run_cabi_tsan.setCwd(b.path("."));
    const test_tsan_step = b.step("test-tsan", "Run Zig conformance, property, and C11 ABI suites under ThreadSanitizer");
    test_tsan_step.dependOn(&tsan_pair.run_conformance.step);
    test_tsan_step.dependOn(&tsan_pair.run_property.step);
    test_tsan_step.dependOn(&run_cabi_tsan.step);

    // -------------------------------------------------------------------------
    // 5. Zig In-Process Microbenchmark Suite (`zig build bench-micro`)
    // -------------------------------------------------------------------------
    const bench_opts = b.addOptions();
    bench_opts.addOption([]const u8, "teddy_mode", @tagName(teddy));
    bench_opts.addOption(bool, "mmap_windows", mmap_windows);

    const bench_micro_mod = b.createModule(.{
        .root_source_file = b.path("suites/zig_micro/main.zig"),
        .target = compile_target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{
            .{ .name = "libwebgrep", .module = wg_mod },
            .{ .name = "bench_options", .module = bench_opts.createModule() },
        },
    });
    const bench_micro = b.addExecutable(.{
        .name = "bench-micro",
        .root_module = bench_micro_mod,
        .use_llvm = use_llvm,
    });

    const bench_micro_step = b.step("bench-micro", "Build, install, and run Zig in-process microbenchmarks (requires -Doptimize=ReleaseFast)");
    if (optimize != .fast and !allow_debug_bench) {
        const fail_micro_bench = b.addFail(
            "bench-micro must be run with -Doptimize=ReleaseFast (or pass -Dallow-debug-bench=true to override)",
        );
        bench_micro_step.dependOn(&fail_micro_bench.step);
    } else {
        const install_bench_micro = b.addInstallArtifact(bench_micro, .{});
        const run_bench_micro = b.addRunArtifact(bench_micro);
        run_bench_micro.setCwd(b.path("."));
        run_bench_micro.addPassthruArgs();
        run_bench_micro.step.dependOn(&install_bench_micro.step);
        bench_micro_step.dependOn(&run_bench_micro.step);
    }

    // -------------------------------------------------------------------------
    // 6. Native Linux Page-Cache & CPU-Affinity Helper (`zig build cache-ctl`)
    // -------------------------------------------------------------------------
    const cache_ctl_mod = b.createModule(.{
        .target = compile_target,
        .optimize = .fast,
        .link_libc = true,
        .sanitize_thread = false,
    });
    cache_ctl_mod.addCSourceFile(.{
        .file = b.path("suites/cli_bench/cache_ctl.c"),
        .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" },
    });
    const cache_ctl = b.addExecutable(.{
        .name = "cache-ctl",
        .root_module = cache_ctl_mod,
        .use_llvm = use_llvm,
    });
    const install_cache_ctl = b.addInstallArtifact(cache_ctl, .{});

    const cache_ctl_step = b.step("cache-ctl", "Build and install native page-cache/affinity control helper (zig-out/bin/cache-ctl)");
    if (target.result.os.tag == .linux) {
        b.getInstallStep().dependOn(&install_cache_ctl.step);
        cache_ctl_step.dependOn(&install_cache_ctl.step);
    } else {
        const fail_linux = b.addFail("cache-ctl requires Linux (mincore, posix_fadvise, sched_setaffinity)");
        cache_ctl_step.dependOn(&fail_linux.step);
    }

    // -------------------------------------------------------------------------
    // 7. Deterministic Corpus Generation & Quality Verification
    // -------------------------------------------------------------------------
    const gen_tier = tier_opt orelse "standard";
    const gen_cmd = b.addSystemCommand(&.{ "python3", "gen/generate_corpus.py", "--tier", gen_tier });
    gen_cmd.setCwd(b.path("."));
    gen_cmd.addPassthruArgs();
    const gen_corpus_step = b.step("gen-corpus", "Generate deterministic benchmark corpus (default tier: standard)");
    gen_corpus_step.dependOn(&gen_cmd.step);

    const verify_tier = tier_opt orelse "all";
    const verify_cmd = b.addSystemCommand(&.{ "python3", "gen/verify_corpus.py", "--tier", verify_tier });
    verify_cmd.setCwd(b.path("."));
    verify_cmd.addPassthruArgs();
    const verify_corpus_step = b.step("verify-corpus", "Audit corpus statistical realism and SHA-256 manifests (default tier: all)");
    verify_corpus_step.dependOn(&verify_cmd.step);

    const verify_fixtures_cmd = b.addSystemCommand(&.{
        "python3",
        "gen/verify_corpus.py",
        "--tier",
        "fixtures",
        "--check-manifest",
    });
    verify_fixtures_cmd.setCwd(b.path("."));

    const verify_full_cmd = b.addSystemCommand(&.{
        "python3",
        "gen/verify_corpus.py",
        "--tier",
        "all",
        "--check-manifest",
        "--check-queries",
        "--check-repro",
    });
    verify_full_cmd.setCwd(b.path("."));

    // -------------------------------------------------------------------------
    // 8. CLI Conformance, Output-Parity Oracle, cache-ctl Self-Test & ABBA Bench
    // -------------------------------------------------------------------------
    const test_cache_ctl_step = b.step(
        "test-cache-ctl",
        "Build cache-ctl and run self-test verifying warm/cold mincore and exec JSON",
    );
    if (target.result.os.tag == .linux) {
        const test_cache_ctl_cmd = b.addSystemCommand(&.{
            "python3",
            "suites/cli_bench/run_bench.py",
            "--selftest-cache-ctl",
        });
        test_cache_ctl_cmd.setCwd(b.path("."));
        test_cache_ctl_cmd.step.dependOn(cache_ctl_step);
        test_cache_ctl_step.dependOn(&test_cache_ctl_cmd.step);
    } else {
        const fail_linux = b.addFail("test-cache-ctl requires Linux");
        test_cache_ctl_step.dependOn(&fail_linux.step);
    }

    const test_cli_edge_cmd = b.addSystemCommand(&.{
        "python3",
        "suites/cli_conformance/run_cli_edge_tests.py",
        "--wg-bin",
    });
    test_cli_edge_cmd.addArtifactArg(wg_cli);
    test_cli_edge_cmd.setCwd(b.path("."));
    const test_cli_edge_step = b.step("test-cli-edge", "Run CLI conformance & OS-walk edge tests (wg-cli vs rg)");
    test_cli_edge_step.dependOn(&test_cli_edge_cmd.step);

    const test_cli_parity_fixtures_cmd = b.addSystemCommand(&.{
        "python3",
        "suites/cli_bench/run_bench.py",
        "--parity-only",
        "--tier",
        "fixtures",
        "--wg-bin",
    });
    test_cli_parity_fixtures_cmd.addArtifactArg(wg_cli);
    test_cli_parity_fixtures_cmd.setCwd(b.path("."));
    const test_cli_parity_fixtures_step = b.step(
        "test-cli-parity-fixtures",
        "Run Tier 0 fixture CLI output-parity oracle (wg-cli vs rg)",
    );
    test_cli_parity_fixtures_step.dependOn(&test_cli_parity_fixtures_cmd.step);

    const test_cli_parity_full_cmd = b.addSystemCommand(&.{
        "python3",
        "suites/cli_bench/run_bench.py",
        "--parity-only",
        "--wg-bin",
    });
    test_cli_parity_full_cmd.addArtifactArg(wg_cli);
    test_cli_parity_full_cmd.setCwd(b.path("."));
    const test_cli_parity_full_step = b.step(
        "test-cli-parity-full",
        "Run full Tier 0 + Tier 1 CLI output-parity oracle (wg-cli vs rg)",
    );
    test_cli_parity_full_step.dependOn(&test_cli_parity_full_cmd.step);

    const bench_cli_cmd = b.addSystemCommand(&.{
        "python3",
        "suites/cli_bench/run_bench.py",
        "--wg-bin",
    });
    bench_cli_cmd.addArtifactArg(wg_cli);
    bench_cli_cmd.setCwd(b.path("."));
    bench_cli_cmd.addPassthruArgs();
    if (target.result.os.tag == .linux) {
        bench_cli_cmd.step.dependOn(cache_ctl_step);
    }
    const bench_cli_step = b.step("bench-cli", "Run CLI output-parity oracle and ABBA warm/cold benchmarks (wg-cli vs rg)");
    bench_cli_step.dependOn(&bench_cli_cmd.step);

    // -------------------------------------------------------------------------
    // 9. Compile-Only Check (`check`) & Cross-Target Compilation (`check-cross`)
    // -------------------------------------------------------------------------
    const check_step = b.step("check", "Compile all native Zig and C targets without executing tests or benchmarks");
    check_step.dependOn(&primary_pair.conformance.step);
    check_step.dependOn(&primary_pair.property.step);
    check_step.dependOn(&fuzz_tests.step);
    check_step.dependOn(&cabi_exe.step);
    if (cabi_shared_exe_opt) |sh| check_step.dependOn(&sh.step);
    check_step.dependOn(&bench_micro.step);
    check_step.dependOn(&wg_cli.step);
    if (target.result.os.tag == .linux) {
        check_step.dependOn(&cache_ctl.step);
    }

    const check_cross_step = b.step(
        "check-cross",
        "Cross-compile Zig conformance across aarch64-linux/macos (neon), x86_64-windows (avx2), and s390x-linux (BE)",
    );
    const CrossSpec = struct {
        label: []const u8,
        query: std.Target.Query,
        teddy: TeddyIsa,
    };
    const cross_specs = [_]CrossSpec{
        .{
            .label = "aarch64-linux-gnu",
            .query = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu },
            .teddy = .neon,
        },
        .{
            .label = "aarch64-macos",
            .query = .{ .cpu_arch = .aarch64, .os_tag = .macos },
            .teddy = .neon,
        },
        .{
            .label = "x86_64-windows-gnu",
            .query = .{ .cpu_arch = .x86_64, .os_tag = .windows, .abi = .gnu },
            .teddy = .avx2,
        },
        .{
            .label = "s390x-linux-gnu",
            .query = .{ .cpu_arch = .s390x, .os_tag = .linux, .abi = .gnu },
            .teddy = .off,
        },
    };
    for (cross_specs) |cs| {
        const x_target = b.resolveTargetQuery(cs.query);
        const x_compile_target = resolveCompileTarget(b, x_target, cs.teddy);
        const x_use_llvm = resolveUseLlvm(x_target, cs.teddy);
        const x_dep = b.dependency("libwebgrep", .{
            .target = x_target,
            .optimize = optimize,
            .teddy = cs.teddy,
        });
        const x_mod = b.createModule(.{
            .root_source_file = b.path("suites/zig_conformance/main.zig"),
            .target = x_compile_target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "libwebgrep", .module = x_dep.module("libwebgrep") },
            },
        });
        const x_tests = b.addTest(.{
            .name = b.fmt("zig-conformance-{s}", .{cs.label}),
            .root_module = x_mod,
            .use_llvm = x_use_llvm,
        });
        check_cross_step.dependOn(&x_tests.step);
    }

    // -------------------------------------------------------------------------
    // 10. Clean-Clone Tier 0 Gate (`test-all`) & Full Verification (`test-full`)
    // -------------------------------------------------------------------------
    const test_all_step = b.step(
        "test-all",
        "Run full Tier 0 clean-clone gate (fixtures verify, all Teddy + mmap-windows modes, C ABI static+shared, fuzz-smoke, CLI edge+fixture parity, cross-compile)",
    );
    test_all_step.dependOn(&verify_fixtures_cmd.step);

    // Conformance + property across all architecture-appropriate Teddy modes + mmap-windows=true
    if (target.result.cpu.arch == .x86_64) {
        const x86_modes = [_]TeddyIsa{ .avx2, .runtime, .ssse3, .off };
        for (x86_modes) |mode| {
            if (mode == teddy and !mmap_windows and !sanitize_thread) {
                test_all_step.dependOn(&primary_pair.run_conformance.step);
                test_all_step.dependOn(&primary_pair.run_property.step);
            } else {
                const pair = addZigTestPair(b, b.fmt("-{s}", .{@tagName(mode)}), target, optimize, mode, false, false, test_filters);
                test_all_step.dependOn(&pair.run_conformance.step);
                test_all_step.dependOn(&pair.run_property.step);
            }
        }
    } else {
        test_all_step.dependOn(&primary_pair.run_conformance.step);
        test_all_step.dependOn(&primary_pair.run_property.step);
        if (teddy != .off) {
            const off_pair = addZigTestPair(b, "-off", target, optimize, .off, false, false, test_filters);
            test_all_step.dependOn(&off_pair.run_conformance.step);
            test_all_step.dependOn(&off_pair.run_property.step);
        }
    }
    // Always verify -Dmmap-windows=true
    if (mmap_windows and !sanitize_thread) {
        test_all_step.dependOn(&primary_pair.run_conformance.step);
    } else {
        const mmap_pair = addZigTestPair(b, "-mmap", target, optimize, teddy, true, false, test_filters);
        test_all_step.dependOn(&mmap_pair.run_conformance.step);
        test_all_step.dependOn(&mmap_pair.run_property.step);
    }

    // C ABI static (native/avx2 + off) and shared
    if (target.result.cpu.arch == .x86_64) {
        if (teddy == .avx2 and !mmap_windows and !sanitize_thread) {
            test_all_step.dependOn(&run_cabi.step);
        } else {
            const cabi_avx2 = addCabiExe(b, "cabi-suite-avx2", target, optimize, .avx2, false, false, false, false);
            const run_cabi_avx2 = b.addRunArtifact(cabi_avx2);
            run_cabi_avx2.setCwd(b.path("."));
            test_all_step.dependOn(&run_cabi_avx2.step);
        }
        if (teddy == .off and !mmap_windows and !sanitize_thread) {
            test_all_step.dependOn(&run_cabi.step);
        } else {
            const cabi_off = addCabiExe(b, "cabi-suite-off", target, optimize, .off, false, false, false, false);
            const run_cabi_off = b.addRunArtifact(cabi_off);
            run_cabi_off.setCwd(b.path("."));
            test_all_step.dependOn(&run_cabi_off.step);
        }
    } else {
        test_all_step.dependOn(&run_cabi.step);
        if (teddy != .off) {
            const cabi_off = addCabiExe(b, "cabi-suite-off", target, optimize, .off, false, false, false, false);
            const run_cabi_off = b.addRunArtifact(cabi_off);
            run_cabi_off.setCwd(b.path("."));
            test_all_step.dependOn(&run_cabi_off.step);
        }
    }
    if (target.result.os.tag != .wasi) {
        test_all_step.dependOn(test_cabi_shared_step);
    }

    test_all_step.dependOn(fuzz_smoke_step);
    if (target.result.os.tag == .linux) {
        test_all_step.dependOn(test_cache_ctl_step);
    }
    test_all_step.dependOn(test_cli_edge_step);
    test_all_step.dependOn(test_cli_parity_fixtures_step);
    test_all_step.dependOn(check_step);
    test_all_step.dependOn(check_cross_step);

    // Full verification umbrella (requires generated Tier 1 standard corpus)
    const test_full_step = b.step(
        "test-full",
        "Run full verification umbrella (test-all + verify-corpus all/manifest/queries/repro + full CLI parity + test-tsan)",
    );
    test_full_step.dependOn(test_all_step);
    test_full_step.dependOn(&verify_full_cmd.step);
    test_full_step.dependOn(test_cli_parity_full_step);
    test_full_step.dependOn(test_tsan_step);

    // Enforce architecture compatibility for -Dteddy=... across all build steps.
    if (!teddy_matches) {
        const message = switch (teddy_request) {
            .neon => "-Dteddy=neon is only supported on aarch64",
            .ssse3 => "-Dteddy=ssse3 is only supported on x86_64",
            .avx2 => "-Dteddy=avx2 is only supported on x86_64",
            .runtime => "-Dteddy=runtime is only supported on x86_64",
            .off => unreachable,
        };
        const fail = b.addFail(message);
        b.getInstallStep().dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        test_prop_step.dependOn(&fail.step);
        fuzz_smoke_step.dependOn(&fail.step);
        fuzz_step.dependOn(&fail.step);
        test_cabi_step.dependOn(&fail.step);
        test_cabi_shared_step.dependOn(&fail.step);
        test_cabi_asan_step.dependOn(&fail.step);
        test_tsan_step.dependOn(&fail.step);
        bench_cabi_step.dependOn(&fail.step);
        bench_micro_step.dependOn(&fail.step);
        check_step.dependOn(&fail.step);
        test_all_step.dependOn(&fail.step);
        test_full_step.dependOn(&fail.step);
    }
}
