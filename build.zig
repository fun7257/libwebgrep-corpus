const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize_thread = b.option(bool, "sanitize-thread", "Enable ThreadSanitizer") orelse false;
    const test_filter = b.option([]const u8, "test-filter", "Run only Zig conformance tests whose name contains this substring");
    const tier_opt = b.option([]const u8, "tier", "Corpus tier override for gen-corpus / verify-corpus (e.g. smoke, standard, large, all)");

    const TeddyIsa = enum { off, neon, ssse3, avx2, runtime };
    const teddy_default: TeddyIsa = switch (target.result.cpu.arch) {
        .aarch64 => if (std.Target.aarch64.featureSetHas(target.result.cpu.features, .neon)) .neon else .off,
        .x86_64 => if (std.Target.x86.featureSetHas(target.result.cpu.features, .avx2))
            .avx2
        else if (std.Target.x86.featureSetHas(target.result.cpu.features, .ssse3))
            .ssse3
        else
            .off,
        else => .off,
    };
    const teddy_request = b.option(
        TeddyIsa,
        "teddy",
        "Multi-pattern Teddy SIMD engine: off, neon, ssse3, avx2, runtime (default: auto-detected per target)",
    ) orelse teddy_default;
    const teddy_matches = switch (teddy_request) {
        .off => true,
        .neon => target.result.cpu.arch == .aarch64,
        .ssse3, .avx2, .runtime => target.result.cpu.arch == .x86_64,
    };
    const teddy: TeddyIsa = if (teddy_matches) teddy_request else .off;

    // On x86_64, Zig's self-hosted Debug backend does not encode pshufb/vpshufb used by Teddy.
    // Force the LLVM backend whenever Teddy is enabled on x86_64 (matching ../libwebgrep/build.zig).
    const use_llvm: ?bool = if (target.result.cpu.arch == .x86_64 and teddy != .off) true else null;
    const compile_target = switch (teddy) {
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

    const wg = b.dependency("libwebgrep", .{
        .target = target,
        .optimize = optimize,
        .teddy = teddy,
        .@"sanitize-thread" = sanitize_thread,
    });
    const wg_mod = wg.module("libwebgrep");
    const wg_lib = findStaticArtifact(wg, "webgrep");
    const wg_include = wg.path("include");

    const test_filters: []const []const u8 = if (test_filter) |f| &.{f} else &.{};

    // -------------------------------------------------------------------------
    // 1. Zig Conformance & Service-API Test Suite (`zig build test`)
    // -------------------------------------------------------------------------
    const conformance_mod = b.createModule(.{
        .root_source_file = b.path("suites/zig_conformance/main.zig"),
        .target = compile_target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{
            .{ .name = "libwebgrep", .module = wg_mod },
        },
    });
    const conformance_tests = b.addTest(.{
        .name = "zig-conformance",
        .root_module = conformance_mod,
        .filters = test_filters,
        .use_llvm = use_llvm,
    });
    const run_conformance = b.addRunArtifact(conformance_tests);
    run_conformance.setCwd(b.path("."));

    const test_step = b.step("test", "Run Zig conformance & service-API tests across all 7 domains");
    test_step.dependOn(&run_conformance.step);

    // -------------------------------------------------------------------------
    // 2. C11 ABI Verification & FFI Benchmark Suite (`zig build test-cabi`)
    // -------------------------------------------------------------------------
    const cabi_mod = b.createModule(.{
        .target = compile_target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    cabi_mod.addIncludePath(wg_include);
    cabi_mod.addCSourceFile(.{
        .file = b.path("suites/c_abi/cabi_suite.c"),
        .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" },
    });
    cabi_mod.linkLibrary(wg_lib);
    if (target.result.os.tag == .linux or target.result.os.tag == .freebsd) {
        cabi_mod.linkSystemLibrary("pthread", .{});
    }
    const cabi_exe = b.addExecutable(.{
        .name = "cabi-suite",
        .root_module = cabi_mod,
        .use_llvm = use_llvm,
    });
    const run_cabi = b.addRunArtifact(cabi_exe);
    run_cabi.setCwd(b.path("."));
    run_cabi.addPassthruArgs();

    const test_cabi_step = b.step("test-cabi", "Build and run C11 ABI conformance & FFI benchmark suite");
    test_cabi_step.dependOn(&run_cabi.step);

    // -------------------------------------------------------------------------
    // 3. Zig In-Process Microbenchmark Suite (`zig build bench-micro`)
    // -------------------------------------------------------------------------
    const bench_micro_mod = b.createModule(.{
        .root_source_file = b.path("suites/zig_micro/main.zig"),
        .target = compile_target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{
            .{ .name = "libwebgrep", .module = wg_mod },
        },
    });
    const bench_micro = b.addExecutable(.{
        .name = "bench-micro",
        .root_module = bench_micro_mod,
        .use_llvm = use_llvm,
    });
    const install_bench_micro = b.addInstallArtifact(bench_micro, .{});
    b.getInstallStep().dependOn(&install_bench_micro.step);

    const run_bench_micro = b.addRunArtifact(bench_micro);
    run_bench_micro.setCwd(b.path("."));
    run_bench_micro.addPassthruArgs();
    run_bench_micro.step.dependOn(&install_bench_micro.step);

    const bench_micro_step = b.step("bench-micro", "Build, install, and run Zig in-process microbenchmarks");
    bench_micro_step.dependOn(&run_bench_micro.step);

    // -------------------------------------------------------------------------
    // 4. Native Linux Page-Cache & CPU-Affinity Helper (`zig build cache-ctl`)
    // -------------------------------------------------------------------------
    const cache_ctl_mod = b.createModule(.{
        .target = compile_target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = false,
    });
    cache_ctl_mod.addCSourceFile(.{
        .file = b.path("suites/cli_bench/cache_ctl.c"),
        .flags = &.{ "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror" },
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
    // 5. Deterministic Corpus Generation & Quality Verification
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

    // -------------------------------------------------------------------------
    // 6. CLI Output-Parity, cache-ctl Self-Test & ABBA Benchmark Runner
    // -------------------------------------------------------------------------
    const test_cache_ctl_cmd = b.addSystemCommand(&.{
        "python3",
        "suites/cli_bench/run_bench.py",
        "--selftest-cache-ctl",
    });
    test_cache_ctl_cmd.setCwd(b.path("."));
    test_cache_ctl_cmd.step.dependOn(cache_ctl_step);

    const test_cache_ctl_step = b.step(
        "test-cache-ctl",
        "Build cache-ctl and run self-test verifying warm/cold mincore and exec JSON",
    );
    test_cache_ctl_step.dependOn(&test_cache_ctl_cmd.step);

    const bench_cli_cmd = b.addSystemCommand(&.{ "python3", "suites/cli_bench/run_bench.py" });
    bench_cli_cmd.setCwd(b.path("."));
    bench_cli_cmd.addPassthruArgs();
    bench_cli_cmd.step.dependOn(cache_ctl_step);

    const bench_cli_step = b.step("bench-cli", "Run CLI output-parity oracle and ABBA warm/cold benchmarks (wg-cli vs rg)");
    bench_cli_step.dependOn(&bench_cli_cmd.step);

    // -------------------------------------------------------------------------
    // 7. Compile-Only Check Step (`zig build check`) & Umbrella (`zig build test-all`)
    // -------------------------------------------------------------------------
    const check_step = b.step("check", "Compile all Zig and C targets without executing tests or benchmarks");
    check_step.dependOn(&conformance_tests.step);
    check_step.dependOn(&cabi_exe.step);
    check_step.dependOn(&bench_micro.step);
    if (target.result.os.tag == .linux) {
        check_step.dependOn(&cache_ctl.step);
    }

    const test_all_step = b.step(
        "test-all",
        "Run full verification umbrella (verify-corpus, test, test-cabi, test-cache-ctl, check)",
    );
    test_all_step.dependOn(verify_corpus_step);
    test_all_step.dependOn(test_step);
    test_all_step.dependOn(test_cabi_step);
    if (target.result.os.tag == .linux) {
        test_all_step.dependOn(test_cache_ctl_step);
    }
    test_all_step.dependOn(check_step);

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
        test_cabi_step.dependOn(&fail.step);
        bench_micro_step.dependOn(&fail.step);
        check_step.dependOn(&fail.step);
        test_all_step.dependOn(&fail.step);
    }
}

/// Resolves a static library artifact by name when a dependency installs both static
/// and shared libraries under the same name (which makes `Dependency.artifact` panic).
fn findStaticArtifact(dep: *std.Build.Dependency, name: []const u8) *std.Build.Step.Compile {
    for (dep.builder.install_tls.step.dependencies.items) |dep_step| {
        const inst = dep_step.cast(std.Build.Step.InstallArtifact) orelse continue;
        if (std.mem.eql(u8, inst.artifact.name, name) and inst.artifact.linkage == .static) {
            return inst.artifact;
        }
    }
    std.debug.panic("unable to find static artifact '{s}'", .{name});
}
