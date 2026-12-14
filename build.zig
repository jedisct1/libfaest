const std = @import("std");

const source_files = [_][]const u8{
    "src/common/common.c",
    "src/common/cpu.c",
    "src/common/softaes.c",
    "src/faest/aesni.c",
    "src/faest/aesni_avx512.c",
    "src/faest/avx512.c",
    "src/faest/bavc.c",
    "src/faest/faest.c",
    "src/faest/keccak.c",
    "src/faest/neon_aes.c",
    "src/faest/neon_sha3.c",
    "src/faest/params.c",
    "src/faest/sign.c",
    "src/faest/soft.c",
    "src/faest/tables.c",
    "src/faest/vaes_avx2.c",
    "src/faest/vole_common.c",
};

const c_flags: []const []const u8 = &.{"-std=c99"};

fn cModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    files: []const []const u8,
    flags: []const []const u8,
) *std.Build.Module {
    const module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    module.addIncludePath(b.path("src/include"));
    module.addCSourceFiles(.{ .files = files, .flags = flags });
    return module;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .fast });
    const linkage = b.option(std.builtin.LinkMode, "linkage", "Link mode") orelse .static;
    const with_benchmark = b.option(bool, "with-benchmark", "Build the benchmark") orelse false;
    const version = std.SemanticVersion.parse(@import("build.zig.zon").version) catch unreachable;

    const lib_module = cModule(b, target, optimize, &source_files, c_flags);
    lib_module.strip = true;
    const lib = b.addLibrary(.{
        .name = "faest",
        .version = version,
        .linkage = linkage,
        .root_module = lib_module,
    });
    b.installArtifact(lib);
    b.installDirectory(.{
        .install_dir = .header,
        .install_subdir = "",
        .source_dir = b.path("src/include"),
    });

    // The tests call internal functions, so they build the sources instead of linking the library.
    const tests = b.addExecutable(.{
        .name = "faest-test",
        .root_module = cModule(b, target, optimize, &(source_files ++ [_][]const u8{"src/test/test.c"}), c_flags),
    });
    const run_tests = b.addRunArtifact(tests);
    b.step("test", "Run the tests").dependOn(&run_tests.step);

    // Baseline CPU, since valgrind can't run AVX-512, and always optimized, since that's the code that ships.
    const ct_flags: []const []const u8 = &.{ "-std=c99", "-DFAEST_CTGRIND", "-DFAEST_POISON_WORK" };
    const ct = b.addExecutable(.{
        .name = "faest-ct",
        .root_module = cModule(
            b,
            b.resolveTargetQuery(.{ .cpu_model = .baseline }),
            if (optimize == .debug) .fast else optimize,
            &(source_files ++ [_][]const u8{"src/test/ct.c"}),
            ct_flags,
        ),
    });
    const run_ct = b.addSystemCommand(&.{ "valgrind", "-q", "--error-exitcode=1", "--track-origins=yes" });
    run_ct.addArtifactArg(ct);
    b.step("ctgrind", "Check under valgrind that no branch or address depends on secrets").dependOn(&run_ct.step);

    if (with_benchmark) {
        const benchmark = b.addExecutable(.{
            .name = "faest-benchmark",
            .root_module = cModule(b, target, optimize, &.{"src/test/benchmark.c"}, c_flags),
        });
        benchmark.root_module.linkLibrary(lib);
        b.installArtifact(benchmark);
    }
}
