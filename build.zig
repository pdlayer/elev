const std = @import("std");
const Translator = @import("translate_c").Translator;

pub const AuthBackend = enum { pam, bsdauth, shadow };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const default_auth: AuthBackend = if (target.result.os.tag == .openbsd) .bsdauth else .pam;
    const auth_backend = b.option(AuthBackend, "auth", "Authentication backend (pam, bsdauth, shadow)") orelse default_auth;

    const use_bundled_yescrypt = auth_backend == .shadow and target.result.abi.isMusl();
    const build_options = b.addOptions();
    build_options.addOption(AuthBackend, "auth", auth_backend);
    build_options.addOption(bool, "bundled_yescrypt", use_bundled_yescrypt);

    const translator: Translator = .init(b.dependency("translate_c", .{}), .{
        .c_source_file = b.path("elev_c.h"),
        .target = target,
        .optimize = optimize,
    });

    const pam_mod: ?*std.Build.Module = if (auth_backend == .pam)
        if (b.lazyDependency("zig_pam", .{ .target = target, .optimize = optimize })) |dep|
            dep.module("pam")
        else
            null
    else
        null;

    const yescrypt_dep: ?*std.Build.Dependency = if (use_bundled_yescrypt)
        b.lazyDependency("yescrypt", .{})
    else
        null;

    const root_module = createElevModule(b, target, optimize, translator.mod, build_options, auth_backend, pam_mod, yescrypt_dep);
    const exe = b.addExecutable(.{
        .name = "elev",
        .root_module = root_module,
    });
    exe.pie = true;
    exe.link_z_relro = true;
    exe.link_z_lazy = false;
    b.installArtifact(exe);

    const test_module = createElevModule(b, target, optimize, translator.mod, build_options, auth_backend, pam_mod, yescrypt_dep);
    const tests = b.addTest(.{
        .name = "elev-test",
        .root_module = test_module,
    });
    const run_tests = b.addRunArtifact(tests);
    b.step("test", "Run unit tests").dependOn(&run_tests.step);

    const install_tests = b.addInstallArtifact(tests, .{});
    b.step("test-bin", "Build unit test executable without running").dependOn(&install_tests.step);
}

fn createElevModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    elev_c_mod: *std.Build.Module,
    build_options: *std.Build.Step.Options,
    auth_backend: AuthBackend,
    pam_mod: ?*std.Build.Module,
    yescrypt_dep: ?*std.Build.Dependency,
) *std.Build.Module {
    const mod = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .stack_protector = if (optimize != .debug) true else null,
    });
    mod.addImport("elev_c", elev_c_mod);
    mod.addOptions("build_options", build_options);
    if (pam_mod) |pam| mod.addImport("pam", pam);
    if (yescrypt_dep) |yc| {
        mod.addIncludePath(yc.path("."));
        mod.addCSourceFiles(.{
            .root = yc.path("."),
            .files = &.{ "yescrypt-opt.c", "yescrypt-common.c", "sha256.c", "insecure_memzero.c" },
            .flags = &.{
                "-O2",
                "-fstack-protector-strong",
                "-fstack-clash-protection",
                "-ftrivial-auto-var-init=zero",
            },
        });
    }
    if (auth_backend == .shadow and target.result.os.tag == .linux and target.result.abi.isGnu()) {
        mod.linkSystemLibrary("crypt", .{});
    }
    return mod;
}
