const std = @import("std");
const Translator = @import("translate_c").Translator;

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const translator: Translator = .init(b.dependency("translate_c", .{}), .{
        .c_source_file = b.path("elev_c.h"),
        .target = target,
        .optimize = optimize,
    });

    const zig_pam = b.dependency("zig_pam", .{ .target = target, .optimize = optimize });

    const root_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    root_module.addImport("elev_c", translator.mod);
    root_module.addImport("pam", zig_pam.module("pam"));

    const exe = b.addExecutable(.{
        .name = "elev",
        .root_module = root_module,
    });
    exe.pie = true;
    b.installArtifact(exe);

    const test_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    test_module.addImport("elev_c", translator.mod);
    test_module.addImport("pam", zig_pam.module("pam"));
    const tests = b.addTest(.{ .root_module = test_module });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
}
