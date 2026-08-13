const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const pam = @import("pam.zig");
const util = @import("util.zig");

const c = @cImport({
    @cDefine("_FORTIFY_SOURCE", "0");
    @cDefine("_GNU_SOURCE", {});
    @cInclude("errno.h");
    @cInclude("fcntl.h");
    @cInclude("grp.h");
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
    @cInclude("string.h");
    @cInclude("sys/types.h");
    @cInclude("sys/wait.h");
    @cInclude("syslog.h");
    @cInclude("termios.h");
    @cInclude("unistd.h");
});

extern fn dprintf(fd: c_int, format: [*:0]const u8, ...) c_int;

fn errnoPtr() *c_int {
    return c.__errno_location();
}

const Terminal = struct {
    fd: c_int = -1,
    state: std.posix.termios = undefined,
    saved: bool = false,

    fn save(self: *Terminal, io: std.Io) void {
        self.fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch -1;
        if (self.fd == -1 and (std.Io.File.stdin().isTty(io) catch false)) self.fd = c.STDIN_FILENO;
        if (self.fd == -1) return;
        self.state = std.posix.tcgetattr(self.fd) catch {
            if (self.fd != c.STDIN_FILENO) _ = c.close(self.fd);
            self.fd = -1;
            return;
        };
        self.saved = true;
    }

    fn restore(self: *Terminal) void {
        if (!self.saved) return;
        std.posix.tcsetattr(self.fd, .NOW, self.state) catch
            c.syslog(c.LOG_WARNING, "failed to restore terminal state: %s", c.strerror(errnoPtr().*));
        if (self.fd != c.STDIN_FILENO) _ = c.close(self.fd);
        self.saved = false;
    }
};

fn pipeCloexec() ![2]c_int {
    var fds: [2]c_int = undefined;
    if (c.pipe2(&fds, c.O_CLOEXEC) != 0) return error.PipeFailed;
    return fds;
}

fn saveEnv(name: [*:0]const u8, slot: *?[*:0]u8, saved_errno: *c_int) bool {
    slot.* = null;
    const value = c.getenv(name) orelse return true;
    slot.* = c.strdup(value);
    if (slot.* != null) return true;
    saved_errno.* = c.ENOMEM;
    return false;
}

fn safeSetenv(name: [*:0]const u8, value: [*:0]const u8) bool {
    return c.setenv(name, value, 1) == 0;
}

extern var environ: [*c][*c]u8;

fn clearEnvironment() bool {
    if (builtin.target.abi == .gnu or builtin.target.os.tag == .freebsd or builtin.target.os.tag == .netbsd or builtin.target.os.tag == .openbsd or builtin.target.os.tag == .macos) {
        if (c.clearenv() == 0) return true;
        if (errnoPtr().* != c.ENOSYS) return false;
    }
    while (environ != null and environ[0] != null) {
        const entry: [*:0]u8 = @ptrCast(environ[0]);
        const eq = c.strchr(entry, '=') orelse return false;
        const len: usize = @intCast(@intFromPtr(eq) - @intFromPtr(entry));
        const name: [*c]u8 = @ptrCast(c.calloc(len + 1, 1) orelse return false);
        @memcpy(name[0..len], entry[0..len]);
        if (c.unsetenv(name) != 0) {
            c.free(name);
            return false;
        }
        c.free(name);
    }
    return true;
}

fn applyPamEnv(env: *const std.process.Environ.Map, saved_errno: *c_int) bool {
    for (env.keys(), env.values()) |name_slice, value_slice| {
        if (name_slice.len == 0 or name_slice.len >= 256 or !util.isSafeKeepenvName(name_slice)) continue;
        var name: [256]u8 = undefined;
        @memcpy(name[0..name_slice.len], name_slice);
        name[name_slice.len] = 0;
        const value = std.heap.c_allocator.dupeZ(u8, value_slice) catch {
            saved_errno.* = c.ENOMEM;
            return false;
        };
        defer std.heap.c_allocator.free(value);
        if (!safeSetenv(@ptrCast(&name), value.ptr)) {
            saved_errno.* = errnoPtr().*;
            return false;
        }
    }
    return true;
}

fn applySetenvMap(rule: *const common.Rule, caller: *const std.process.Environ.Map, target: *std.process.Environ.Map) !void {
    for (rule.setenv[0..rule.setenv_count]) |item_opt| {
        const item = item_opt.?;
        switch (item.action) {
            .copy => if (caller.get(item.name)) |value| try target.put(item.name, value) else target.remove(item.name),
            .remove => target.remove(item.name),
            .literal => try target.put(item.name, item.value.?),
            .copy_from => if (caller.get(item.value.?)) |value| try target.put(item.name, value) else target.remove(item.name),
        }
    }
}

fn applySetenv(rule: *const common.Rule, values: *const [common.max_setenv]?[*:0]u8, saved_errno: *c_int) bool {
    for (rule.setenv[0..rule.setenv_count], 0..) |item_opt, i| {
        const item = item_opt.?;
        const name = std.heap.c_allocator.dupeZ(u8, item.name) catch {
            saved_errno.* = c.ENOMEM;
            return false;
        };
        defer std.heap.c_allocator.free(name);
        switch (item.action) {
            .literal => {
                const value_z = std.heap.c_allocator.dupeZ(u8, item.value.?) catch {
                    saved_errno.* = c.ENOMEM;
                    return false;
                };
                defer std.heap.c_allocator.free(value_z);
                if (!safeSetenv(name.ptr, value_z.ptr)) {
                    saved_errno.* = errnoPtr().*;
                    return false;
                }
            },
            .copy, .copy_from => if (values[i]) |value| {
                if (!safeSetenv(name.ptr, value)) {
                    saved_errno.* = errnoPtr().*;
                    return false;
                }
            } else if (c.unsetenv(name.ptr) != 0) {
                saved_errno.* = errnoPtr().*;
                return false;
            },
            .remove => if (c.unsetenv(name.ptr) != 0) {
                saved_errno.* = errnoPtr().*;
                return false;
            },
        }
    }
    return true;
}

fn secureEnv(rule: *const common.Rule, context: *const common.Context, env: *const std.process.Environ.Map) bool {
    var keep: [common.max_env_keep]?[*:0]u8 = [_]?[*:0]u8{null} ** common.max_env_keep;
    var term: ?[*:0]u8 = null;
    var setenv_values: [common.max_setenv]?[*:0]u8 = [_]?[*:0]u8{null} ** common.max_setenv;
    var saved_errno: c_int = 0;
    var ok = false;
    defer {
        for (&keep) |value| if (value) |p| c.free(p);
        for (&setenv_values) |value| if (value) |p| c.free(p);
        if (term) |p| c.free(p);
        if (!ok and saved_errno != 0) errnoPtr().* = saved_errno;
    }

    for (rule.keepenv[0..rule.keepenv_count], 0..) |item, i| {
        const name = item.?;
        var buf: [256]u8 = undefined;
        if (name.len >= buf.len) unreachable;
        @memcpy(buf[0..name.len], name);
        buf[name.len] = 0;
        if (!saveEnv(@ptrCast(&buf), &keep[i], &saved_errno)) return false;
    }
    if (!saveEnv("TERM", &term, &saved_errno)) return false;
    for (rule.setenv[0..rule.setenv_count], 0..) |item_opt, i| {
        const item = item_opt.?;
        const source = switch (item.action) {
            .copy => item.name,
            .copy_from => item.value.?,
            .remove, .literal => continue,
        };
        const source_z = std.heap.c_allocator.dupeZ(u8, source) catch {
            saved_errno = c.ENOMEM;
            return false;
        };
        defer std.heap.c_allocator.free(source_z);
        if (!saveEnv(source_z.ptr, &setenv_values[i], &saved_errno)) return false;
    }
    if (!clearEnvironment()) {
        saved_errno = errnoPtr().*;
        return false;
    }
    if (!safeSetenv("PATH", common.safe_path)) {
        saved_errno = errnoPtr().*;
        return false;
    }
    if (term) |value| if (!safeSetenv("TERM", value)) {
        saved_errno = errnoPtr().*;
        return false;
    };
    for (rule.keepenv[0..rule.keepenv_count], 0..) |item, i| if (keep[i]) |value| {
        const name = item.?;
        var buf: [256]u8 = undefined;
        @memcpy(buf[0..name.len], name);
        buf[name.len] = 0;
        if (!safeSetenv(@ptrCast(&buf), value)) {
            saved_errno = errnoPtr().*;
            return false;
        }
    };
    if (!applyPamEnv(env, &saved_errno)) return false;

    var target_name: [256]u8 = undefined;
    var target_home: [4096]u8 = undefined;
    var target_shell: [4096]u8 = undefined;
    if (context.target_name.len >= target_name.len or context.target_home.len >= target_home.len or context.target_shell.len >= target_shell.len) unreachable;
    @memcpy(target_name[0..context.target_name.len], context.target_name);
    target_name[context.target_name.len] = 0;
    @memcpy(target_home[0..context.target_home.len], context.target_home);
    target_home[context.target_home.len] = 0;
    const shell = if (context.target_shell.len != 0) context.target_shell else "/bin/sh";
    @memcpy(target_shell[0..shell.len], shell);
    target_shell[shell.len] = 0;
    if (!safeSetenv("HOME", @ptrCast(&target_home)) or !safeSetenv("USER", @ptrCast(&target_name)) or !safeSetenv("LOGNAME", @ptrCast(&target_name)) or !safeSetenv("SHELL", @ptrCast(&target_shell))) {
        saved_errno = errnoPtr().*;
        return false;
    }
    if (!applySetenv(rule, &setenv_values, &saved_errno)) return false;
    ok = true;
    return true;
}

fn writeExecStatus(fd: c_int, status: u8) void {
    const bytes = @as([*]const u8, @ptrCast(&status))[0..1];
    _ = if (c.write(fd, bytes.ptr, bytes.len) < 0) {};
}

const ExecStatus = union(enum) {
    succeeded,
    failed: u8,
    protocol_failure,
};

fn readExecStatus(fd: c_int) ExecStatus {
    var value: u8 = undefined;
    const bytes: [*]u8 = @ptrCast(&value);
    var received: usize = 0;
    while (received < @sizeOf(u8)) {
        const count = std.posix.read(fd, bytes[received..@sizeOf(u8)]) catch return .protocol_failure;
        if (count == 0) return if (received == 0) .succeeded else .protocol_failure;
        received += count;
    }
    return .{ .failed = value };
}

fn childDie(message: [*:0]const u8, err: c_int) noreturn {
    _ = dprintf(c.STDERR_FILENO, "elev: %s: %s\n", message, c.strerror(err));
    c._exit(1);
}

fn childFail(fds: *[2]c_int, err: c_int, message: [*:0]const u8) noreturn {
    writeExecStatus(fds[1], 125);
    childDie(message, err);
}

fn closeFdsExcept(keep: c_int) void {
    const limit = std.posix.getrlimit(.NOFILE) catch null;
    const max: std.posix.rlim_t = if (limit) |value|
        if (value.cur != std.posix.RLIM.INFINITY) value.cur else 1024
    else
        1024;
    var fd: std.posix.rlim_t = 3;
    while (fd < max) : (fd += 1) {
        if (fd != keep) _ = c.close(@intCast(fd));
    }
}

fn runChild(context: *const common.Context, rule: *const common.Rule, env: *const std.process.Environ.Map, fds: *[2]c_int, argv: [*c][*c]u8, target_name: [*:0]const u8) noreturn {
    _ = c.close(fds[0]);
    if (c.initgroups(target_name, context.target_gid) != 0) childFail(fds, errnoPtr().*, "initgroups");
    if (c.setgid(context.target_gid) != 0) childFail(fds, errnoPtr().*, "setgid");
    if (c.setuid(context.target_uid) != 0) childFail(fds, errnoPtr().*, "setuid");
    if (!secureEnv(rule, context, env)) childFail(fds, errnoPtr().*, "secure_env");
    closeFdsExcept(fds[1]);
    const command: [*:0]const u8 = @ptrCast(argv[0]);
    const rc = if (std.mem.indexOfScalar(u8, std.mem.span(command), '/') != null)
        c.execve(command, argv, environ)
    else
        c.execvpe(command, argv, environ);
    _ = rc;
    const err = errnoPtr().*;
    const status: u8 = if (err == c.ENOENT or err == c.ENOTDIR) 127 else if (err == c.EACCES or err == c.EPERM or err == c.EISDIR) 126 else 125;
    writeExecStatus(fds[1], status);
    _ = dprintf(c.STDERR_FILENO, "elev: exec failed: %s\n", command);
    c._exit(1);
}

fn waitStatus(status: u32) c_int {
    if (std.posix.W.IFEXITED(status)) return std.posix.W.EXITSTATUS(status);
    if (std.posix.W.IFSIGNALED(status)) return 128 + @as(c_int, @intCast(@intFromEnum(std.posix.W.TERMSIG(status))));
    return 1;
}

fn waitChild(pid: c.pid_t) c_int {
    var status: c_int = undefined;
    while (c.waitpid(pid, &status, 0) == -1) {
        if (errnoPtr().* == c.EINTR) continue;
        _ = dprintf(c.STDERR_FILENO, "elev: waitpid failed\n");
        c.exit(1);
    }
    return waitStatus(@bitCast(status));
}

pub const RunError = error{ OutOfMemory, PipeFailed, ForkFailed };

fn shouldLogSuccess(rule: *const common.Rule) bool {
    return !rule.nolog;
}

pub fn run(io: std.Io, allocator: std.mem.Allocator, context: *const common.Context, rule: *const common.Rule, session: *pam.Session) RunError!c_int {
    var z_args = std.ArrayList([:0]u8).empty;
    defer {
        for (z_args.items) |arg| allocator.free(arg);
        z_args.deinit(allocator);
    }
    var argv = std.ArrayList([*c]u8).empty;
    defer argv.deinit(allocator);
    for (context.command) |arg| {
        const z = allocator.dupeZ(u8, arg) catch return error.OutOfMemory;
        z_args.append(allocator, z) catch return error.OutOfMemory;
        argv.append(allocator, z.ptr) catch return error.OutOfMemory;
    }
    argv.append(allocator, null) catch return error.OutOfMemory;
    const target_name = allocator.dupeZ(u8, context.target_name) catch return error.OutOfMemory;
    defer allocator.free(target_name);
    const user = allocator.dupeZ(u8, context.user) catch return error.OutOfMemory;
    defer allocator.free(user);

    var env = pam.pamEnvMap(session) catch return error.OutOfMemory;
    defer env.deinit();
    var terminal = Terminal{};
    terminal.save(io);
    var fds = pipeCloexec() catch {
        session.deinit();
        terminal.restore();
        return error.PipeFailed;
    };
    const pid = c.fork();
    if (pid == -1) {
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        session.deinit();
        terminal.restore();
        return error.ForkFailed;
    }
    if (pid == 0) runChild(context, rule, &env, &fds, argv.items.ptr, target_name.ptr);

    _ = c.close(fds[1]);
    switch (readExecStatus(fds[0])) {
        .succeeded => if (shouldLogSuccess(rule))
            c.syslog(c.LOG_INFO, "started: %s as %s: %s", user.ptr, target_name.ptr, argv.items[0]),
        .failed => |exec_status| c.syslog(c.LOG_WARNING, "start failed: %s as %s: %s: status %u", user.ptr, target_name.ptr, argv.items[0], @as(c_uint, exec_status)),
        .protocol_failure => c.syslog(c.LOG_WARNING, "start status pipe failed: %s as %s: %s", user.ptr, target_name.ptr, argv.items[0]),
    }
    _ = c.close(fds[0]);
    const status = waitChild(pid);
    terminal.restore();
    session.deinit();
    return status;
}

test "nolog suppresses only the successful execution audit" {
    const base = common.Rule{ .rule_type = .permit, .who = @constCast("alice"), .as_user = @constCast("root") };
    try std.testing.expect(shouldLogSuccess(&base));
    var quiet = base;
    quiet.nolog = true;
    try std.testing.expect(!shouldLogSuccess(&quiet));
}

test "path component detection" {
    try std.testing.expect(std.mem.indexOfScalar(u8, "/bin/id", '/') != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, "id", '/') == null);
}

test "exec status pipe distinguishes EOF, full status, and success" {
    var fds = try pipeCloexec();
    _ = c.close(fds[1]);
    try std.testing.expect(readExecStatus(fds[0]) == .succeeded);
    _ = c.close(fds[0]);

    fds = try pipeCloexec();
    writeExecStatus(fds[1], 127);
    _ = c.close(fds[1]);
    try std.testing.expectEqual(@as(u8, 127), readExecStatus(fds[0]).failed);
    _ = c.close(fds[0]);
}

test "wait status preserves exits and signals" {
    try std.testing.expectEqual(@as(c_int, 7), waitStatus(7 << 8));
    try std.testing.expectEqual(@as(c_int, 128 + 15), waitStatus(15));
}

test "setenv is a final overlay over defaults and keepenv using caller snapshot" {
    const allocator = std.testing.allocator;
    var caller = std.process.Environ.Map.init(allocator);
    defer caller.deinit();
    try caller.put("PATH", "/caller/bin");
    try caller.put("TERM", "caller-term");
    try caller.put("SOURCE", "snapshot");

    var target = std.process.Environ.Map.init(allocator);
    defer target.deinit();
    try target.put("PATH", common.safe_path);
    try target.put("TERM", "kept-term");
    try target.put("HOME", "/root");
    try target.put("MISSING", "default");

    var rule = common.Rule{ .rule_type = .permit, .who = @constCast("root"), .as_user = @constCast("root") };
    rule.setenv[0] = .{ .name = @constCast("PATH"), .action = .literal, .value = @constCast("/rule/bin") };
    rule.setenv[1] = .{ .name = @constCast("TERM"), .action = .copy };
    rule.setenv[2] = .{ .name = @constCast("HOME"), .action = .remove };
    rule.setenv[3] = .{ .name = @constCast("COPIED"), .action = .copy_from, .value = @constCast("SOURCE") };
    rule.setenv[4] = .{ .name = @constCast("MISSING"), .action = .copy_from, .value = @constCast("ABSENT") };
    rule.setenv_count = 5;

    try applySetenvMap(&rule, &caller, &target);
    try std.testing.expectEqualStrings("/rule/bin", target.get("PATH").?);
    try std.testing.expectEqualStrings("caller-term", target.get("TERM").?);
    try std.testing.expect(target.get("HOME") == null);
    try std.testing.expectEqualStrings("snapshot", target.get("COPIED").?);
    try std.testing.expect(target.get("MISSING") == null);
}
