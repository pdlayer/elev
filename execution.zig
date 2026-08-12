const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const pam = @import("pam.zig");
const util = @import("util.zig");

const c = @cImport({
    @cDefine("_FORTIFY_SOURCE", "0");
    @cDefine("_GNU_SOURCE", {});
    @cInclude("dirent.h");
    @cInclude("errno.h");
    @cInclude("fcntl.h");
    @cInclude("grp.h");
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
    @cInclude("string.h");
    @cInclude("sys/resource.h");
    @cInclude("sys/types.h");
    @cInclude("sys/wait.h");
    @cInclude("syslog.h");
    @cInclude("termios.h");
    @cInclude("unistd.h");
});

extern fn pipe2(fds: *[2]c_int, flags: c_int) c_int;
extern fn dprintf(fd: c_int, format: [*:0]const u8, ...) c_int;

fn errnoPtr() *c_int {
    return c.__errno_location();
}

const Terminal = struct {
    fd: c_int = -1,
    state: c.struct_termios = undefined,
    saved: bool = false,

    fn save(self: *Terminal) void {
        self.fd = c.open("/dev/tty", c.O_RDONLY | c.O_CLOEXEC);
        if (self.fd == -1 and c.isatty(c.STDIN_FILENO) != 0) self.fd = c.STDIN_FILENO;
        if (self.fd == -1) return;
        if (c.tcgetattr(self.fd, &self.state) == 0) {
            self.saved = true;
            return;
        }
        if (self.fd != c.STDIN_FILENO) _ = c.close(self.fd);
        self.fd = -1;
    }

    fn restore(self: *Terminal) void {
        if (!self.saved) return;
        if (c.tcsetattr(self.fd, c.TCSANOW, &self.state) != 0)
            c.syslog(c.LOG_WARNING, "failed to restore terminal state: %s", c.strerror(errnoPtr().*));
        if (self.fd != c.STDIN_FILENO) _ = c.close(self.fd);
        self.saved = false;
    }
};

fn setCloexec(fd: c_int) c_int {
    const flags = c.fcntl(fd, c.F_GETFD);
    if (flags == -1) return -1;
    return c.fcntl(fd, c.F_SETFD, flags | c.FD_CLOEXEC);
}

fn pipeCloexec(fds: *[2]c_int) c_int {
    if (builtin.target.os.tag == .linux) {
        if (pipe2(fds, c.O_CLOEXEC) == 0) return 0;
        if (errnoPtr().* != c.ENOSYS and errnoPtr().* != c.EINVAL) return -1;
    }
    if (c.pipe(fds) != 0) return -1;
    if (setCloexec(fds[0]) != 0 or setCloexec(fds[1]) != 0) {
        const saved = errnoPtr().*;
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        errnoPtr().* = saved;
        return -1;
    }
    return 0;
}

fn freePamEnv(env: [*c][*c]u8) void {
    if (env == null) return;
    var i: usize = 0;
    while (env[i] != null) : (i += 1) c.free(env[i]);
    c.free(@ptrCast(env));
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

fn applyPamEnv(env: [*c][*c]u8, saved_errno: *c_int) bool {
    if (env == null) return true;
    var i: usize = 0;
    while (env[i] != null) : (i += 1) {
        const entry: [*:0]const u8 = @ptrCast(env[i]);
        const sep = c.strchr(entry, '=') orelse continue;
        const len: usize = @intCast(@intFromPtr(sep) - @intFromPtr(entry));
        if (len == 0 or len >= 256) continue;
        const name_slice = entry[0..len];
        if (!util.isSafeKeepenvName(name_slice)) continue;
        var name: [256]u8 = undefined;
        @memcpy(name[0..len], name_slice);
        name[len] = 0;
        const value: [*:0]const u8 = @ptrCast(sep + 1);
        if (!safeSetenv(@ptrCast(&name), value)) {
            saved_errno.* = errnoPtr().*;
            return false;
        }
    }
    return true;
}

fn secureEnv(rule: *const common.Rule, context: *const common.Context, env: [*c][*c]u8) bool {
    var keep: [common.max_env_keep]?[*:0]u8 = [_]?[*:0]u8{null} ** common.max_env_keep;
    var term: ?[*:0]u8 = null;
    var saved_errno: c_int = 0;
    var ok = false;
    defer {
        for (&keep) |value| if (value) |p| c.free(p);
        if (term) |p| c.free(p);
        freePamEnv(env);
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
    ok = true;
    return true;
}

fn writeErrno(fd: c_int, err: c_int) void {
    var value = err;
    while (c.write(fd, &value, @sizeOf(c_int)) == -1 and errnoPtr().* == c.EINTR) {}
}

fn childDie(message: [*:0]const u8, err: c_int) noreturn {
    _ = dprintf(c.STDERR_FILENO, "elev: %s: %s\n", message, c.strerror(err));
    c._exit(1);
}

fn childFail(fds: *[2]c_int, err: c_int, message: [*:0]const u8) noreturn {
    writeErrno(fds[1], err);
    childDie(message, err);
}

fn closeFdsExcept(keep: c_int) void {
    const dir = c.opendir("/proc/self/fd");
    if (dir != null) {
        const dir_fd = c.dirfd(dir);
        while (c.readdir(dir)) |entry| {
            var end: [*c]u8 = null;
            errnoPtr().* = 0;
            const name: [*:0]u8 = @ptrCast(&entry.*.d_name);
            const fd = c.strtol(name, &end, 10);
            if (errnoPtr().* != 0 or end == name or end[0] != 0) continue;
            if (fd > 2 and fd != keep and fd != dir_fd) _ = c.close(@intCast(fd));
        }
        _ = c.closedir(dir);
        return;
    }
    var limit: c.struct_rlimit = undefined;
    const max: c_long = if (c.getrlimit(c.RLIMIT_NOFILE, &limit) == 0 and limit.rlim_cur != c.RLIM_INFINITY) @intCast(limit.rlim_cur) else 1024;
    var fd: c_long = 3;
    while (fd < max) {
        if (fd != keep) _ = c.close(@intCast(fd));
        fd += 1;
    }
}

fn runChild(context: *const common.Context, rule: *const common.Rule, env: [*c][*c]u8, fds: *[2]c_int, argv: [*c][*c]u8, target_name: [*:0]const u8) noreturn {
    _ = c.close(fds[0]);
    if (c.initgroups(target_name, context.target_gid) != 0) childFail(fds, errnoPtr().*, "initgroups");
    if (c.setgid(context.target_gid) != 0) childFail(fds, errnoPtr().*, "setgid");
    if (c.setuid(context.target_uid) != 0) childFail(fds, errnoPtr().*, "setuid");
    if (!secureEnv(rule, context, env)) childFail(fds, errnoPtr().*, "secure_env");
    closeFdsExcept(fds[1]);
    const command: [*:0]const u8 = @ptrCast(argv[0]);
    if (c.strchr(command, '/') != null) _ = c.execv(command, argv) else _ = c.execvp(command, argv);
    const exec_errno = errnoPtr().*;
    writeErrno(fds[1], exec_errno);
    _ = dprintf(c.STDERR_FILENO, "elev: exec: %s: %s\n", command, c.strerror(exec_errno));
    c._exit(1);
}

fn waitChild(pid: c.pid_t) c_int {
    var status: c_int = undefined;
    while (c.waitpid(pid, &status, 0) == -1) if (errnoPtr().* != c.EINTR) {
        _ = dprintf(c.STDERR_FILENO, "elev: waitpid: %s\n", c.strerror(errnoPtr().*));
        c.exit(1);
    };
    if (c.WIFEXITED(status)) return c.WEXITSTATUS(status);
    if (c.WIFSIGNALED(status)) return 128 + c.WTERMSIG(status);
    return 1;
}

pub const RunError = error{ OutOfMemory, PipeFailed, ForkFailed };

pub fn run(allocator: std.mem.Allocator, context: *const common.Context, rule: *const common.Rule, session: *pam.Session) RunError!c_int {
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

    var env: [*c][*c]u8 = null;
    if (session.handle) |handle| env = pam.c.pam_getenvlist(handle);
    var terminal = Terminal{};
    terminal.save();
    var fds = [2]c_int{ -1, -1 };
    if (pipeCloexec(&fds) == -1) {
        freePamEnv(env);
        session.deinit(pam.c.PAM_ABORT);
        terminal.restore();
        return error.PipeFailed;
    }
    const pid = c.fork();
    if (pid == -1) {
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        freePamEnv(env);
        session.deinit(pam.c.PAM_ABORT);
        terminal.restore();
        return error.ForkFailed;
    }
    if (pid == 0) runChild(context, rule, env, &fds, argv.items.ptr, target_name.ptr);

    _ = c.close(fds[1]);
    var exec_errno: c_int = 0;
    if (c.read(fds[0], &exec_errno, @sizeOf(c_int)) == 0)
        c.syslog(c.LOG_INFO, "started: %s as %s: %s", user.ptr, target_name.ptr, argv.items[0])
    else
        c.syslog(c.LOG_WARNING, "start failed: %s as %s: %s: %s", user.ptr, target_name.ptr, argv.items[0], c.strerror(exec_errno));
    _ = c.close(fds[0]);
    freePamEnv(env);
    const status = waitChild(pid);
    terminal.restore();
    session.deinit(if (status == 0) pam.c.PAM_SUCCESS else pam.c.PAM_ABORT);
    return status;
}

test "path component detection follows C strchr behavior" {
    try std.testing.expect(c.strchr("/bin/id", '/') != null);
    try std.testing.expect(c.strchr("id", '/') == null);
}
