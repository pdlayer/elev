const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const pam = @import("pam.zig");
const util = @import("util.zig");

const c = @import("elev_c");

extern fn dprintf(fd: c_int, format: [*:0]const u8, ...) c_int;

fn errnoPtr() *c_int {
    return std.c._errno();
}

const Terminal = struct {
    fd: c_int = -1,
    state: std.posix.termios = undefined,
    saved: bool = false,

    fn save(self: *Terminal, io: std.Io) void {
        self.fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch -1;
        if (self.fd == -1 and (std.Io.File.stdin().isTty(io) catch false)) self.fd = c.STDIN_FILENO;
        if (self.fd == -1) return;
        self.state = common.terminalGet(self.fd) catch {
            if (self.fd != c.STDIN_FILENO) _ = c.close(self.fd);
            self.fd = -1;
            return;
        };
        self.saved = true;
    }

    fn restore(self: *Terminal, context: *const common.Context) void {
        if (!self.saved) return;
        common.terminalSet(self.fd, .NOW, self.state) catch common.audit.record(.{
            .kind = "terminal restore failed",
            .user = context.user,
            .target = context.target_name,
            .detail = std.mem.span(c.strerror(errnoPtr().*)),
        });
        if (self.fd != c.STDIN_FILENO) _ = c.close(self.fd);
        self.saved = false;
    }

    /// The caller's terminal must stop interpreting input and translating output,
    /// or every keystroke and newline would be processed twice.
    fn makeRaw(self: *Terminal) bool {
        if (!self.saved) return false;
        var raw = self.state;
        raw.iflag.BRKINT = false;
        raw.iflag.ICRNL = false;
        raw.iflag.INPCK = false;
        raw.iflag.ISTRIP = false;
        raw.iflag.IXON = false;
        raw.oflag.OPOST = false;
        raw.lflag.ECHO = false;
        raw.lflag.ECHONL = false;
        raw.lflag.ICANON = false;
        raw.lflag.ISIG = false;
        raw.lflag.IEXTEN = false;
        raw.cflag.PARENB = false;
        raw.cflag.CSIZE = .CS8;
        raw.cc[@backingInt(std.posix.V.MIN)] = 1;
        raw.cc[@backingInt(std.posix.V.TIME)] = 0;
        common.terminalSet(self.fd, .FLUSH, raw) catch return false;
        return true;
    }
};

/// Without one, the caller keeps a descriptor for the same terminal a root
/// process reads from, which is the classic hijacking surface. With one, the
/// command gets its own session and terminal and elev copies bytes between them.
const Pty = struct {
    master: c_int = -1,
    name: [64]u8 = undefined,
    name_len: usize = 0,

    fn open(reference: c_int) ?Pty {
        const master = c.posix_openpt(c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC);
        if (master == -1) return null;
        var self = Pty{ .master = master };
        var ok = false;
        defer if (!ok) {
            _ = c.close(master);
        };
        if (c.grantpt(master) != 0 or c.unlockpt(master) != 0) return null;
        const raw = c.ptsname(master) orelse return null;
        const name = std.mem.span(raw);
        if (name.len == 0 or name.len >= self.name.len) return null;
        @memcpy(self.name[0..name.len], name);
        self.name[name.len] = 0;
        self.name_len = name.len;
        // Start from the caller's own settings so the command sees the terminal it
        // would have seen.
        if (common.terminalGet(reference)) |state| {
            common.terminalSet(master, .NOW, state) catch {};
        } else |_| {}
        self.syncSize(reference);
        ok = true;
        return self;
    }

    fn slaveName(self: *const Pty) [:0]const u8 {
        return self.name[0..self.name_len :0];
    }

    fn syncSize(self: *const Pty, reference: c_int) void {
        var size: c.struct_winsize = undefined;
        if (c.ioctl(reference, c.TIOCGWINSZ, &size) == 0) _ = c.ioctl(self.master, c.TIOCSWINSZ, &size);
    }

    fn close(self: *Pty) void {
        if (self.master != -1) _ = c.close(self.master);
        self.master = -1;
    }
};

/// macOS has no pipe2; nothing else runs between the two calls here, so setting
/// the flag afterwards is equivalent.
const has_pipe2 = switch (builtin.target.os.tag) {
    .linux, .freebsd, .netbsd, .openbsd, .dragonfly, .illumos, .emscripten, .serenity => true,
    else => false,
};

fn pipeCloexec() ![2]c_int {
    var fds: [2]c_int = undefined;
    if (has_pipe2) {
        if (c.pipe2(&fds, c.O_CLOEXEC) != 0) return error.PipeFailed;
        return fds;
    }
    if (c.pipe(&fds) != 0) return error.PipeFailed;
    for (fds) |fd| {
        if (c.fcntl(fd, c.F_SETFD, c.FD_CLOEXEC) != -1) continue;
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        return error.PipeFailed;
    }
    return fds;
}

const ValuePolicy = enum {
    /// Automatic TERM and PAM locale values reach lookup machinery.
    inherited,
    /// Copied because administrator policy explicitly requested the value.
    requested,
};

fn acceptableValue(policy: ValuePolicy, value: []const u8) bool {
    return switch (policy) {
        .inherited => util.isSafeInheritedValue(value),
        .requested => util.isRepresentablePolicyValue(value),
    };
}

/// A value that fails validation is treated as if the variable were unset.
fn saveEnv(name: [*:0]const u8, slot: *?[*:0]u8, policy: ValuePolicy, saved_errno: *c_int) bool {
    slot.* = null;
    const value = c.getenv(name) orelse return true;
    if (!acceptableValue(policy, std.mem.span(value))) return true;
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
    // Of the supported systems only glibc and FreeBSD declare clearenv; the loop
    // below is the fallback everywhere else.
    if (builtin.target.abi == .gnu or builtin.target.os.tag == .freebsd) {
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
        if (name_slice.len == 0 or name_slice.len > util.max_env_name_len) continue;
        if (!util.isPamEnvName(name_slice)) continue;
        if (!util.isSafeInheritedValue(value_slice)) continue;
        const name = std.heap.c_allocator.dupeSentinel(u8, name_slice, 0) catch {
            saved_errno.* = c.ENOMEM;
            return false;
        };
        defer std.heap.c_allocator.free(name);
        const value = std.heap.c_allocator.dupeSentinel(u8, value_slice, 0) catch {
            saved_errno.* = c.ENOMEM;
            return false;
        };
        defer std.heap.c_allocator.free(value);
        if (!safeSetenv(name.ptr, value.ptr)) {
            saved_errno.* = errnoPtr().*;
            return false;
        }
    }
    return true;
}

fn applySetenv(rule: *const common.Rule, values: *const [common.max_setenv]?[*:0]u8, saved_errno: *c_int) bool {
    for (rule.setenv[0..rule.setenv_count], 0..) |item_opt, i| {
        const item = item_opt.?;
        const name = std.heap.c_allocator.dupeSentinel(u8, item.name, 0) catch {
            saved_errno.* = c.ENOMEM;
            return false;
        };
        defer std.heap.c_allocator.free(name);
        switch (item.action) {
            .literal => {
                const value_z = std.heap.c_allocator.dupeSentinel(u8, item.value.?, 0) catch {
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
    var keep: [common.max_env_keep]?[*:0]u8 = @splat(null);
    var term: ?[*:0]u8 = null;
    var setenv_values: [common.max_setenv]?[*:0]u8 = @splat(null);
    var saved_errno: c_int = 0;
    var ok = false;
    defer {
        for (&keep) |value| if (value) |p| c.free(p);
        for (&setenv_values) |value| if (value) |p| c.free(p);
        if (term) |p| c.free(p);
        if (!ok and saved_errno != 0) errnoPtr().* = saved_errno;
    }

    const allocator = std.heap.c_allocator;
    for (rule.keepenv[0..rule.keepenv_count], 0..) |item, i| {
        const name = allocator.dupeSentinel(u8, item.?, 0) catch {
            saved_errno = c.ENOMEM;
            return false;
        };
        defer allocator.free(name);
        if (!saveEnv(name.ptr, &keep[i], .requested, &saved_errno)) return false;
    }
    if (!saveEnv("TERM", &term, .inherited, &saved_errno)) return false;
    for (rule.setenv[0..rule.setenv_count], 0..) |item_opt, i| {
        const item = item_opt.?;
        const source = switch (item.action) {
            .copy => item.name,
            .copy_from => item.value.?,
            .remove, .literal => continue,
        };
        const source_z = allocator.dupeSentinel(u8, source, 0) catch {
            saved_errno = c.ENOMEM;
            return false;
        };
        defer allocator.free(source_z);
        if (!saveEnv(source_z.ptr, &setenv_values[i], .requested, &saved_errno)) return false;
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
        const name = allocator.dupeSentinel(u8, item.?, 0) catch {
            saved_errno = c.ENOMEM;
            return false;
        };
        defer allocator.free(name);
        if (!safeSetenv(name.ptr, value)) {
            saved_errno = errnoPtr().*;
            return false;
        }
    };
    if (!applyPamEnv(env, &saved_errno)) return false;

    const identity = [_]struct { name: [*:0]const u8, value: []const u8 }{
        .{ .name = "HOME", .value = context.target_home },
        .{ .name = "USER", .value = context.target_name },
        .{ .name = "LOGNAME", .value = context.target_name },
        .{ .name = "SHELL", .value = if (context.target_shell.len != 0) context.target_shell else "/bin/sh" },
    };
    for (identity) |entry| {
        const value = allocator.dupeSentinel(u8, entry.value, 0) catch {
            saved_errno = c.ENOMEM;
            return false;
        };
        defer allocator.free(value);
        if (!safeSetenv(entry.name, value.ptr)) {
            saved_errno = errnoPtr().*;
            return false;
        }
    }
    if (!applySetenv(rule, &setenv_values, &saved_errno)) return false;
    ok = true;
    return true;
}

fn writeExecStatus(fd: c_int, status: u8) void {
    const bytes = @as([*]const u8, @ptrCast(&status))[0..1];
    var written: usize = 0;
    while (written < bytes.len) {
        const count = c.write(fd, bytes.ptr + written, bytes.len - written);
        if (count < 0) {
            if (errnoPtr().* == c.EINTR) continue;
            return;
        }
        if (count == 0) return;
        written += @intCast(count);
    }
}

const ExecStatus = union(enum) {
    succeeded,
    failed: u8,
    protocol_failure,
};

/// The child writes a zero byte once it has finished all preparation and is
/// about to call exec. If the pipe then closes with no byte at all, the child
/// died before it ever tried to run the command: that is a protocol failure, not
/// a successful start. A non-zero byte is an exec or setup failure status.
fn readExecStatus(fd: c_int) ExecStatus {
    var value: u8 = undefined;
    const bytes: [*]u8 = @ptrCast(&value);
    var received: usize = 0;
    var failure: ?u8 = null;
    while (true) {
        const count = std.posix.read(fd, bytes[0..1]) catch return .protocol_failure;
        if (count == 0) break;
        if (received == 0 and value != 0) return .{ .failed = value };
        if (received != 0 and value != 0) failure = value;
        received += 1;
    }
    if (received == 0) return .protocol_failure;
    if (failure) |status| return .{ .failed = status };
    return .succeeded;
}

fn childDie(message: [*:0]const u8, err: c_int) noreturn {
    _ = dprintf(c.STDERR_FILENO, "elev: %s: %s\n", message, c.strerror(err));
    c._exit(1);
}

fn childFail(fds: *[2]c_int, err: c_int, message: [*:0]const u8) noreturn {
    writeExecStatus(fds[1], 125);
    childDie(message, err);
}

fn hashFd(fd: c_int) ![32]u8 {
    if (c.lseek(fd, 0, c.SEEK_SET) == -1) return error.SeekFailed;
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [8192]u8 = undefined;
    while (true) {
        const count = try std.posix.read(fd, &buffer);
        if (count == 0) break;
        hasher.update(buffer[0..count]);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    if (c.lseek(fd, 0, c.SEEK_SET) == -1) return error.SeekFailed;
    return digest;
}

fn digestEqual(a: [32]u8, b: [32]u8) bool {
    var difference: u8 = 0;
    for (a, b) |x, y| difference |= x ^ y;
    return difference == 0;
}

fn isScriptFd(fd: c_int) !bool {
    var magic: [2]u8 = undefined;
    if (c.lseek(fd, 0, c.SEEK_SET) == -1) return error.SeekFailed;
    const count = try std.posix.read(fd, &magic);
    if (c.lseek(fd, 0, c.SEEK_SET) == -1) return error.SeekFailed;
    return count == magic.len and magic[0] == '#' and magic[1] == '!';
}

/// Only relaxed by the unit tests, which cannot create a root-owned file.
const DigestPolicy = struct { require_root_owner: bool = true };

fn verifyDigestFd(fd: c_int, expected: [32]u8, policy: DigestPolicy) !void {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return error.StatFailed;
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) return error.NotRegularFile;
    // The same descriptor is hashed and executed, so the pathname cannot be
    // swapped in between; the bytes behind it still could be rewritten in place.
    if (policy.require_root_owner) {
        if (st.st_uid != 0) return error.NotOwnedByRoot;
        if ((st.st_mode & (c.S_IWGRP | c.S_IWOTH)) != 0) return error.WritableByOthers;
    }
    if (try isScriptFd(fd)) return error.ScriptUnsupported;
    const actual = try hashFd(fd);
    if (!digestEqual(actual, expected)) return error.DigestMismatch;
}

fn openDigestCommand(command: [*:0]const u8, expected: [32]u8) !c_int {
    const fd = std.posix.openat(std.posix.AT.FDCWD, std.mem.span(command), .{ .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return error.OpenFailed;
    errdefer _ = c.close(fd);
    try verifyDigestFd(fd, expected, .{});
    return fd;
}

fn closeSpan(first: i64, last: i64) void {
    if (first > last) return;
    if (builtin.target.os.tag == .linux) {
        const rc = std.os.linux.close_range(@intCast(first), @intCast(last), .{ .UNSHARE = false, .CLOEXEC = false });
        if (std.posix.errno(rc) == .SUCCESS) return;
    }
    // Fallback for kernels without close_range(2).
    const limit = std.posix.getrlimit(.NOFILE) catch null;
    const max: i64 = if (limit) |value|
        if (value.cur != std.posix.RLIM.INFINITY) @intCast(@min(value.cur, std.math.maxInt(i32))) else 4096
    else
        4096;
    var fd = first;
    while (fd <= @min(last, max)) : (fd += 1) _ = c.close(@intCast(fd));
}

fn validateTrustedDirectory(fd: c_int, owner: c.uid_t) !void {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return error.StatFailed;
    if (st.st_uid != owner) return error.DirectoryNotOwnedByRoot;
    if ((st.st_mode & (c.S_IWGRP | c.S_IWOTH)) != 0) return error.DirectoryWritableByOthers;
}

fn openTrustedChildDirectory(dir: c_int, component: []const u8, owner: c.uid_t) !c_int {
    if (std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, "..")) return error.UnsafePath;
    const next = std.posix.openat(dir, component, .{ .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return error.OpenFailed;
    errdefer _ = c.close(next);
    try validateTrustedDirectory(next, owner);
    return next;
}

test "trusted path traversal rejects symlinks and writable directories" {
    var path = [_]u8{ '/', 't', 'm', 'p', '/', 'e', 'l', 'e', 'v', '-', 'p', 'a', 't', 'h', '-', 'X', 'X', 'X', 'X', 'X', 'X', 0 };
    const result = c.mkdtemp(&path) orelse return error.SkipZigTest;
    defer _ = c.rmdir(result);
    const dir = std.posix.openat(std.posix.AT.FDCWD, std.mem.span(result), .{ .DIRECTORY = true, .CLOEXEC = true }, 0) catch return error.SkipZigTest;
    defer _ = c.close(dir);
    if (c.mkdirat(dir, "trusted", 0o700) != 0) return error.TestUnexpectedResult;
    defer _ = c.unlinkat(dir, "trusted", c.AT_REMOVEDIR);
    if (c.symlinkat("trusted", dir, "link") != 0) return error.TestUnexpectedResult;
    defer _ = c.unlinkat(dir, "link", 0);
    try std.testing.expectError(error.OpenFailed, openTrustedChildDirectory(dir, "link", c.getuid()));
    try std.testing.expectError(error.UnsafePath, openTrustedChildDirectory(dir, "..", c.getuid()));
    const child = try openTrustedChildDirectory(dir, "trusted", c.getuid());
    defer _ = c.close(child);
    if (c.fchmod(child, 0o777) != 0) return error.TestUnexpectedResult;
    try std.testing.expectError(error.DirectoryWritableByOthers, openTrustedChildDirectory(dir, "trusted", c.getuid()));
    const script = std.posix.openat(dir, "script", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o700) catch return error.TestUnexpectedResult;
    defer _ = c.unlinkat(dir, "script", 0);
    try writeAllFd(script, "#!/bin/sh\nexit 0\n");
    _ = c.close(script);
    try std.testing.expectError(error.ScriptUnsupported, openTrustedFile(dir, "script", c.getuid()));
    if (c.symlinkat("script", dir, "script-link") != 0) return error.TestUnexpectedResult;
    defer _ = c.unlinkat(dir, "script-link", 0);
    try std.testing.expectError(error.OpenFailed, openTrustedFile(dir, "script-link", c.getuid()));
}

/// Traverse each directory relative to a verified descriptor, without following
/// symlinks or trusting a path component writable by an unprivileged user.
fn openTrustedDirectory(command: [*:0]const u8) !c_int {
    const path = std.mem.span(command);
    if (path.len == 0 or path[0] != '/') return error.NotAbsolutePath;
    const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse return error.NotAbsolutePath;
    var dir = std.posix.openat(std.posix.AT.FDCWD, "/", .{ .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return error.OpenFailed;
    errdefer _ = c.close(dir);
    try validateTrustedDirectory(dir, 0);
    var components = std.mem.tokenizeScalar(u8, path[0..slash], '/');
    while (components.next()) |component| {
        const next = try openTrustedChildDirectory(dir, component, 0);
        _ = c.close(dir);
        dir = next;
    }
    return dir;
}

fn openTrustedCommand(command: [*:0]const u8) !c_int {
    if (builtin.target.os.tag != .linux) return error.DescriptorExecutionUnsupported;
    const dir = try openTrustedDirectory(command);
    defer _ = c.close(dir);
    const path = std.mem.span(command);
    const slash = std.mem.lastIndexOfScalar(u8, path, '/').?;
    const name = path[slash + 1 ..];
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.UnsafePath;
    return openTrustedFile(dir, name, 0);
}

fn openTrustedFile(dir: c_int, name: []const u8, owner: c.uid_t) !c_int {
    const fd = std.posix.openat(dir, name, .{ .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return error.OpenFailed;
    errdefer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return error.StatFailed;
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) return error.NotRegularFile;
    if (st.st_uid != owner) return error.NotOwnedByRoot;
    if ((st.st_mode & (c.S_IWGRP | c.S_IWOTH)) != 0) return error.WritableByOthers;
    if (try isScriptFd(fd)) return error.ScriptUnsupported;
    return fd;
}

fn resolveExecFd(rule: *const common.Rule, command: [*:0]const u8) !c_int {
    if (rule.digest) |expected| {
        if (rule.safeowner) {
            const fd = try openTrustedCommand(command);
            errdefer _ = c.close(fd);
            try verifyDigestFd(fd, expected, .{});
            return fd;
        }
        return try openDigestCommand(command, expected);
    }
    if (rule.safeowner) return try openTrustedCommand(command);
    return -1;
}

const VerifiedCommand = struct { fd: c_int, script: bool };

/// Opens the command that policy already approved and proves it is the same
/// object the decision was made about. Without this the child would execve()
/// the pathname again after the PAM conversation, so a symlink swapped during
/// the password prompt would run something the policy never matched.
fn openVerifiedCommand(context: *const common.Context, command: [*:0]const u8) !VerifiedCommand {
    const fd = std.posix.openat(std.posix.AT.FDCWD, std.mem.span(command), .{ .CLOEXEC = true }, 0) catch
        return error.OpenFailed;
    errdefer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return error.StatFailed;
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) return error.NotRegularFile;
    const expected = context.command_id orelse return error.CommandChanged;
    if (st.st_dev != expected.dev or st.st_ino != expected.ino) return error.CommandChanged;
    // execveat(AT_EMPTY_PATH) cannot launch a script: the kernel has no pathname
    // to pass to the interpreter. Scripts take the /proc/self/fd route instead.
    var magic: [2]u8 = undefined;
    const got = c.read(fd, &magic, magic.len);
    return .{ .fd = fd, .script = got == 2 and magic[0] == '#' and magic[1] == '!' };
}

fn verificationFailure(fds: *[2]c_int, err: anyerror) noreturn {
    writeExecStatus(fds[1], 126);
    _ = dprintf(c.STDERR_FILENO, "elev: command verification failed: %s\n", @errorName(err).ptr);
    c._exit(1);
}

/// An explicit policy value is authoritative; otherwise use the fixed default.
fn effectiveUmask(configured: ?u16) u16 {
    return configured orelse 0o022;
}

fn writeAllFd(fd: c_int, bytes: []const u8) !void {
    var written: usize = 0;
    while (written < bytes.len) {
        const n = c.write(fd, bytes[written..].ptr, bytes.len - written);
        if (n < 0) {
            if (errnoPtr().* == c.EINTR) continue;
            return error.WriteFailed;
        }
        if (n == 0) return error.WriteFailed;
        written += @intCast(n);
    }
}

/// Runs before privileges are dropped, because the slave device belongs to the
/// caller.
fn attachPty(pty: *const Pty, fds: *[2]c_int) void {
    if (c.setsid() == -1) childFail(fds, errnoPtr().*, "setsid");
    const slave = std.posix.openat(std.posix.AT.FDCWD, pty.slaveName(), .{ .ACCMODE = .RDWR }, 0) catch
        childFail(fds, errnoPtr().*, "open pty");
    // Redundant on Linux, required elsewhere.
    _ = c.ioctl(slave, c.TIOCSCTTY, @as(c_int, 0));
    if (c.dup2(slave, 0) == -1 or c.dup2(slave, 1) == -1 or c.dup2(slave, 2) == -1)
        childFail(fds, errnoPtr().*, "dup2");
    if (slave > 2) _ = c.close(slave);
}

/// Copies what is still buffered on the master once the command has exited. A
/// background process may keep writing, so the drain is bounded.
fn drainPty(pty: *Pty, terminal_fd: c_int) void {
    var buffer: [4096]u8 = undefined;
    var watch = [_]c.struct_pollfd{.{ .fd = pty.master, .events = c.POLLIN, .revents = 0 }};
    var rounds: usize = 0;
    while (rounds < 256) : (rounds += 1) {
        if (c.poll(&watch, 1, 0) <= 0 or watch[0].revents == 0) return;
        const count = c.read(pty.master, &buffer, buffer.len);
        if (count <= 0) return;
        writeAllFd(terminal_fd, buffer[0..@intCast(count)]) catch return;
    }
}

/// How often the relay checks whether the command itself has exited.
const relay_exit_check_ms: c_int = 200;

/// Runs until the command has exited or its side of the terminal is gone. A
/// background process that keeps the slave open does not keep elev waiting.
fn relayPty(pty: *Pty, terminal_fd: c_int, pid: c.pid_t) void {
    var buffer: [4096]u8 = undefined;
    var watch = [_]c.struct_pollfd{
        .{ .fd = terminal_fd, .events = c.POLLIN, .revents = 0 },
        .{ .fd = pty.master, .events = c.POLLIN, .revents = 0 },
    };
    while (true) {
        if (childExited(pid)) {
            drainPty(pty, terminal_fd);
            return;
        }
        const ready = c.poll(&watch, 2, relay_exit_check_ms);
        if (ready == 0) continue;
        if (ready < 0) {
            if (errnoPtr().* != c.EINTR) return;
            if (common.signals.taken()) |signo| {
                if (signo == .WINCH) pty.syncSize(terminal_fd);
            }
            continue;
        }
        if (watch[0].revents != 0) {
            const count = c.read(terminal_fd, &buffer, buffer.len);
            if (count > 0) {
                writeAllFd(pty.master, buffer[0..@intCast(count)]) catch return;
            } else if (count == 0 or (errnoPtr().* != c.EINTR and errnoPtr().* != c.EAGAIN)) {
                // The caller's input ended; keep relaying the command's output.
                watch[0].fd = -1;
            }
        }
        if (watch[1].revents != 0) {
            const count = c.read(pty.master, &buffer, buffer.len);
            if (count > 0) {
                writeAllFd(terminal_fd, buffer[0..@intCast(count)]) catch return;
            } else if (count == 0 or (errnoPtr().* != c.EINTR and errnoPtr().* != c.EAGAIN)) {
                // EOF, or EIO once the last slave descriptor is closed.
                return;
            }
        }
    }
}

fn stdioIsTerminal(io: std.Io) bool {
    return (std.Io.File.stdin().isTty(io) catch false) and
        (std.Io.File.stdout().isTty(io) catch false) and
        (std.Io.File.stderr().isTty(io) catch false);
}

/// Running as a different, unprivileged account. That process must not keep the
/// caller's terminal as its controlling terminal, or it could push input into
/// the caller's (more privileged) shell with TIOCSTI. It is isolated even
/// without the pty option.
fn lowersPrivilege(context: *const common.Context) bool {
    return context.target_uid != 0 and context.target_uid != context.uid;
}

fn ptyModeAllowed(controlling_terminal: bool, all_terminal: bool, any_terminal: bool) bool {
    if (controlling_terminal) return all_terminal;
    return !any_terminal;
}

test "pty isolation rejects redirections when a terminal is present" {
    try std.testing.expect(ptyModeAllowed(true, true, true));
    try std.testing.expect(!ptyModeAllowed(true, false, true));
    try std.testing.expect(!ptyModeAllowed(true, false, false));
    try std.testing.expect(!ptyModeAllowed(false, false, true));
    try std.testing.expect(ptyModeAllowed(false, false, false));
}

const FdSpan = struct { first: i64, last: i64 };

/// Kept separate from the closing itself so the arithmetic can be tested without
/// closing the test runner's own descriptors.
fn inheritedSpans(keep_first: c_int, keep_second: c_int) [3]?FdSpan {
    var keep = [_]c_int{ keep_first, keep_second };
    if (keep[0] > keep[1]) std.mem.swap(c_int, &keep[0], &keep[1]);
    var spans = [_]?FdSpan{ null, null, null };
    var count: usize = 0;
    var first: i64 = 3;
    for (keep) |fd| {
        if (fd < 3) continue;
        if (fd > first) {
            spans[count] = .{ .first = first, .last = @as(i64, fd) - 1 };
            count += 1;
        }
        first = @as(i64, fd) + 1;
    }
    spans[count] = .{ .first = first, .last = std.math.maxInt(i32) };
    return spans;
}

/// Close every descriptor the caller may have left open, keeping only the two
/// elev still needs. Startup guarantees 0, 1 and 2 are open.
fn closeInheritedFds(keep_first: c_int, keep_second: c_int) void {
    for (inheritedSpans(keep_first, keep_second)) |span_opt| {
        if (span_opt) |span| closeSpan(span.first, span.last);
    }
}

fn runChild(context: *const common.Context, rule: *const common.Rule, env: *const std.process.Environ.Map, fds: *[2]c_int, argv: [*c][*c]u8, command: [*:0]const u8, target_name: [*:0]const u8, home: ?[*:0]const u8, pty: ?*const Pty) noreturn {
    _ = c.close(fds[0]);
    if (pty) |device| {
        attachPty(device, fds);
    } else if ((rule.pty or lowersPrivilege(context)) and c.setsid() == -1) childFail(fds, errnoPtr().*, "setsid");
    // Every absolute command is executed through a descriptor opened here, while
    // the child still has the privilege to open it and before any caller-controlled
    // delay, so the file that runs is the file policy matched.
    var exec_script = false;
    const exec_fd = if (rule.digest != null or rule.safeowner)
        resolveExecFd(rule, command) catch |err| verificationFailure(fds, err)
    else if (std.mem.indexOfScalar(u8, std.mem.span(command), '/') != null) blk: {
        const verified = openVerifiedCommand(context, command) catch |err| verificationFailure(fds, err);
        exec_script = verified.script;
        break :blk verified.fd;
    } else
        -1;
    if (c.initgroups(target_name, context.target_gid) != 0) childFail(fds, errnoPtr().*, "initgroups");
    if (c.setgid(context.target_gid) != 0) childFail(fds, errnoPtr().*, "setgid");
    if (c.setuid(context.target_uid) != 0) childFail(fds, errnoPtr().*, "setuid");
    _ = c.umask(@intCast(effectiveUmask(rule.umask)));
    if (!secureEnv(rule, context, env)) childFail(fds, errnoPtr().*, "secure_env");
    if (home) |directory| {
        // Entered with the target's own privileges, so an unreachable home is the
        // target's problem rather than a way to land somewhere else.
        if (c.chdir(directory) != 0) childFail(fds, errnoPtr().*, "chdir");
    }
    closeInheritedFds(fds[1], exec_fd);
    // Tell the parent that setup is complete and exec is being attempted. The
    // write end is close-on-exec, so a successful exec closes it without another
    // byte; the parent treats an empty pipe as a pre-exec failure instead.
    writeExecStatus(fds[1], 0);
    if (exec_fd >= 0) {
        if (builtin.target.os.tag == .linux) {
            if (exec_script) {
                // A script needs a pathname for its interpreter. Keep the verified
                // descriptor open across exec and name it through /proc, so the
                // bytes that run are still the ones fstat approved.
                _ = c.fcntl(exec_fd, c.F_SETFD, @as(c_int, 0));
                var path_buf: [64]u8 = undefined;
                if (std.mem.printSentinel(&path_buf, "/proc/self/fd/{d}", .{exec_fd}, 0)) |path| {
                    _ = c.execve(path.ptr, argv, environ);
                } else |_| {}
            } else {
                const linux_argv: [*:null]const ?[*:0]const u8 = @ptrCast(argv);
                const linux_env: [*:null]const ?[*:0]const u8 = @ptrCast(environ);
                _ = std.os.linux.execveat(exec_fd, "", linux_argv, linux_env, .{ .SYMLINK_NOFOLLOW = false, .EMPTY_PATH = true });
            }
        } else {
            writeExecStatus(fds[1], 126);
            _ = dprintf(c.STDERR_FILENO, "elev: descriptor execution is unsupported on this operating system\n");
            c._exit(1);
        }
    } else if (std.mem.indexOfScalar(u8, std.mem.span(command), '/') != null) {
        _ = c.execve(command, argv, environ);
    } else {
        // A bare name is left unresolved only when it is not in the fixed system
        // path. It is not searched for anywhere else, in particular not in a
        // PATH that keepenv or setenv may have supplied.
        errnoPtr().* = c.ENOENT;
    }
    const err = errnoPtr().*;
    const status: u8 = if (err == c.ENOENT or err == c.ENOTDIR) 127 else if (err == c.EACCES or err == c.EPERM or err == c.EISDIR) 126 else 125;
    writeExecStatus(fds[1], status);
    _ = dprintf(c.STDERR_FILENO, "elev: exec failed: %s\n", command);
    c._exit(1);
}

fn waitStatus(status: u32) c_int {
    if (std.posix.W.IFEXITED(status)) return std.posix.W.EXITSTATUS(status);
    if (std.posix.W.IFSIGNALED(status)) return 128 + @as(c_int, @intCast(@backingInt(std.posix.W.TERMSIG(status))));
    return 1;
}

/// True once the child has exited, without reaping it.
fn childExited(pid: c.pid_t) bool {
    var info: c.siginfo_t = std.mem.zeroes(c.siginfo_t);
    if (c.waitid(c.P_PID, @intCast(pid), &info, c.WEXITED | c.WNOHANG | c.WNOWAIT) != 0)
        return errnoPtr().* == c.ECHILD;
    return info.si_signo != 0;
}

/// Waits for the exit first without reaping: while the child is a zombie its pid
/// cannot be reused, so a signal elev forwards in the meantime (with its root
/// privilege) cannot reach an unrelated process. Forwarding is switched off
/// before the pid is released.
fn waitChild(pid: c.pid_t) ?c_int {
    var info: c.siginfo_t = undefined;
    while (c.waitid(c.P_PID, @intCast(pid), &info, c.WEXITED | c.WNOWAIT) == -1) {
        if (errnoPtr().* != c.EINTR) break;
    }
    common.signals.forwardTo(0);
    var status: c_int = undefined;
    while (c.waitpid(pid, &status, 0) == -1) {
        // Keep waiting, so the terminal is restored only after the command is gone.
        if (errnoPtr().* == c.EINTR) continue;
        return null;
    }
    return waitStatus(@bitCast(status));
}

pub const RunError = error{ OutOfMemory, PipeFailed, ForkFailed, PtyFailed };

fn shouldLogSuccess(rule: *const common.Rule) bool {
    return !rule.nolog;
}

/// A login shell is told so through its own name, as the convention requires.
fn loginArgv0(allocator: std.mem.Allocator, path: []const u8) ![:0]u8 {
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    const base = if (slash) |index| path[index + 1 ..] else path;
    return allocator.printSentinel("-{s}", .{base}, 0);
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
        const z = allocator.dupeSentinel(u8, arg, 0) catch return error.OutOfMemory;
        z_args.append(allocator, z) catch return error.OutOfMemory;
        argv.append(allocator, z.ptr) catch return error.OutOfMemory;
    }
    argv.append(allocator, null) catch return error.OutOfMemory;
    // The path to execute is kept apart from argv[0], which a login shell renames.
    const command = allocator.dupeSentinel(u8, context.command[0], 0) catch return error.OutOfMemory;
    defer allocator.free(command);
    if (context.login) {
        const name = loginArgv0(allocator, context.command[0]) catch return error.OutOfMemory;
        z_args.append(allocator, name) catch {
            allocator.free(name);
            return error.OutOfMemory;
        };
        argv.items[0] = name.ptr;
    }
    const home: ?[:0]u8 = if (context.login)
        allocator.dupeSentinel(u8, context.target_home, 0) catch return error.OutOfMemory
    else
        null;
    defer if (home) |value| allocator.free(value);
    const target_name = allocator.dupeSentinel(u8, context.target_name, 0) catch return error.OutOfMemory;
    defer allocator.free(target_name);

    var tty_buf: [common.max_path]u8 = undefined;
    const tty = common.audit.ttyName(&tty_buf);

    var env = pam.pamEnvMap(session) catch return error.OutOfMemory;
    defer env.deinit();
    var terminal = Terminal{};
    terminal.save(io);
    var pty: ?Pty = null;
    defer if (pty) |*device| device.close();
    const all_terminal = stdioIsTerminal(io);
    const any_terminal = (std.Io.File.stdin().isTty(io) catch false) or
        (std.Io.File.stdout().isTty(io) catch false) or
        (std.Io.File.stderr().isTty(io) catch false);
    if (rule.pty and !ptyModeAllowed(terminal.saved, all_terminal, any_terminal)) {
        session.deinit();
        terminal.restore(context);
        return error.PtyFailed;
    }
    if (rule.pty and terminal.saved) {
        pty = Pty.open(terminal.fd);
        if (pty == null or !terminal.makeRaw()) {
            session.deinit();
            terminal.restore(context);
            return error.PtyFailed;
        }
    } else if (lowersPrivilege(context) and terminal.saved and all_terminal) {
        // Automatic isolation: a private pty when every stream is the terminal.
        // Otherwise the child only gets a new session (runChild), which already
        // takes the caller's terminal away as its controlling terminal.
        pty = Pty.open(terminal.fd);
        if (pty) |*device| {
            if (!terminal.makeRaw()) {
                device.close();
                pty = null;
            }
        }
    }
    const watched = if (pty == null) &common.signals.on_wait else &common.signals.on_wait_pty;
    var fds = pipeCloexec() catch {
        session.deinit();
        terminal.restore(context);
        return error.PipeFailed;
    };
    // Until the command has been reaped, a terminating signal must not kill elev
    // outright: the terminal state and the PAM session belong to it.
    common.signals.watch(watched);
    const pid = c.fork();
    if (pid == -1) {
        common.signals.unwatch(watched);
        _ = c.close(fds[0]);
        _ = c.close(fds[1]);
        session.deinit();
        terminal.restore(context);
        return error.ForkFailed;
    }
    if (pid == 0) runChild(context, rule, &env, &fds, argv.items.ptr, command.ptr, target_name.ptr, if (home) |value| value.ptr else null, if (pty) |*device| device else null);
    common.signals.forwardTo(@intCast(pid));

    _ = c.close(fds[1]);
    var rule_buf: [32]u8 = undefined;
    const rule_detail = std.mem.print(&rule_buf, "rule {d}", .{rule.line}) catch "rule";
    switch (readExecStatus(fds[0])) {
        .succeeded => if (shouldLogSuccess(rule)) common.audit.record(.{
            .priority = .info,
            .kind = "started",
            .user = context.user,
            .target = context.target_name,
            .tty = tty,
            .command = context.command,
            .detail = rule_detail,
        }),
        .failed => |exec_status| {
            var detail_buf: [64]u8 = undefined;
            common.audit.record(.{
                .kind = "start failed",
                .user = context.user,
                .target = context.target_name,
                .tty = tty,
                .command = context.command,
                .detail = std.mem.print(&detail_buf, "rule {d} exec status {d}", .{ rule.line, exec_status }) catch "exec failed",
            });
        },
        .protocol_failure => common.audit.record(.{
            .kind = "start status pipe failed",
            .user = context.user,
            .target = context.target_name,
            .tty = tty,
            .command = context.command,
        }),
    }
    _ = c.close(fds[0]);
    if (pty) |*device| relayPty(device, terminal.fd, pid);
    const status = waitChild(pid) orelse wait_failed: {
        common.audit.record(.{
            .kind = "wait failed",
            .user = context.user,
            .target = context.target_name,
            .tty = tty,
            .command = context.command,
            .detail = std.mem.span(c.strerror(errnoPtr().*)),
        });
        break :wait_failed 1;
    };
    common.signals.forwardTo(0);
    common.signals.unwatch(watched);
    terminal.restore(context);
    session.deinit();
    return status;
}

test "a pseudo terminal carries bytes in both directions and tracks its size" {
    var pty = Pty.open(c.STDIN_FILENO) orelse return error.SkipZigTest;
    defer pty.close();
    try std.testing.expect(std.mem.startsWith(u8, pty.slaveName(), "/dev/"));

    const slave = std.posix.openat(std.posix.AT.FDCWD, pty.slaveName(), .{ .ACCMODE = .RDWR, .NOCTTY = true }, 0) catch return error.SkipZigTest;
    defer _ = c.close(slave);

    var state = try common.terminalGet(slave);
    state.lflag.ECHO = false;
    state.lflag.ICANON = false;
    try common.terminalSet(slave, .FLUSH, state);

    try writeAllFd(pty.master, "abc");
    var buffer: [16]u8 = undefined;
    const read_in = try std.posix.read(slave, &buffer);
    try std.testing.expect(read_in > 0);
    try std.testing.expectEqualStrings("abc", buffer[0..read_in]);

    try writeAllFd(slave, "xy");
    const read_out = try std.posix.read(pty.master, &buffer);
    try std.testing.expect(read_out > 0);
    try std.testing.expectEqualStrings("xy", buffer[0..read_out]);

    var size: c.struct_winsize = .{ .ws_row = 24, .ws_col = 80, .ws_xpixel = 0, .ws_ypixel = 0 };
    if (c.ioctl(pty.master, c.TIOCSWINSZ, &size) == 0) {
        var seen: c.struct_winsize = undefined;
        try std.testing.expectEqual(@as(c_int, 0), c.ioctl(slave, c.TIOCGWINSZ, &seen));
        try std.testing.expectEqual(@as(c_ushort, 24), seen.ws_row);
        try std.testing.expectEqual(@as(c_ushort, 80), seen.ws_col);
    }
}

test "raw mode disables the local line discipline" {
    var terminal = Terminal{};
    terminal.save(std.testing.io);
    if (!terminal.saved) return error.SkipZigTest;
    defer terminal.restore(&.{ .user = "test", .target_name = "test", .command = &.{} });
    const original = terminal.state;
    try std.testing.expect(terminal.makeRaw());
    const applied = try common.terminalGet(terminal.fd);
    try std.testing.expect(!applied.lflag.ICANON);
    try std.testing.expect(!applied.lflag.ECHO);
    try std.testing.expect(!applied.lflag.ISIG);
    try std.testing.expect(!applied.oflag.OPOST);
    try std.testing.expectEqual(@as(u8, 1), applied.cc[@backingInt(std.posix.V.MIN)]);
    try common.terminalSet(terminal.fd, .FLUSH, original);
}

test "digest verification hashes an opened descriptor and rejects scripts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const path = try allocator.print(".zig-cache/tmp/{s}/command", .{tmp.sub_path});
    defer allocator.free(path);
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);
    const fd = try std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o700);
    defer _ = c.close(fd);
    try writeAllFd(fd, "binary contents");
    const expected = try hashFd(fd);
    const relaxed = DigestPolicy{ .require_root_owner = false };
    try verifyDigestFd(fd, expected, relaxed);
    var wrong = expected;
    wrong[0] ^= 1;
    try std.testing.expectError(error.DigestMismatch, verifyDigestFd(fd, wrong, relaxed));

    // A file the caller can rewrite in place is never trusted, whatever it hashes
    // to: the bytes could change between the digest and the exec. A root-run test
    // owns its own temporary file, so this case only exists for other users.
    if (c.geteuid() != 0) {
        try std.testing.expectError(error.NotOwnedByRoot, verifyDigestFd(fd, expected, .{}));
        try std.testing.expectError(error.NotOwnedByRoot, openDigestCommand(path_z.ptr, expected));
    }

    if (c.ftruncate(fd, 0) != 0 or c.lseek(fd, 0, c.SEEK_SET) == -1) return error.TestUnexpectedResult;
    try writeAllFd(fd, "#!/bin/sh\nexit 0\n");
    const script_digest = try hashFd(fd);
    try std.testing.expectError(error.ScriptUnsupported, verifyDigestFd(fd, script_digest, relaxed));
}

test "a root owned system binary satisfies the digest ownership policy" {
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/usr/bin/env", .{ .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return error.SkipZigTest;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or st.st_uid != 0) return error.SkipZigTest;
    const digest = try hashFd(fd);
    try verifyDigestFd(fd, digest, .{});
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

test "descriptor spans cover everything except the kept descriptors" {
    const two = inheritedSpans(5, 7);
    try std.testing.expectEqual(@as(i64, 3), two[0].?.first);
    try std.testing.expectEqual(@as(i64, 4), two[0].?.last);
    try std.testing.expectEqual(@as(i64, 6), two[1].?.first);
    try std.testing.expectEqual(@as(i64, 6), two[1].?.last);
    try std.testing.expectEqual(@as(i64, 8), two[2].?.first);
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i32)), two[2].?.last);

    const adjacent = inheritedSpans(3, 4);
    try std.testing.expectEqual(@as(i64, 5), adjacent[0].?.first);
    try std.testing.expect(adjacent[1] == null);

    const single = inheritedSpans(9, -1);
    try std.testing.expectEqual(@as(i64, 3), single[0].?.first);
    try std.testing.expectEqual(@as(i64, 8), single[0].?.last);
    try std.testing.expectEqual(@as(i64, 10), single[1].?.first);
    try std.testing.expect(single[2] == null);
}

test "inherited values are filtered more strictly than requested ones" {
    try std.testing.expect(acceptableValue(.inherited, "xterm"));
    try std.testing.expect(!acceptableValue(.inherited, "/tmp/evil"));
    try std.testing.expect(acceptableValue(.requested, "/tmp/dir:%value\nother"));
    try std.testing.expect(!acceptableValue(.requested, &@as([util.max_setenv_value_len + 1]u8, @splat('x'))));
}

test "the command umask defaults to 022 or uses explicit policy exactly" {
    try std.testing.expectEqual(@as(u16, 0o022), effectiveUmask(null));
    try std.testing.expectEqual(@as(u16, 0o002), effectiveUmask(0o002));
    try std.testing.expectEqual(@as(u16, 0o077), effectiveUmask(0o077));
}

test "safeowner accepts a root owned command and refuses a caller owned path" {
    const trusted = openTrustedCommand("/usr/bin/env") catch return error.SkipZigTest;
    if (trusted >= 0) _ = c.close(trusted);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    var cwd_buf: [c.PATH_MAX]u8 = undefined;
    const cwd = if (c.getcwd(&cwd_buf, cwd_buf.len)) |value| std.mem.span(value) else return error.SkipZigTest;
    const path = try allocator.printSentinel("{s}/.zig-cache/tmp/{s}/command", .{ cwd, tmp.sub_path }, 0);
    defer allocator.free(path);
    const fd = try std.posix.openat(std.posix.AT.FDCWD, path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o700);
    _ = c.close(fd);
    // The containing directory belongs to the caller, so the command could be
    // swapped after any check on the file itself. When the test itself runs as
    // root the temporary directory is root-owned, so only the path check applies.
    if (c.geteuid() != 0) {
        try std.testing.expectError(error.DirectoryNotOwnedByRoot, openTrustedCommand(path.ptr));
        try std.testing.expectError(error.DirectoryNotOwnedByRoot, openTrustedDirectory(path.ptr));
    }
    try std.testing.expectError(error.NotAbsolutePath, openTrustedDirectory("bare-name"));
}

test "safeowner and digest are resolved from the rule" {
    var rule = common.Rule{ .rule_type = .permit, .who = @constCast("alice"), .as_user = @constCast("root") };
    try std.testing.expectEqual(@as(c_int, -1), try resolveExecFd(&rule, "/usr/bin/env"));
    rule.safeowner = true;
    const fd = resolveExecFd(&rule, "/usr/bin/env") catch return error.SkipZigTest;
    if (fd >= 0) _ = c.close(fd);
}

test "exec status pipe distinguishes a missing marker, failure, and success" {
    // EOF with no byte at all: the child died before it tried to exec.
    var fds = try pipeCloexec();
    _ = c.close(fds[1]);
    try std.testing.expect(readExecStatus(fds[0]) == .protocol_failure);
    _ = c.close(fds[0]);

    // A status without the marker: setup failed before the exec attempt.
    fds = try pipeCloexec();
    writeExecStatus(fds[1], 127);
    _ = c.close(fds[1]);
    try std.testing.expectEqual(@as(u8, 127), readExecStatus(fds[0]).failed);
    _ = c.close(fds[0]);

    // Marker followed by EOF: exec was reached and the close-on-exec pipe closed.
    fds = try pipeCloexec();
    writeExecStatus(fds[1], 0);
    _ = c.close(fds[1]);
    try std.testing.expect(readExecStatus(fds[0]) == .succeeded);
    _ = c.close(fds[0]);

    // Marker followed by a status: the exec itself failed.
    fds = try pipeCloexec();
    writeExecStatus(fds[1], 0);
    writeExecStatus(fds[1], 126);
    _ = c.close(fds[1]);
    try std.testing.expectEqual(@as(u8, 126), readExecStatus(fds[0]).failed);
    _ = c.close(fds[0]);
}

test "a login shell is renamed with a leading dash" {
    const allocator = std.testing.allocator;
    const absolute = try loginArgv0(allocator, "/bin/zsh");
    defer allocator.free(absolute);
    try std.testing.expectEqualStrings("-zsh", absolute);

    const bare = try loginArgv0(allocator, "sh");
    defer allocator.free(bare);
    try std.testing.expectEqualStrings("-sh", bare);
}

test "wait status preserves exits and signals" {
    try std.testing.expectEqual(@as(c_int, 7), waitStatus(7 << 8));
    try std.testing.expectEqual(@as(c_int, 128 + 15), waitStatus(15));
}

test "setenv is a final overlay over defaults and keepenv using caller snapshot" {
    var rule = common.Rule{ .rule_type = .permit, .who = @constCast("root"), .as_user = @constCast("root") };
    rule.setenv[0] = .{ .name = @constCast("ELEV_TEST_LITERAL"), .action = .literal, .value = @constCast("literal") };
    rule.setenv[1] = .{ .name = @constCast("ELEV_TEST_COPY"), .action = .copy };
    rule.setenv[2] = .{ .name = @constCast("ELEV_TEST_GONE"), .action = .remove };
    rule.setenv[3] = .{ .name = @constCast("ELEV_TEST_FROM"), .action = .copy_from, .value = @constCast("ELEV_TEST_SOURCE") };
    rule.setenv[4] = .{ .name = @constCast("ELEV_TEST_ABSENT"), .action = .copy_from, .value = @constCast("ELEV_TEST_MISSING") };
    rule.setenv_count = 5;

    var values: [common.max_setenv]?[*:0]u8 = @splat(null);
    values[1] = c.strdup("copied");
    values[3] = c.strdup("from-source");
    defer for (&values) |value| if (value) |p| c.free(p);

    const names = [_][*:0]const u8{ "ELEV_TEST_LITERAL", "ELEV_TEST_COPY", "ELEV_TEST_GONE", "ELEV_TEST_FROM", "ELEV_TEST_ABSENT" };
    defer for (names) |name| {
        _ = c.unsetenv(name);
    };
    if (c.setenv("ELEV_TEST_GONE", "present", 1) != 0) return error.TestUnexpectedResult;

    var saved_errno: c_int = 0;
    try std.testing.expect(applySetenv(&rule, &values, &saved_errno));
    try std.testing.expectEqualStrings("literal", std.mem.span(c.getenv("ELEV_TEST_LITERAL").?));
    try std.testing.expectEqualStrings("copied", std.mem.span(c.getenv("ELEV_TEST_COPY").?));
    try std.testing.expect(c.getenv("ELEV_TEST_GONE") == null);
    try std.testing.expectEqualStrings("from-source", std.mem.span(c.getenv("ELEV_TEST_FROM").?));
    try std.testing.expect(c.getenv("ELEV_TEST_ABSENT") == null);
}

test "explicit policy values are broad while automatic values stay strict" {
    try std.testing.expect(acceptableValue(.requested, "/opt/lib:%s\nvalue"));
    try std.testing.expect(!acceptableValue(.inherited, "/opt/lib:%s\nvalue"));
}

test "an unsafe inherited value is dropped as if the variable were unset" {
    const name: [*:0]const u8 = "ELEV_TEST_INHERITED";
    defer _ = c.unsetenv(name);
    if (c.setenv(name, "../../tmp/evil", 1) != 0) return error.TestUnexpectedResult;
    var slot: ?[*:0]u8 = null;
    var saved_errno: c_int = 0;
    try std.testing.expect(saveEnv(name, &slot, .inherited, &saved_errno));
    try std.testing.expect(slot == null);
    try std.testing.expect(saveEnv(name, &slot, .requested, &saved_errno));
    const copied = slot orelse return error.TestUnexpectedResult;
    defer c.free(copied);
    try std.testing.expectEqualStrings("../../tmp/evil", std.mem.span(copied));
}

test "isolation applies when running as another unprivileged account" {
    try std.testing.expect(lowersPrivilege(&.{ .user = "root", .uid = 0, .target_uid = 1000, .target_name = "bob", .command = &.{} }));
    try std.testing.expect(!lowersPrivilege(&.{ .user = "alice", .uid = 1000, .target_uid = 0, .target_name = "root", .command = &.{} }));
    try std.testing.expect(!lowersPrivilege(&.{ .user = "alice", .uid = 1000, .target_uid = 1000, .target_name = "alice", .command = &.{} }));
}
