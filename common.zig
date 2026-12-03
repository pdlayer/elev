const std = @import("std");

pub const c = @import("elev_c");

// On Linux the kernel termios layout differs from libc's larger structure.
// Call the kernel with Zig's linux.termios layout to avoid libc overwriting it.
pub fn terminalGet(fd: c_int) !std.posix.termios {
    if (@import("builtin").target.os.tag != .linux) return std.posix.tcgetattr(fd);
    while (true) {
        var state: std.posix.termios = undefined;
        switch (std.os.linux.errno(std.os.linux.tcgetattr(fd, &state))) {
            .SUCCESS => return state,
            .INTR => continue,
            else => |err| {
                std.c._errno().* = @intCast(@backingInt(err));
                return error.TerminalGetFailed;
            },
        }
    }
}

pub fn terminalSet(fd: c_int, action: std.posix.TCSA, state: std.posix.termios) !void {
    if (@import("builtin").target.os.tag != .linux) return std.posix.tcsetattr(fd, action, state);
    while (true) {
        switch (std.os.linux.errno(std.os.linux.tcsetattr(fd, action, &state))) {
            .SUCCESS => return,
            .INTR => continue,
            else => |err| {
                std.c._errno().* = @intCast(@backingInt(err));
                return error.TerminalSetFailed;
            },
        }
    }
}

pub const version = "1.0.0";
pub const config_path = "/etc/elev/conf";
pub const run_path = "/var/run/elev";
pub const safe_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const default_persist_seconds: c_long = 300;
pub const max_argc: usize = 64;
pub const max_env_keep: usize = 64;
pub const max_setenv: usize = 64;
pub const max_path: usize = 4096;

/// Compared alongside the textual path so that a symbolic link or another
/// spelling cannot slip past a deny rule.
pub const FileId = struct {
    dev: c.dev_t,
    ino: c.ino_t,

    pub fn eql(self: FileId, other: FileId) bool {
        return self.dev == other.dev and self.ino == other.ino;
    }
};

pub fn fileIdZ(path: [*:0]const u8) ?FileId {
    var st: c.struct_stat = undefined;
    if (c.stat(path, &st) != 0) return null;
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) return null;
    return .{ .dev = st.st_dev, .ino = st.st_ino };
}

pub fn fileId(path: []const u8) ?FileId {
    var buf: [max_path]u8 = undefined;
    if (path.len == 0 or path.len >= buf.len) return null;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return fileIdZ(@ptrCast(&buf));
}

fn isExecutableFileZ(path: [*:0]const u8) bool {
    var st: c.struct_stat = undefined;
    if (c.stat(path, &st) != 0) return false;
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) return false;
    return (st.st_mode & (c.S_IXUSR | c.S_IXGRP | c.S_IXOTH)) != 0;
}

/// Symbolic links are deliberately preserved, so a policy naming a symlinked
/// path keeps working.
pub fn canonicalizeAbsolute(allocator: std.mem.Allocator, path: []const u8) std.mem.Allocator.Error![]u8 {
    var parts = std.ArrayList([]const u8).empty;
    defer parts.deinit(allocator);
    var components = std.mem.tokenizeScalar(u8, path, '/');
    while (components.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (parts.items.len != 0) _ = parts.pop();
            continue;
        }
        try parts.append(allocator, part);
    }
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    for (parts.items) |part| {
        try out.append(allocator, '/');
        try out.appendSlice(allocator, part);
    }
    if (out.items.len == 0) try out.append(allocator, '/');
    return out.toOwnedSlice(allocator);
}

/// Resolved here rather than by the child's exec, so that policy compares the
/// path that actually runs. Unresolvable names are returned unchanged for exec
/// to report.
pub fn resolveCommandPath(allocator: std.mem.Allocator, name: []const u8) std.mem.Allocator.Error![]u8 {
    if (name.len == 0) return allocator.dupe(u8, name);
    if (name[0] == '/') return canonicalizeAbsolute(allocator, name);
    var buf: [max_path]u8 = undefined;
    if (std.mem.indexOfScalar(u8, name, '/') != null) {
        var cwd_buf: [max_path]u8 = undefined;
        const cwd_raw = std.c.getcwd(&cwd_buf, cwd_buf.len) orelse return allocator.dupe(u8, name);
        const cwd = std.mem.span(@as([*:0]u8, @ptrCast(cwd_raw)));
        const joined = std.mem.print(&buf, "{s}/{s}", .{ cwd, name }) catch
            return allocator.dupe(u8, name);
        return canonicalizeAbsolute(allocator, joined);
    }
    var directories = std.mem.tokenizeScalar(u8, safe_path, ':');
    while (directories.next()) |directory| {
        if (directory.len == 0 or directory[0] != '/') continue;
        const candidate = std.mem.printSentinel(&buf, "{s}/{s}", .{ directory, name }, 0) catch continue;
        if (!isExecutableFileZ(candidate.ptr)) continue;
        return canonicalizeAbsolute(allocator, candidate);
    }
    return allocator.dupe(u8, name);
}

pub const RuleType = enum { permit, deny };

pub const SetenvAction = enum { copy, remove, literal, copy_from };

pub const Setenv = struct {
    name: []u8,
    action: SetenvAction,
    value: ?[]u8 = null,
};

pub const Rule = struct {
    rule_type: RuleType,
    who: []u8,
    is_group: bool = false,
    as_user: []u8,
    /// Line the rule was read from, reported in the audit trail.
    line: usize = 0,
    cmd: ?[]u8 = null,
    deny_cmd: ?[]u8 = null,
    /// Only ever used to widen a denial, never a permission.
    cmd_id: ?FileId = null,
    deny_cmd_id: ?FileId = null,
    args: [max_argc]?[]u8 = @splat(null),
    argc: usize = 0,
    trailing: bool = false,
    digest: ?[32]u8 = null,
    safeowner: bool = false,
    pty: bool = false,
    umask: ?u16 = null,
    nopass: bool = false,
    nolog: bool = false,
    persist: c_long = 0,
    keepenv: [max_env_keep]?[]u8 = @splat(null),
    keepenv_count: usize = 0,
    setenv: [max_setenv]?Setenv = @splat(null),
    setenv_count: usize = 0,

    pub fn deinit(self: *Rule, allocator: std.mem.Allocator) void {
        allocator.free(self.who);
        allocator.free(self.as_user);
        if (self.cmd) |value| allocator.free(value);
        if (self.deny_cmd) |value| allocator.free(value);
        for (self.args[0..self.argc]) |value| allocator.free(value.?);
        for (self.keepenv[0..self.keepenv_count]) |value| allocator.free(value.?);
        for (self.setenv[0..self.setenv_count]) |item_opt| {
            const item = item_opt.?;
            allocator.free(item.name);
            if (item.value) |value| allocator.free(value);
        }
    }
};

pub const ContextError = error{ CurrentUserLookupFailed, GroupsLookupFailed, UnknownTargetUser, OutOfMemory };

/// What the caller asked to run: an explicit command line, the target user's
/// shell, or that shell as a login shell.
pub const Mode = enum { command, shell, login };

/// Caller-controlled bytes are escaped and passed as a "%s" argument, so a
/// command line can neither forge a log line nor be read as a format string.
pub const audit = struct {
    /// Syslog records are emitted as a sequence of messages no larger than this.
    const max_message: usize = 2048;
    /// Room reserved at the end of a chunk for the "[part N/M]" marker.
    const part_reserve: usize = 24;
    const chunk_size: usize = max_message - part_reserve;
    /// Upper bound on records per event, so one invocation with a huge argument
    /// vector cannot flood the log. The first parts and the last one are kept.
    const max_parts: usize = 32;

    pub const Priority = enum { info, notice, warning };

    pub const Event = struct {
        priority: Priority = .warning,
        kind: []const u8,
        user: []const u8,
        target: []const u8 = "",
        tty: ?[]const u8 = null,
        command: []const []const u8 = &.{},
        detail: ?[]const u8 = null,
    };

    /// Must run before anything else can reach syslog, or the identity falls back
    /// to a caller-chosen argv[0] and the user facility.
    pub fn open() void {
        c.openlog("elev", c.LOG_PID | c.LOG_NDELAY, c.LOG_AUTHPRIV);
    }

    pub fn close() void {
        c.closelog();
    }

    pub fn record(event: Event) void {
        const allocator = std.heap.c_allocator;
        var storage = std.ArrayList(u8).empty;
        defer storage.deinit(allocator);
        var out = Builder{ .allocator = allocator, .list = &storage };
        out.plain(event.kind);
        out.plain(": user=");
        out.quoted(event.user);
        if (event.target.len != 0) {
            out.plain(" target=");
            out.quoted(event.target);
        }
        if (event.tty) |tty| {
            out.plain(" tty=");
            out.quoted(tty);
        }
        if (event.detail) |detail| {
            out.plain(" detail=");
            out.quoted(detail);
        }
        if (event.command.len != 0) {
            out.plain(" cmd=");
            for (event.command, 0..) |argument, index| {
                if (index != 0) out.byte(' ');
                out.quoted(argument);
            }
        }
        const message = out.finish();
        const priority: c_int = switch (event.priority) {
            .info => c.LOG_INFO,
            .notice => c.LOG_NOTICE,
            .warning => c.LOG_WARNING,
        };
        // A command line can be longer than a single syslog record. Emit it in
        // numbered parts instead of cutting it off: otherwise a short harmless
        // argument could push the interesting ones out of the log entirely.
        if (message.len <= max_message - 1) {
            emitSyslog(priority, message);
            return;
        }
        const parts = (message.len + chunk_size - 1) / chunk_size;
        var index: usize = 0;
        while (index < parts) : (index += 1) {
            if (parts > max_parts and index >= max_parts - 1 and index != parts - 1) {
                if (index == max_parts - 1) {
                    var note: [128]u8 = undefined;
                    const text = std.mem.printSentinel(&note, "[parts {d}-{d} of {d} omitted]", .{ index + 1, parts - 1, parts }, 0) catch continue;
                    c.syslog(priority, "%s", text.ptr);
                }
                continue;
            }
            const start = index * chunk_size;
            const end = @min(start + chunk_size, message.len);
            var line: [max_message]u8 = undefined;
            @memcpy(line[0 .. end - start], message[start..end]);
            const suffix: []const u8 = std.mem.print(line[end - start ..], " [part {d}/{d}]", .{
                index + 1,
                parts,
            }) catch line[end - start .. end - start];
            line[end - start + suffix.len] = 0;
            c.syslog(priority, "%s", &line);
        }
    }

    fn emitSyslog(priority: c_int, bytes: []const u8) void {
        var line: [max_message]u8 = undefined;
        const len = @min(bytes.len, line.len - 1);
        @memcpy(line[0..len], bytes[0..len]);
        line[len] = 0;
        c.syslog(priority, "%s", &line);
    }

    /// Name of the controlling terminal without the "/dev/" prefix. It is only
    /// reported when elev actually has one: stdin may refer to a terminal that
    /// belongs to a different session and can be chosen by the caller.
    pub fn ttyName(buf: []u8) ?[]const u8 {
        const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch return null;
        defer _ = c.close(fd);
        const raw = c.ttyname(fd) orelse return null;
        var name = std.mem.span(raw);
        if (std.mem.startsWith(u8, name, "/dev/")) name = name["/dev/".len..];
        if (name.len == 0 or name.len >= buf.len) return null;
        @memcpy(buf[0..name.len], name);
        return buf[0..name.len];
    }

    const Builder = struct {
        allocator: std.mem.Allocator,
        list: *std.ArrayList(u8),
        failed: bool = false,

        fn append(self: *Builder, bytes: []const u8) void {
            self.list.appendSlice(self.allocator, bytes) catch {
                self.failed = true;
            };
        }

        fn byte(self: *Builder, ch: u8) void {
            self.list.append(self.allocator, ch) catch {
                self.failed = true;
            };
        }

        fn plain(self: *Builder, bytes: []const u8) void {
            self.append(bytes);
        }

        fn quoted(self: *Builder, bytes: []const u8) void {
            self.byte('"');
            for (bytes) |ch| {
                if (ch >= 0x20 and ch < 0x7f and ch != '"' and ch != '\\') {
                    self.byte(ch);
                    continue;
                }
                const digits = "0123456789abcdef";
                self.append(&.{ '\\', 'x', digits[ch >> 4], digits[ch & 0x0f] });
            }
            self.byte('"');
        }

        fn finish(self: *Builder) []const u8 {
            if (self.failed) self.append("... [incomplete: out of memory]");
            return self.list.items;
        }
    };
};

/// The prompt turns echo off and a command may reconfigure the line discipline,
/// so a terminating signal must not kill elev before that is undone. Handlers
/// only record the signal and forward it to the child; the caller decides whether
/// to re-raise it afterwards.
pub const signals = struct {
    pub const Sig = std.posix.SIG;

    pub const on_wait = [_]Sig{ .INT, .QUIT, .TERM, .HUP };
    pub const on_wait_pty = [_]Sig{ .INT, .QUIT, .TERM, .HUP, .WINCH };
    pub const on_prompt = [_]Sig{ .INT, .QUIT, .TERM, .HUP, .TSTP };

    /// Zero is not a valid signal number, so it doubles as "nothing pending".
    var pending = std.atomic.Value(u32).init(0);
    var forward_pid = std.atomic.Value(i32).init(0);

    fn recordSignal(signo: Sig) callconv(.c) void {
        pending.store(@backingInt(signo), .monotonic);
        const pid = forward_pid.load(.monotonic);
        if (pid > 0) _ = std.c.kill(pid, signo);
    }

    fn apply(signo: Sig, handler: ?std.posix.Sigaction.handler_fn) void {
        var action = std.posix.Sigaction{
            .handler = .{ .handler = handler },
            .mask = std.posix.sigemptyset(),
            // No SA_RESTART: a blocked read must fail with EINTR so that the
            // caller reaches its cleanup path.
            .flags = 0,
        };
        std.posix.sigaction(signo, &action, null);
    }

    /// Signals the caller started elev with ignored (for example SIGHUP under
    /// nohup). They stay ignored, so the command inherits that disposition
    /// across exec instead of being killed by a forwarded copy.
    var ignored: u64 = 0;

    fn bit(signo: Sig) u64 {
        return @as(u64, 1) << @intCast(@backingInt(signo) & 63);
    }

    fn isIgnored(signo: Sig) bool {
        var old: std.posix.Sigaction = undefined;
        std.posix.sigaction(signo, null, &old);
        const current = old.handler.handler orelse return false;
        const ign = std.posix.SIG.IGN orelse return false;
        return @intFromPtr(current) == @intFromPtr(ign);
    }

    pub fn watch(list: []const Sig) void {
        pending.store(0, .monotonic);
        for (list) |signo| {
            if ((ignored & bit(signo)) != 0 or isIgnored(signo)) {
                ignored |= bit(signo);
                continue;
            }
            apply(signo, recordSignal);
        }
    }

    pub fn unwatch(list: []const Sig) void {
        for (list) |signo| {
            if ((ignored & bit(signo)) != 0) continue;
            apply(signo, std.posix.SIG.DFL);
        }
    }

    /// Deliver signals that arrive while waiting to the child as well.
    pub fn forwardTo(pid: i32) void {
        forward_pid.store(pid, .monotonic);
    }

    pub fn taken() ?Sig {
        const value = pending.swap(0, .monotonic);
        if (value == 0) return null;
        // Only ever stored from a delivered signal, so the tag is valid.
        return @fromBackingInt(@intCast(value));
    }

    pub fn isStop(signo: Sig) bool {
        return signo == .TSTP or signo == .TTIN or signo == .TTOU;
    }

    /// For a stop signal this suspends the process and returns after it resumes.
    pub fn reraise(signo: Sig) void {
        apply(signo, std.posix.SIG.DFL);
        std.posix.raise(signo) catch {};
    }
};

pub fn uidFromUnsignedLong(value: c_ulong) ?c.uid_t {
    return std.math.cast(c.uid_t, value);
}

fn allDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return false;
    }
    return true;
}

/// A name, a decimal user id, or a decimal user id with a leading '#'. Only a
/// plain digit sequence counts as an id, so no sign, whitespace or empty string
/// is silently read as user 0.
pub fn lookupUserZ(spec: [:0]const u8) ?*c.struct_passwd {
    const explicit_id = spec.len > 1 and spec[0] == '#';
    const numeric: [:0]const u8 = if (explicit_id) spec[1..] else spec;
    if (allDigits(numeric)) {
        const parsed = std.fmt.parseInt(c_ulong, numeric, 10) catch return null;
        const uid = uidFromUnsignedLong(parsed) orelse return null;
        return c.getpwuid(uid);
    }
    // '#' introduces an id and is never part of a name.
    if (explicit_id) return null;
    return c.getpwnam(spec.ptr);
}

/// `target_user` borrows the command-line storage; the command vector, the
/// resolved command path, and all passwd/group results are copied.
pub const Context = struct {
    user: []const u8,
    uid: c.uid_t = 0,
    gid: c.gid_t = 0,
    groups: []c.gid_t = &.{},
    group_names: []?[]u8 = &.{},
    target_user: []const u8 = "root",
    target_uid: c.uid_t = 0,
    target_gid: c.gid_t = 0,
    target_name: [:0]const u8,
    target_home: []const u8 = "/",
    target_shell: []const u8 = "/bin/sh",
    /// Argument vector whose first element is the resolved absolute path.
    command: []const []const u8,
    command_id: ?FileId = null,
    /// The command is the target's shell, entered as a login shell.
    login: bool = false,
    owned_command: []const []const u8 = &.{},
    owned_command_path: []const u8 = &.{},

    pub fn init(allocator: std.mem.Allocator, target_user: []const u8, command: []const []const u8, mode: Mode) ContextError!Context {
        const current = c.getpwuid(c.getuid()) orelse return error.CurrentUserLookupFailed;
        var result = Context{
            .user = try allocator.dupe(u8, std.mem.span(current.*.pw_name)),
            .uid = current.*.pw_uid,
            .target_user = target_user,
            .target_uid = undefined,
            .target_gid = undefined,
            .target_name = undefined,
            .target_home = undefined,
            .target_shell = undefined,
            .command = command,
            .login = mode == .login,
        };
        errdefer allocator.free(result.user);

        const count = c.getgroups(0, null);
        if (count == -1) return error.GroupsLookupFailed;
        const supplied: usize = @intCast(count);
        // getgroups(2) lists supplementary groups only. The effective gid and the
        // passwd primary gid are memberships too, and a group-scoped deny must not
        // slip past just because a session did not materialise them as extras.
        const total = supplied + 2;
        {
            result.groups = try allocator.alloc(c.gid_t, total);
            errdefer allocator.free(result.groups);
            result.group_names = try allocator.alloc(?[]u8, total);
            errdefer allocator.free(result.group_names);
            @memset(result.group_names, null);
            if (supplied != 0 and c.getgroups(count, result.groups.ptr) == -1) return error.GroupsLookupFailed;
            result.groups[supplied] = c.getegid();
            result.groups[supplied + 1] = current.*.pw_gid;
            for (result.groups, 0..) |gid, index| {
                if (c.getgrgid(gid)) |group|
                    result.group_names[index] = try allocator.dupe(u8, std.mem.span(group.*.gr_name));
            }
        }
        errdefer {
            for (result.group_names) |name| if (name) |value| allocator.free(value);
            allocator.free(result.group_names);
            allocator.free(result.groups);
        }

        const target_z = try allocator.dupeSentinel(u8, target_user, 0);
        defer allocator.free(target_z);
        const target = lookupUserZ(target_z) orelse return error.UnknownTargetUser;
        result.target_uid = target.*.pw_uid;
        result.target_gid = target.*.pw_gid;
        result.target_name = try allocator.dupeSentinel(u8, std.mem.span(target.*.pw_name), 0);
        errdefer allocator.free(result.target_name);
        result.target_home = try allocator.dupe(u8, if (target.*.pw_dir) |p| std.mem.span(p) else "/");
        errdefer allocator.free(result.target_home);
        result.target_shell = try allocator.dupe(u8, if (target.*.pw_shell) |p| std.mem.span(p) else "/bin/sh");
        errdefer allocator.free(result.target_shell);

        // A shell invocation carries no command line of its own, so the target's
        // own shell becomes the command that policy sees, logs, and executes.
        const shell = [_][]const u8{if (result.target_shell.len != 0) result.target_shell else "/bin/sh"};
        const requested = if (mode == .command) command else shell[0..];
        if (requested.len != 0) {
            const storage = try allocator.alloc([]const u8, requested.len);
            errdefer allocator.free(storage);
            @memcpy(storage, requested);
            const resolved = try resolveCommandPath(allocator, requested[0]);
            storage[0] = resolved;
            result.owned_command = storage;
            result.owned_command_path = resolved;
            result.command = storage;
            result.command_id = fileId(resolved);
        }
        return result;
    }

    pub fn deinit(self: *Context, allocator: std.mem.Allocator) void {
        allocator.free(self.user);
        allocator.free(self.groups);
        for (self.group_names) |name| if (name) |value| allocator.free(value);
        allocator.free(self.group_names);
        allocator.free(self.target_name);
        allocator.free(self.target_home);
        allocator.free(self.target_shell);
        allocator.free(self.owned_command_path);
        allocator.free(self.owned_command);
    }
};

test "numeric UIDs are checked before conversion to uid_t" {
    try std.testing.expectEqual(@as(c.uid_t, 0), uidFromUnsignedLong(0).?);
    const uid_max = std.math.maxInt(c.uid_t);
    try std.testing.expectEqual(uid_max, uidFromUnsignedLong(@intCast(uid_max)).?);
    if (@bitSizeOf(c_ulong) > @bitSizeOf(c.uid_t))
        try std.testing.expect(uidFromUnsignedLong(@as(c_ulong, @intCast(uid_max)) + 1) == null);
}

test "a user specification accepts a name, an id, and a hash prefixed id" {
    const root_by_name = lookupUserZ("root") orelse return error.SkipZigTest;
    try std.testing.expectEqual(@as(c.uid_t, 0), root_by_name.*.pw_uid);
    const root_by_id = lookupUserZ("0") orelse return error.SkipZigTest;
    try std.testing.expectEqual(@as(c.uid_t, 0), root_by_id.*.pw_uid);
    const root_by_hash = lookupUserZ("#0") orelse return error.SkipZigTest;
    try std.testing.expectEqual(@as(c.uid_t, 0), root_by_hash.*.pw_uid);

    // Nothing but a plain digit sequence may resolve to an id.
    try std.testing.expect(lookupUserZ("") == null);
    try std.testing.expect(lookupUserZ(" 0") == null);
    try std.testing.expect(lookupUserZ("+0") == null);
    try std.testing.expect(lookupUserZ("-0") == null);
    try std.testing.expect(lookupUserZ("#") == null);
    try std.testing.expect(lookupUserZ("#root") == null);
    try std.testing.expect(lookupUserZ("##0") == null);
    try std.testing.expect(lookupUserZ("0x0") == null);
    try std.testing.expect(lookupUserZ("99999999999999999999") == null);
}

test "absolute paths are canonicalized textually" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { input: []const u8, want: []const u8 }{
        .{ .input = "/usr/bin/rm", .want = "/usr/bin/rm" },
        .{ .input = "/usr/bin//rm", .want = "/usr/bin/rm" },
        .{ .input = "/./usr/bin/rm", .want = "/usr/bin/rm" },
        .{ .input = "/usr/bin/../bin/rm", .want = "/usr/bin/rm" },
        .{ .input = "//usr/./local/../bin/rm", .want = "/usr/bin/rm" },
        .{ .input = "/..", .want = "/" },
        .{ .input = "/", .want = "/" },
    };
    for (cases) |case| {
        const got = try canonicalizeAbsolute(allocator, case.input);
        defer allocator.free(got);
        try std.testing.expectEqualStrings(case.want, got);
    }
}

test "bare command names resolve through the secure PATH" {
    const allocator = std.testing.allocator;
    const resolved = try resolveCommandPath(allocator, "sh");
    defer allocator.free(resolved);
    try std.testing.expect(resolved.len != 0);
    try std.testing.expectEqual(@as(u8, '/'), resolved[0]);
    try std.testing.expect(std.mem.endsWith(u8, resolved, "/sh"));

    const missing = try resolveCommandPath(allocator, "elev-no-such-command");
    defer allocator.free(missing);
    try std.testing.expectEqualStrings("elev-no-such-command", missing);
}

test "equivalent spellings of one file share an identity" {
    const direct = fileId("/usr/bin/env") orelse return error.SkipZigTest;
    const spelled = fileId("/usr/bin/../bin/env") orelse return error.SkipZigTest;
    try std.testing.expect(direct.eql(spelled));
    if (fileId("/usr/bin")) |_| return error.TestUnexpectedResult;
}

test "audit messages escape caller controlled bytes" {
    var storage = std.ArrayList(u8).empty;
    defer storage.deinit(std.testing.allocator);
    var out = audit.Builder{ .allocator = std.testing.allocator, .list = &storage };
    out.plain("denied: user=");
    out.quoted("al\nice\"");
    try std.testing.expectEqualStrings("denied: user=\"al\\x0aice\\x22\"", out.finish());
}

test "audit messages keep arguments past the old 2048 byte limit" {
    var storage = std.ArrayList(u8).empty;
    defer storage.deinit(std.testing.allocator);
    var out = audit.Builder{ .allocator = std.testing.allocator, .list = &storage };
    out.plain("started: cmd=");
    var filler: [5000]u8 = undefined;
    @memset(&filler, 'A');
    out.quoted(&filler);
    out.plain(" ");
    out.quoted("--exec=/bin/sh");
    const message = out.finish();
    try std.testing.expect(std.mem.endsWith(u8, message, "\"--exec=/bin/sh\""));
    try std.testing.expect(message.len > 5000);
}

test "watched signals are recorded instead of terminating the process" {
    // A background shell may start the test runner with SIGINT ignored.
    signals.apply(.INT, std.posix.SIG.DFL);
    signals.ignored &= ~signals.bit(.INT);
    signals.watch(&signals.on_prompt);
    defer signals.unwatch(&signals.on_prompt);
    try std.testing.expect(signals.taken() == null);
    try std.posix.raise(.INT);
    const received = signals.taken() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(signals.Sig.INT, received);
    try std.testing.expect(signals.taken() == null);
    try std.testing.expect(signals.isStop(.TSTP));
    try std.testing.expect(!signals.isStop(received));
}

test "a signal the caller ignored stays ignored while watched" {
    const list = [_]signals.Sig{.QUIT};
    signals.apply(.QUIT, std.posix.SIG.IGN);
    defer {
        signals.apply(.QUIT, std.posix.SIG.DFL);
        signals.ignored &= ~signals.bit(.QUIT);
    }
    signals.watch(&list);
    try std.testing.expect(signals.isIgnored(.QUIT));
    signals.unwatch(&list);
    try std.testing.expect(signals.isIgnored(.QUIT));
}
