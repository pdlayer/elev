const std = @import("std");
const common = @import("common.zig");
const pam = @import("pam");

pub const c = @import("elev_c");

pub const Error = error{ AuthenticationFailed, AuthenticationCoordinationFailed, PasswordRequired, TerminalRequired, NoTerminal, OutOfMemory, PersistenceFailed };

fn errnoPtr() *c_int {
    return std.c._errno();
}

fn isMode(st: c.struct_stat, kind: c.mode_t) bool {
    return (st.st_mode & c.S_IFMT) == kind;
}

/// Prompts are read from and written to the controlling terminal only. stdin is
/// not a fallback: it may be a terminal of another session, and the
/// authentication lock is keyed to the controlling terminal anyway.
fn openPromptFd() c_int {
    return std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch -1;
}

fn hasPromptTerminal() bool {
    const fd = openPromptFd();
    if (fd == -1) return false;
    _ = c.close(fd);
    return true;
}

fn writeFdAll(fd: c_int, bytes: []const u8) bool {
    var written: usize = 0;
    while (written < bytes.len) {
        const n = c.write(fd, bytes[written..].ptr, bytes.len - written);
        if (n < 0) {
            if (errnoPtr().* == c.EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        written += @intCast(n);
    }
    return true;
}

/// The controlling terminal, as a path for PAM. When elev has none, nothing is
/// reported: stdin may be a terminal belonging to another session, and letting
/// the caller choose the value would let them forge the PAM and audit identity.
fn controllingTtyPath(io: std.Io, buf: [*c]u8, len: usize) bool {
    _ = io;
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch return false;
    defer _ = c.close(fd);
    const value = c.ttyname(fd) orelse return false;
    const name = std.mem.span(value);
    if (name.len >= len) return false;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    return true;
}

fn restoreTerminal(fd: c_int, old: *const std.posix.termios, changed: bool) void {
    if (!changed) return;
    common.terminalSet(fd, .NOW, old.*) catch {};
    _ = writeFdAll(fd, "\n");
}

fn wipeAllocation(allocation: []u8) void {
    std.crypto.secureZero(u8, @volatileCast(allocation));
}

const OwnedLine = struct {
    allocation: []u8,
    bytes: []u8,

    fn deinit(self: *OwnedLine) void {
        wipeAllocation(self.allocation);
        std.heap.c_allocator.free(self.allocation);
        self.* = undefined;
    }
};

/// The prompt reads from the caller's own terminal, so an unbounded line would
/// let them grow a root-owned buffer at will.
const max_password: usize = 1024;

const ReadOutcome = union(enum) { line: usize, interrupted, failed };

fn readPasswordLine(fd: c_int, buf: []u8) ReadOutcome {
    var len: usize = 0;
    while (true) {
        var ch: u8 = 0;
        const n = c.read(fd, &ch, 1);
        if (n < 0) {
            if (errnoPtr().* == c.EINTR) return .interrupted;
            return .failed;
        }
        if (n == 0) return if (len == 0) .failed else .{ .line = len };
        if (ch == '\n') return .{ .line = len };
        if (len == buf.len) return .failed;
        buf[len] = ch;
        len += 1;
    }
}

/// A signal must not terminate elev while echo is off, or the caller is left with
/// a terminal that shows nothing they type: signals are recorded, the terminal is
/// restored, and only then is the signal re-raised. A stop signal re-prompts once
/// the process resumes.
fn readLine(echo: bool, prompt: ?[*:0]const u8) ?OwnedLine {
    const fd = openPromptFd();
    if (fd == -1) return null;
    defer _ = c.close(fd);
    const storage = std.heap.c_allocator.alloc(u8, max_password + 1) catch return null;
    @memset(storage, 0);
    var line = OwnedLine{ .allocation = storage, .bytes = storage[0..0] };

    common.signals.watch(&common.signals.on_prompt);
    defer common.signals.unwatch(&common.signals.on_prompt);
    while (true) {
        var old: std.posix.termios = undefined;
        var changed = false;
        if (!echo) {
            old = common.terminalGet(fd) catch {
                line.deinit();
                return null;
            };
            var new = old;
            new.lflag.ECHO = false;
            common.terminalSet(fd, .FLUSH, new) catch {
                line.deinit();
                return null;
            };
            changed = true;
        }
        // The prompt goes to the terminal the answer is read from, so it is
        // visible even when stderr is redirected.
        if (prompt) |p| {
            if (!writeFdAll(fd, std.mem.span(p))) {
                restoreTerminal(fd, &old, changed);
                line.deinit();
                return null;
            }
        }

        const outcome = readPasswordLine(fd, storage[0..max_password]);
        restoreTerminal(fd, &old, changed);
        switch (outcome) {
            .line => |len| {
                line.bytes = storage[0..len];
                return line;
            },
            .failed => {
                line.deinit();
                return null;
            },
            .interrupted => {
                const signo = common.signals.taken() orelse continue;
                if (common.signals.isStop(signo)) {
                    common.signals.reraise(signo);
                    common.signals.watch(&common.signals.on_prompt);
                    continue;
                }
                line.deinit();
                common.signals.unwatch(&common.signals.on_prompt);
                common.signals.reraise(signo);
                return null;
            },
        }
    }
}

/// Written by hand so the buffer is provably large enough and there is no error
/// path to dismiss.
fn hexHash(value: u64, out: *[17]u8) [:0]const u8 {
    const digits = "0123456789abcdef";
    var i: usize = 0;
    while (i < 16) : (i += 1) {
        const shift: u6 = @intCast((15 - i) * 4);
        out[i] = digits[@as(usize, @intCast((value >> shift) & 0xf))];
    }
    out[16] = 0;
    return out[0..16 :0];
}

fn userHash(user: []const u8, out: *[17]u8) [:0]const u8 {
    return hexHash(hashBytes(user), out);
}

const max_name: usize = 256;

/// On Linux the session leader's start time distinguishes a live session from a
/// later one that happens to reuse the same PID as its session id. Elsewhere the
/// field is simply zero.
fn sessionStartTime(sid: c.pid_t) u64 {
    if (@import("builtin").target.os.tag != .linux) return 0;
    var path_buf: [64]u8 = undefined;
    const path = std.mem.printSentinel(&path_buf, "/proc/{d}/stat", .{sid}, 0) catch return 0;
    const fd = std.posix.openat(std.posix.AT.FDCWD, path, .{ .CLOEXEC = true }, 0) catch return 0;
    defer _ = c.close(fd);
    var buf: [512]u8 = undefined;
    const count = c.read(fd, &buf, buf.len);
    if (count <= 0) return 0;
    const text = buf[0..@intCast(count)];
    // The command name is parenthesized and may itself contain spaces or
    // parentheses, so field counting starts after the last ')'.
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return 0;
    var it = std.mem.tokenizeAny(u8, text[close + 1 ..], " \t\n");
    var column: usize = 3;
    while (it.next()) |value| {
        if (column == 22) return std.fmt.parseInt(u64, value, 10) catch 0;
        column += 1;
    }
    return 0;
}

/// Cache entries require an actual controlling terminal and are scoped to its
/// session and device, so stdin alone (which may name another session's
/// terminal) can never select or create one. The session start time keeps a
/// recycled session id from matching an old entry.
fn persistName(io: std.Io, user: [*:0]const u8, scope: ?[*:0]const u8, out: *[max_name]u8) ?[:0]const u8 {
    _ = io;
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch return null;
    defer _ = c.close(fd);
    const session = c.tcgetsid(fd);
    if (session <= 0 or session != c.getsid(0)) return null;
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or !isMode(st, c.S_IFCHR)) return null;
    const started = sessionStartTime(session);
    var user_hash_buf: [17]u8 = undefined;
    const user_hash = userHash(std.mem.span(user), &user_hash_buf);
    const device = deviceKey(st.st_rdev);
    const scoped: ?[]const u8 = if (scope) |s| if (s[0] != 0) std.mem.span(s) else null else null;
    return if (scoped) |s|
        std.mem.printSentinel(out, "{s}_session-{d}-{x}_dev-{x}_{s}", .{ user_hash, session, started, device, s }, 0) catch null
    else
        std.mem.printSentinel(out, "{s}_session-{d}-{x}_dev-{x}", .{ user_hash, session, started, device }, 0) catch null;
}

fn validPersistFile(st: *const c.struct_stat) bool {
    return isMode(st.*, c.S_IFREG) and st.st_uid == 0 and (st.st_mode & (c.S_IRWXG | c.S_IRWXO)) == 0;
}

fn validRuntimeDirFd(fd: c_int) bool {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return false;
    return isMode(st, c.S_IFDIR) and st.st_uid == 0 and (st.st_mode & (c.S_IWGRP | c.S_IWOTH)) == 0;
}

/// Opened once and validated through its descriptor; every timestamp and lock
/// file is then reached with *at() calls relative to it, so nothing is resolved by
/// name twice.
const RuntimeDir = struct {
    fd: c_int,

    fn open() ?RuntimeDir {
        const fd = std.posix.openat(std.posix.AT.FDCWD, common.run_path, .{ .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return null;
        if (!validRuntimeDirFd(fd)) {
            _ = c.close(fd);
            return null;
        }
        return .{ .fd = fd };
    }

    fn create() Error!RuntimeDir {
        if (open()) |dir| return dir;
        const old = c.umask(0o077);
        const made = c.mkdir(common.run_path, 0o700);
        _ = c.umask(old);
        if (made != 0 and errnoPtr().* != c.EEXIST) return error.PersistenceFailed;
        return open() orelse error.PersistenceFailed;
    }

    fn close(self: *RuntimeDir) void {
        if (self.fd != -1) _ = c.close(self.fd);
        self.fd = -1;
    }
};

/// The device number of the controlling terminal. stdin is deliberately not a
/// fallback: it can name a terminal from another session, which would both key
/// the authentication lock to a caller-chosen device and make the cache scope
/// forgeable.
fn controllingTtyDevice(io: std.Io) ?c.dev_t {
    _ = io;
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch return null;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or !isMode(st, c.S_IFCHR)) return null;
    return st.st_rdev;
}

/// The device number already identifies the terminal; splitting it into major and
/// minor needs a Linux-only header.
fn deviceKey(device: c.dev_t) u64 {
    return @as(@Int(.unsigned, @bitSizeOf(c.dev_t)), @bitCast(device));
}

/// Without a controlling terminal the lock falls back to one per invoking user,
/// so PAM modules that need no prompt still work and a module that does prompt
/// fails with a clear "terminal required" error instead of a lock failure.
fn authLockName(io: std.Io, user: []const u8, out: *[max_name]u8) Error![:0]const u8 {
    var user_hash_buf: [17]u8 = undefined;
    const user_hash = userHash(user, &user_hash_buf);
    const device = controllingTtyDevice(io) orelse
        return std.mem.printSentinel(out, "auth_{s}_notty", .{user_hash}, 0) catch return error.AuthenticationCoordinationFailed;
    return std.mem.printSentinel(out, "auth_{s}_{x}", .{
        user_hash,
        deviceKey(device),
    }, 0) catch return error.AuthenticationCoordinationFailed;
}

const AuthLock = struct {
    fd: c_int,

    fn openIn(dir_fd: c_int, name: []const u8, expected_uid: c.uid_t) Error!AuthLock {
        const old = c.umask(0o077);
        const opened = std.posix.openat(dir_fd, name, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600);
        _ = c.umask(old);
        const fd = opened catch return error.AuthenticationCoordinationFailed;
        errdefer _ = c.close(fd);
        var st: c.struct_stat = undefined;
        if (c.fstat(fd, &st) != 0 or !isMode(st, c.S_IFREG) or st.st_uid != expected_uid or
            (st.st_mode & (c.S_IRWXG | c.S_IRWXO)) != 0)
            return error.AuthenticationCoordinationFailed;
        return .{ .fd = fd };
    }

    fn acquire(self: *AuthLock) Error!void {
        while (c.flock(self.fd, c.LOCK_EX) != 0) {
            if (errnoPtr().* != c.EINTR) return error.AuthenticationCoordinationFailed;
        }
    }

    fn tryAcquire(self: *AuthLock) Error!bool {
        while (c.flock(self.fd, c.LOCK_EX | c.LOCK_NB) != 0) {
            if (errnoPtr().* == c.EINTR) continue;
            if (errnoPtr().* == c.EWOULDBLOCK or errnoPtr().* == c.EAGAIN) return false;
            return error.AuthenticationCoordinationFailed;
        }
        return true;
    }

    fn deinit(self: *AuthLock) void {
        // close(2) drops flock locks even after an error or process termination.
        _ = c.close(self.fd);
        self.fd = -1;
    }
};

/// The lock is held only while PAM talks to the caller, but a stuck prompt would
/// otherwise block every later invocation on that terminal for as long as it
/// lives.
const auth_lock_wait_ms: u64 = 60_000;
const auth_lock_poll_ms: u64 = 100;

fn sleepMs(ms: u64) void {
    var request: c.struct_timespec = .{
        .tv_sec = @intCast(ms / 1000),
        .tv_nsec = @intCast((ms % 1000) * 1_000_000),
    };
    while (c.nanosleep(&request, &request) != 0 and errnoPtr().* == c.EINTR) {}
}

/// Acquire the lock within a bounded budget instead of blocking indefinitely.
fn acquireBounded(lock: *AuthLock, budget_ms: u64) Error!void {
    var waited: u64 = 0;
    while (true) {
        if (try lock.tryAcquire()) return;
        if (waited >= budget_ms) return error.AuthenticationCoordinationFailed;
        sleepMs(auth_lock_poll_ms);
        waited += auth_lock_poll_ms;
    }
}

fn acquireWithNotice(io: std.Io, lock: *AuthLock) Error!void {
    if (try lock.tryAcquire()) return;
    // A silent wait is indistinguishable from a hang.
    std.Io.File.stderr().writeStreamingAll(io, "elev: waiting for another authentication on this terminal\n") catch {};
    return acquireBounded(lock, auth_lock_wait_ms);
}

fn coordinateAuthentication(io: std.Io, dir_fd: c_int, name: []const u8, expected_uid: c.uid_t, flow: anytype, wait: bool) Error!void {
    var lock = try AuthLock.openIn(dir_fd, name, expected_uid);
    defer lock.deinit();
    if (wait) {
        try acquireWithNotice(io, &lock);
    } else if (!try lock.tryAcquire()) {
        // Another conversation owns this terminal and waiting is not allowed.
        return error.PasswordRequired;
    }
    try flow.finish(flow.persistValid());
}

pub fn timeoutValid(limit: c_long, now: c.time_t, modified: c.time_t) bool {
    return limit >= 0 and now != -1 and modified <= now and now - modified <= limit;
}

fn checkPersist(io: std.Io, user: [*:0]const u8, key: [*:0]const u8, data: []const u8, limit: c_long) bool {
    var dir = RuntimeDir.open() orelse return false;
    defer dir.close();
    var name_buf: [max_name]u8 = undefined;
    const name = persistName(io, user, key, &name_buf) orelse return false;
    const fd = std.posix.openat(dir.fd, name, .{ .CLOEXEC = true, .NOFOLLOW = true }, 0) catch return false;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or !validPersistFile(&st)) return false;
    if (st.st_size < 0 or @as(usize, @intCast(st.st_size)) != data.len) return false;
    var buf: [512]u8 = undefined;
    var offset: usize = 0;
    while (true) {
        const got = std.posix.read(fd, &buf) catch return false;
        if (got == 0) break;
        if (got > data.len - offset or !std.mem.eql(u8, data[offset..][0..got], buf[0..got])) return false;
        offset += got;
    }
    return offset == data.len and timeoutValid(limit, c.time(null), modifiedSeconds(&st));
}

/// Linux and the BSDs name the timespec field differently.
fn modifiedSeconds(st: *const c.struct_stat) c.time_t {
    if (@hasField(c.struct_stat, "st_mtim")) return st.st_mtim.tv_sec;
    if (@hasField(c.struct_stat, "st_mtimespec")) return st.st_mtimespec.tv_sec;
    return st.st_mtime;
}

fn openTimestamp(dir_fd: c_int, name: []const u8) !c_int {
    if (std.posix.openat(dir_fd, name, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600)) |fd| {
        return fd;
    } else |err| {
        if (err != error.PathAlreadyExists) return err;
    }
    return std.posix.openat(dir_fd, name, .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true }, 0);
}

fn updatePersist(io: std.Io, user: [*:0]const u8, key: [*:0]const u8, data: []const u8) Error!void {
    var dir = try RuntimeDir.create();
    defer dir.close();
    var name_buf: [max_name]u8 = undefined;
    const name = persistName(io, user, key, &name_buf) orelse return;
    const private = c.umask(0o077);
    const opened = openTimestamp(dir.fd, name);
    _ = c.umask(private);
    const fd = opened catch return error.PersistenceFailed;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or !validPersistFile(&st)) return error.PersistenceFailed;
    // A partial file fails the length and content check on the next visit, so an
    // interrupted update only costs a re-authentication.
    if (c.ftruncate(fd, 0) != 0) return error.PersistenceFailed;
    if (c.lseek(fd, 0, c.SEEK_SET) == -1) return error.PersistenceFailed;
    var written: usize = 0;
    while (written < data.len) {
        const n = c.write(fd, data[written..].ptr, data.len - written);
        if (n <= 0) return error.PersistenceFailed;
        written += @intCast(n);
    }
}

fn unlinkEntry(dir_fd: c_int, name: [*:0]const u8) Error!void {
    if (c.unlinkat(dir_fd, name, 0) != 0 and errnoPtr().* != c.ENOENT) return error.PersistenceFailed;
}

fn unlinkMatching(dir_fd: c_int, prefix: []const u8) Error!void {
    // fdopendir takes ownership of the descriptor it is handed.
    const iter_fd = c.dup(dir_fd);
    if (iter_fd == -1) return error.PersistenceFailed;
    _ = c.fcntl(iter_fd, c.F_SETFD, c.FD_CLOEXEC);
    const stream = c.fdopendir(iter_fd) orelse {
        _ = c.close(iter_fd);
        return error.PersistenceFailed;
    };
    defer _ = c.closedir(stream);
    while (c.readdir(stream)) |entry| {
        const name = std.mem.span(@as([*:0]const u8, @ptrCast(&entry.*.d_name)));
        if (!std.mem.startsWith(u8, name, prefix)) continue;
        try unlinkEntry(dir_fd, name.ptr);
    }
}

fn reset(io: std.Io, allocator: std.mem.Allocator, user: []const u8, all: bool) Error!void {
    const user_z = allocator.dupeSentinel(u8, user, 0) catch return error.OutOfMemory;
    defer allocator.free(user_z);
    var user_hash_buf: [17]u8 = undefined;
    const user_hash = userHash(user, &user_hash_buf);
    var dir = RuntimeDir.open() orelse return;
    defer dir.close();

    var prefix_buf: [max_name]u8 = undefined;
    var prefix: []const u8 = "";
    if (all) {
        prefix = std.mem.print(&prefix_buf, "{s}_", .{user_hash}) catch return error.PersistenceFailed;
    } else {
        var name_buf: [max_name]u8 = undefined;
        // Without a controlling terminal there is no way to name the caller's
        // ticket. Silently succeeding here would report a cleared cache while
        // leaving it live, so this is an error instead.
        const name = persistName(io, user_z.ptr, null, &name_buf) orelse return error.NoTerminal;
        prefix = std.mem.print(&prefix_buf, "{s}_", .{name}) catch return error.PersistenceFailed;
        try unlinkEntry(dir.fd, name.ptr);
    }
    if (prefix.len != 0) try unlinkMatching(dir.fd, prefix);
}

pub fn resetPersistence(io: std.Io, allocator: std.mem.Allocator, user: []const u8) Error!void {
    try reset(io, allocator, user, false);
}

pub fn resetAllPersistence(io: std.Io, allocator: std.mem.Allocator, user: []const u8) Error!void {
    try reset(io, allocator, user, true);
}

const AppState = struct {
    io: std.Io,
    user: [:0]u8,
    non_interactive: bool = false,
    /// Set when a prompt was refused, so the failure can be reported precisely.
    refused_prompt: bool = false,
    /// Set when a module wanted to prompt but there is no controlling terminal.
    no_terminal: bool = false,
};

const PamClient = pam.Pam(AppState);

fn conversation(_: std.mem.Allocator, messages: pam.Messages, app: *AppState) anyerror!void {
    var it = messages.iter();
    while (try it.next()) |message| switch (message) {
        .prompt_echo_off => |prompt| {
            if (app.non_interactive) {
                app.refused_prompt = true;
                return error.PromptRefused;
            }
            var prompt_buf: [4096]u8 = undefined;
            const text = if (std.mem.eql(u8, prompt.message, "Password: ") or std.mem.eql(u8, prompt.message, "Password:"))
                try std.mem.printSentinel(&prompt_buf, "Password for {s}: ", .{app.user}, 0)
            else
                try std.mem.printSentinel(&prompt_buf, "{s}", .{prompt.message}, 0);
            if (!hasPromptTerminal()) {
                app.no_terminal = true;
                return error.Abort;
            }
            var answer = readLine(false, text.ptr) orelse return error.Abort;
            defer answer.deinit();
            try prompt.respond(answer.bytes);
        },
        .prompt_echo_on => |prompt| {
            if (app.non_interactive) {
                app.refused_prompt = true;
                return error.PromptRefused;
            }
            if (!hasPromptTerminal()) {
                app.no_terminal = true;
                return error.Abort;
            }
            const prompt_z = try std.heap.c_allocator.dupeSentinel(u8, prompt.message, 0);
            defer std.heap.c_allocator.free(prompt_z);
            var answer = readLine(true, prompt_z.ptr) orelse return error.Abort;
            defer answer.deinit();
            try prompt.respond(answer.bytes);
        },
        .error_msg => |text| {
            std.Io.File.stderr().writeStreamingAll(app.io, text) catch {};
            std.Io.File.stderr().writeStreamingAll(app.io, "\n") catch {};
        },
        .text_info => |text| {
            std.Io.File.stdout().writeStreamingAll(app.io, text) catch {};
            std.Io.File.stdout().writeStreamingAll(app.io, "\n") catch {};
        },
    };
}

pub const Session = struct {
    allocator: std.mem.Allocator,
    app: *AppState,
    state: *PamClient.ConvState,
    client: PamClient,
    closed: bool = false,

    /// Idempotent: execution.run tears the session down once the command is
    /// reaped, while callers keep a defer for their early-exit paths.
    pub fn deinit(self: *Session) void {
        if (self.closed) return;
        self.closed = true;
        self.client.deinit();
        self.allocator.free(self.app.user);
        self.allocator.destroy(self.state);
        self.allocator.destroy(self.app);
    }
};

pub fn pamEnvMap(session: *Session) !std.process.Environ.Map {
    return session.client.createEnvListMap();
}

const AuthFlow = struct {
    io: std.Io,
    client: *PamClient,
    app: *AppState,
    user: [*:0]const u8,
    /// The account the command runs as. Credentials and the session belong to
    /// it, while authentication and account checks are for the invoking user.
    target: [:0]const u8,
    key: [*:0]const u8,
    data: []const u8,
    persist: c_long,

    fn persistValid(self: *AuthFlow) bool {
        return self.persist != 0 and checkPersist(self.io, self.user, self.key, self.data, self.persist);
    }

    /// The credentials were not wrong, they were never asked for.
    fn authFailure(self: *AuthFlow) Error {
        if (self.app.no_terminal) return error.TerminalRequired;
        return if (self.app.refused_prompt) error.PasswordRequired else error.AuthenticationFailed;
    }

    fn finish(self: *AuthFlow, skip_authenticate: bool) Error!void {
        if (!skip_authenticate) self.client.authenticate(.{}) catch return self.authFailure();
        self.client.accountMgmt(.{}) catch return error.AuthenticationFailed;
        self.client.setItem(.{ .user = self.target }) catch return error.AuthenticationFailed;
        self.client.setCred(.{ .action = .establish }) catch return error.AuthenticationFailed;
        self.client.openSession(.{}) catch return error.AuthenticationFailed;
        if (self.persist != 0) try updatePersist(self.io, self.user, self.key, self.data);
    }
};

fn persistenceForRule(nopass: bool, persist: c_long) c_long {
    return if (nopass) 0 else persist;
}

test "nopass rules cannot create or renew authentication cache entries" {
    try std.testing.expectEqual(@as(c_long, 0), persistenceForRule(true, 300));
    try std.testing.expectEqual(@as(c_long, 300), persistenceForRule(false, 300));
    try std.testing.expectEqual(@as(c_long, 0), persistenceForRule(false, 0));
}

pub fn authenticate(
    io: std.Io,
    allocator: std.mem.Allocator,
    user: []const u8,
    target: []const u8,
    key: []const u8,
    data: []const u8,
    nopass: bool,
    persist: c_long,
    non_interactive: bool,
) Error!Session {
    const user_z = allocator.dupeSentinel(u8, user, 0) catch return error.OutOfMemory;
    errdefer allocator.free(user_z);
    const key_z = allocator.dupeSentinel(u8, key, 0) catch return error.OutOfMemory;
    defer allocator.free(key_z);
    const target_z = allocator.dupeSentinel(u8, target, 0) catch return error.OutOfMemory;
    defer allocator.free(target_z);
    const app = allocator.create(AppState) catch return error.OutOfMemory;
    errdefer allocator.destroy(app);
    app.* = .{ .io = io, .user = user_z, .non_interactive = non_interactive };
    const state = allocator.create(PamClient.ConvState) catch return error.OutOfMemory;
    errdefer allocator.destroy(state);
    state.* = .{ .ctx = app, .conv = conversation };
    var client = PamClient.init(allocator, .{ .service_name = "elev", .state = state, .user = user_z }) catch return error.AuthenticationFailed;
    errdefer client.deinit();
    client.setItem(.{ .ruser = user_z }) catch return error.AuthenticationFailed;
    var tty: [c.PATH_MAX]u8 = undefined;
    if (controllingTtyPath(io, &tty, tty.len)) {
        const tty_len = std.mem.indexOfScalar(u8, &tty, 0) orelse return error.AuthenticationFailed;
        const tty_z: [:0]const u8 = tty[0..tty_len :0];
        client.setItem(.{ .tty = tty_z }) catch return error.AuthenticationFailed;
    }
    var flow = AuthFlow{ .io = io, .client = &client, .app = app, .user = user_z.ptr, .target = target_z, .key = key_z.ptr, .data = data, .persist = persistenceForRule(nopass, persist) };
    const skip_initial = nopass or flow.persistValid();
    if (skip_initial) {
        try flow.finish(true);
    } else {
        var dir = try RuntimeDir.create();
        defer dir.close();
        var lock_name_buf: [max_name]u8 = undefined;
        const lock_name = try authLockName(io, user, &lock_name_buf);
        // The lock covers the conversation, session setup and cache publication,
        // and is released before execution.run can fork or exec.
        try coordinateAuthentication(io, dir.fd, lock_name, 0, &flow, !non_interactive);
    }
    return .{ .allocator = allocator, .app = app, .state = state, .client = client };
}

fn field(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: ?[]const u8) !void {
    const bytes = value orelse "";
    var len_buf: [32]u8 = undefined;
    const prefix = try std.mem.print(&len_buf, "{d}:", .{bytes.len});
    try out.appendSlice(allocator, prefix);
    try out.appendSlice(allocator, bytes);
    try out.append(allocator, '\n');
}

/// Like sudo's per-terminal timestamp, the cache is tied to the invoking
/// identity and the target user, not to a particular command or rule. One
/// successful authentication therefore covers every command the user is
/// authorized for under the same target, while a cache obtained for one target
/// user does not silently satisfy a different one.
pub fn serializeCacheScope(allocator: std.mem.Allocator, context: *const common.Context) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try field(&out, allocator, context.user);
    try field(&out, allocator, context.target_name);
    try field(&out, allocator, "identity-v2");
    return out.toOwnedSlice(allocator);
}

/// 64-bit FNV-1a. A fixed width keeps the cache file names identical on 32-bit
/// and 64-bit systems (c_ulong is 32 bits wide on the former).
pub fn hashBytes(bytes: []const u8) u64 {
    var hash: u64 = 1469598103934665603;
    for (bytes) |byte| {
        hash ^= byte;
        hash *%= 1099511628211;
    }
    hash ^= 0xff;
    hash *%= 1099511628211;
    return hash;
}

pub fn buildCacheScope(bytes: []const u8, out: *[17]u8) []const u8 {
    return hexHash(hashBytes(bytes), out);
}

test "secure cleanup wipes the full allocation capacity" {
    var allocation: [32]u8 = @splat(0xa5);
    @memcpy(allocation[0..6], "secret");
    const logical = allocation[0..6];
    try std.testing.expectEqualStrings("secret", logical);
    wipeAllocation(&allocation);
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &allocation);
}

test "persistence scope is identity-based, not command-based" {
    const context = common.Context{ .user = "alice", .target_name = "root", .command = &.{ "/bin/id", "-u" } };
    const got = try serializeCacheScope(std.testing.allocator, &context);
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings("5:alice\n4:root\n11:identity-v2\n", got);

    // The command line and matched rule must not influence the cache key, so a
    // single authentication covers every command the user is authorized for.
    const other_cmd = common.Context{ .user = "alice", .target_name = "root", .command = &.{"/bin/whoami"} };
    const other = try serializeCacheScope(std.testing.allocator, &other_cmd);
    defer std.testing.allocator.free(other);
    try std.testing.expectEqualStrings(got, other);

    const other_user = common.Context{ .user = "bob", .target_name = "root", .command = &.{ "/bin/id", "-u" } };
    const as_other_user = try serializeCacheScope(std.testing.allocator, &other_user);
    defer std.testing.allocator.free(as_other_user);
    try std.testing.expect(!std.mem.eql(u8, got, as_other_user));

    const other_target = common.Context{ .user = "alice", .target_name = "bob", .command = &.{ "/bin/id", "-u" } };
    const as_other_target = try serializeCacheScope(std.testing.allocator, &other_target);
    defer std.testing.allocator.free(as_other_target);
    try std.testing.expect(!std.mem.eql(u8, got, as_other_target));
}

test "persistence username hash is fixed-width lowercase hex" {
    var out: [17]u8 = undefined;
    const got = userHash("alice", &out);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.mem.print(&expected_buf, "{x:0>16}", .{hashBytes("alice")});
    try std.testing.expectEqual(@as(usize, 16), got.len);
    try std.testing.expectEqualStrings(expected, got);
    try std.testing.expectEqual(@as(u8, 0), out[16]);

    // The hand-written formatter must agree with the one it replaced: the value
    // ends up in a filename.
    try std.testing.expectEqualStrings("0000000000000000", hexHash(0, &out));
    try std.testing.expectEqualStrings("ffffffffffffffff", hexHash(std.math.maxInt(u64), &out));
    try std.testing.expectEqualStrings("00000000deadbeef", hexHash(0xdeadbeef, &out));
    try std.testing.expectEqualStrings("123456789abcdef0", hexHash(0x123456789abcdef0, &out));
}

test "persistence hash matches direct C algorithm transcription" {
    var expected: u64 = 1469598103934665603;
    for ("abc") |byte| {
        expected ^= byte;
        expected *%= 1099511628211;
    }
    expected ^= 0xff;
    expected *%= 1099511628211;
    try std.testing.expectEqual(expected, hashBytes("abc"));
}

test "persistence timeout preserves C boundaries" {
    try std.testing.expect(timeoutValid(300, 1000, 700));
    try std.testing.expect(!timeoutValid(299, 1000, 700));
    try std.testing.expect(!timeoutValid(300, 1000, 1001));
    try std.testing.expect(!timeoutValid(-1, 1000, 900));
}

fn testWriteByte(fd: c_int, value: u8) !void {
    while (true) {
        const n = c.write(fd, &value, 1);
        if (n == 1) return;
        if (n < 0 and errnoPtr().* == c.EINTR) continue;
        return error.TestUnexpectedResult;
    }
}

fn testReadByte(fd: c_int) !u8 {
    var value: [1]u8 = undefined;
    const count = std.posix.read(fd, &value) catch return error.TestUnexpectedResult;
    if (count != value.len) return error.TestUnexpectedResult;
    return value[0];
}

fn testWaitSuccess(pid: c.pid_t) !void {
    var status: c_int = 0;
    while (c.waitpid(pid, &status, 0) == -1) {
        if (errnoPtr().* != c.EINTR) return error.TestUnexpectedResult;
    }
    try std.testing.expect(c.WIFEXITED(status));
    try std.testing.expectEqual(@as(c_int, 0), c.WEXITSTATUS(status));
}

const TestLockDir = struct {
    path: [:0]u8,

    fn init(allocator: std.mem.Allocator) !TestLockDir {
        const template = try allocator.dupeSentinel(u8, "/tmp/elev-auth-test-XXXXXX", 0);
        errdefer allocator.free(template);
        if (c.mkdtemp(template.ptr) == null) return error.TestUnexpectedResult;
        return .{ .path = template };
    }

    fn lockPath(self: *const TestLockDir, name: []const u8, out: *[c.PATH_MAX]u8) ![:0]const u8 {
        return std.mem.printSentinel(out, "{s}/{s}", .{ self.path, name }, 0);
    }

    fn openFd(self: *const TestLockDir) !c_int {
        return std.posix.openat(std.posix.AT.FDCWD, self.path, .{ .DIRECTORY = true, .CLOEXEC = true }, 0) catch
            return error.TestUnexpectedResult;
    }

    fn deinit(self: *TestLockDir, allocator: std.mem.Allocator) void {
        var dir = std.Io.Dir.openDirAbsolute(std.testing.io, self.path, .{ .iterate = true }) catch {
            allocator.free(self.path);
            return;
        };
        var it = dir.iterateAssumeFirstIteration();
        var path_buf: [c.PATH_MAX]u8 = undefined;
        while (it.next(std.testing.io) catch null) |entry| {
            const path = std.mem.printSentinel(&path_buf, "{s}/{s}", .{ self.path, entry.name }, 0) catch continue;
            _ = c.unlink(path.ptr);
        }
        dir.close(std.testing.io);
        _ = c.rmdir(self.path.ptr);
        allocator.free(self.path);
    }
};

test "same authentication key excludes a concurrent process" {
    var temp = try TestLockDir.init(std.testing.allocator);
    defer temp.deinit(std.testing.allocator);
    const dir_fd = try temp.openFd();
    defer _ = c.close(dir_fd);
    var start: [2]c_int = undefined;
    var result: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.pipe(&start));
    defer {
        _ = c.close(start[0]);
        _ = c.close(start[1]);
    }
    try std.testing.expectEqual(@as(c_int, 0), c.pipe(&result));
    defer {
        _ = c.close(result[0]);
        _ = c.close(result[1]);
    }

    const pid = c.fork();
    if (pid == -1) return error.TestUnexpectedResult;
    if (pid == 0) {
        _ = c.close(start[1]);
        _ = c.close(result[0]);
        _ = testReadByte(start[0]) catch c._exit(2);
        var contender = AuthLock.openIn(dir_fd, "same", c.getuid()) catch c._exit(3);
        defer contender.deinit();
        const acquired = contender.tryAcquire() catch c._exit(4);
        testWriteByte(result[1], if (acquired) 1 else 0) catch c._exit(5);
        c._exit(0);
    }
    var owner = try AuthLock.openIn(dir_fd, "same", c.getuid());
    defer owner.deinit();
    try owner.acquire();
    try testWriteByte(start[1], 1);
    try std.testing.expectEqual(@as(u8, 0), try testReadByte(result[0]));
    try testWaitSuccess(pid);
}

test "different authentication keys do not block each other" {
    var temp = try TestLockDir.init(std.testing.allocator);
    defer temp.deinit(std.testing.allocator);
    const dir_fd = try temp.openFd();
    defer _ = c.close(dir_fd);
    var owner = try AuthLock.openIn(dir_fd, "tty-a", c.getuid());
    defer owner.deinit();
    try owner.acquire();
    var other = try AuthLock.openIn(dir_fd, "tty-b", c.getuid());
    defer other.deinit();
    try std.testing.expect(try other.tryAcquire());
}

const TestAuthFlow = struct {
    marker: [*:0]const u8,
    result_fd: c_int,
    fail: bool = false,

    fn persistValid(self: *TestAuthFlow) bool {
        return c.access(self.marker, c.F_OK) == 0;
    }

    fn finish(self: *TestAuthFlow, skip: bool) Error!void {
        if (self.fail) return error.AuthenticationFailed;
        testWriteByte(self.result_fd, if (skip) 1 else 0) catch return error.AuthenticationFailed;
    }
};

test "waiting authentication rechecks persistence after acquiring lock" {
    var temp = try TestLockDir.init(std.testing.allocator);
    defer temp.deinit(std.testing.allocator);
    const dir_fd = try temp.openFd();
    defer _ = c.close(dir_fd);
    var marker_buf: [c.PATH_MAX]u8 = undefined;
    const marker_path = try temp.lockPath("persist", &marker_buf);
    var start: [2]c_int = undefined;
    var result: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.pipe(&start));
    defer {
        _ = c.close(start[0]);
        _ = c.close(start[1]);
    }
    try std.testing.expectEqual(@as(c_int, 0), c.pipe(&result));
    defer {
        _ = c.close(result[0]);
        _ = c.close(result[1]);
    }

    const pid = c.fork();
    if (pid == -1) return error.TestUnexpectedResult;
    if (pid == 0) {
        _ = c.close(start[1]);
        _ = c.close(result[0]);
        _ = testReadByte(start[0]) catch c._exit(2);
        var flow = TestAuthFlow{ .marker = marker_path.ptr, .result_fd = result[1] };
        coordinateAuthentication(std.testing.io, dir_fd, "shared", c.getuid(), &flow, true) catch c._exit(3);
        c._exit(0);
    }
    var owner = try AuthLock.openIn(dir_fd, "shared", c.getuid());
    try owner.acquire();
    try testWriteByte(start[1], 1);
    const marker_fd = c.open(marker_path.ptr, c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_CLOEXEC, @as(c.mode_t, 0o600));
    try std.testing.expect(marker_fd != -1);
    _ = c.close(marker_fd);
    owner.deinit();
    try std.testing.expectEqual(@as(u8, 1), try testReadByte(result[0]));
    try testWaitSuccess(pid);
}

test "authentication lock is released on error path" {
    var temp = try TestLockDir.init(std.testing.allocator);
    defer temp.deinit(std.testing.allocator);
    const dir_fd = try temp.openFd();
    defer _ = c.close(dir_fd);
    var marker_buf: [c.PATH_MAX]u8 = undefined;
    const marker_path = try temp.lockPath("absent", &marker_buf);
    var flow = TestAuthFlow{ .marker = marker_path.ptr, .result_fd = -1, .fail = true };
    try std.testing.expectError(error.AuthenticationFailed, coordinateAuthentication(std.testing.io, dir_fd, "error", c.getuid(), &flow, true));
    var next = try AuthLock.openIn(dir_fd, "error", c.getuid());
    defer next.deinit();
    try std.testing.expect(try next.tryAcquire());
}

test "a non-interactive invocation refuses to wait behind another conversation" {
    var temp = try TestLockDir.init(std.testing.allocator);
    defer temp.deinit(std.testing.allocator);
    const dir_fd = try temp.openFd();
    defer _ = c.close(dir_fd);
    var marker_buf: [c.PATH_MAX]u8 = undefined;
    const marker_path = try temp.lockPath("absent", &marker_buf);

    var holder = try AuthLock.openIn(dir_fd, "busy", c.getuid());
    defer holder.deinit();
    try holder.acquire();

    var flow = TestAuthFlow{ .marker = marker_path.ptr, .result_fd = -1 };
    try std.testing.expectError(
        error.PasswordRequired,
        coordinateAuthentication(std.testing.io, dir_fd, "busy", c.getuid(), &flow, false),
    );
}

test "an interactive wait is bounded instead of blocking forever" {
    var temp = try TestLockDir.init(std.testing.allocator);
    defer temp.deinit(std.testing.allocator);
    const dir_fd = try temp.openFd();
    defer _ = c.close(dir_fd);

    var free_lock = try AuthLock.openIn(dir_fd, "free", c.getuid());
    defer free_lock.deinit();
    try acquireBounded(&free_lock, 0);

    var holder = try AuthLock.openIn(dir_fd, "held", c.getuid());
    defer holder.deinit();
    try holder.acquire();
    var waiter = try AuthLock.openIn(dir_fd, "held", c.getuid());
    defer waiter.deinit();
    try std.testing.expectError(error.AuthenticationCoordinationFailed, acquireBounded(&waiter, auth_lock_poll_ms));
}
