const std = @import("std");
const common = @import("common.zig");
const pam = @import("pam");

pub const c = @cImport({
    @cDefine("_FORTIFY_SOURCE", "0");
    @cInclude("dirent.h");
    @cInclude("errno.h");
    @cInclude("fcntl.h");
    @cInclude("limits.h");
    @cInclude("stdio.h");
    @cInclude("stdlib.h");
    @cInclude("string.h");
    @cInclude("sys/stat.h");
    @cInclude("termios.h");
    @cInclude("time.h");
    @cInclude("unistd.h");
});

pub const Error = error{ AuthenticationFailed, OutOfMemory, PersistenceFailed };

fn errnoPtr() *c_int {
    return c.__errno_location();
}

fn isMode(st: c.struct_stat, kind: c.mode_t) bool {
    return (st.st_mode & c.S_IFMT) == kind;
}

fn openPromptFd(io: std.Io) c_int {
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch -1;
    if (fd != -1) return fd;
    if (!(std.Io.File.stdin().isTty(io) catch false)) return -1;
    return c.STDIN_FILENO;
}

fn controllingTtyPath(io: std.Io, buf: [*c]u8, len: usize) bool {
    var tty: ?[*:0]u8 = null;
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/tty", .{ .CLOEXEC = true }, 0) catch -1;
    if (fd != -1) {
        tty = c.ttyname(fd);
        _ = c.close(fd);
    } else if (std.Io.File.stdin().isTty(io) catch false) {
        tty = c.ttyname(c.STDIN_FILENO);
    }
    const value = tty orelse return false;
    const n = c.snprintf(buf, len, "%s", value);
    return n >= 0 and @as(usize, @intCast(n)) < len;
}

fn restoreTerminal(fd: c_int, old: *const std.posix.termios, changed: bool) void {
    if (!changed) return;
    std.posix.tcsetattr(fd, .NOW, old.*) catch {};
    _ = c.fputc('\n', c.stderr);
    _ = c.fflush(c.stderr);
}

fn readFail(fd: c_int, stream: ?*c.FILE, line: [*c]u8, old: *const std.posix.termios, changed: bool) ?[*:0]u8 {
    restoreTerminal(fd, old, changed);
    if (stream != null and stream != c.stdin) _ = c.fclose(stream) else if (fd != -1 and fd != c.STDIN_FILENO) _ = c.close(fd);
    c.free(line);
    return null;
}

fn readLine(io: std.Io, echo: bool, prompt: ?[*:0]const u8) ?[*:0]u8 {
    var old: std.posix.termios = undefined;
    var changed = false;
    var line: [*c]u8 = null;
    var cap: usize = 0;
    var stream: ?*c.FILE = null;
    const fd = openPromptFd(io);
    if (fd == -1) return null;
    if (prompt) |p| if (c.fputs(p, c.stderr) == c.EOF) return readFail(fd, stream, line, &old, changed);
    _ = c.fflush(c.stderr);
    if (!echo) {
        old = std.posix.tcgetattr(fd) catch return readFail(fd, stream, line, &old, changed);
        var new = old;
        new.lflag.ECHO = false;
        std.posix.tcsetattr(fd, .FLUSH, new) catch return readFail(fd, stream, line, &old, changed);
        changed = true;
    }
    if (fd == c.STDIN_FILENO) stream = c.stdin else {
        stream = c.fdopen(fd, "r");
        if (stream == null) return readFail(fd, stream, line, &old, changed);
    }
    const count = c.getline(&line, &cap, stream);
    if (count == -1) return readFail(fd, stream, line, &old, changed);
    if (count > 0 and line[@intCast(count - 1)] == '\n') line[@intCast(count - 1)] = 0;
    restoreTerminal(fd, &old, changed);
    if (stream != null and stream != c.stdin) _ = c.fclose(stream);
    return @ptrCast(line);
}

fn passwordPrompt(user: ?[*:0]const u8, prompt: ?[*:0]const u8) ?[*:0]u8 {
    const u = user orelse return if (prompt) |p| c.strdup(p) else null;
    if (u[0] == 0) return if (prompt) |p| c.strdup(p) else null;
    if (prompt) |p| if (c.strcmp(p, "Password: ") != 0 and c.strcmp(p, "Password:") != 0) return c.strdup(p);
    const n = c.snprintf(null, 0, "Password for %s: ", u);
    if (n < 0) return null;
    const result: [*c]u8 = @ptrCast(c.calloc(@intCast(n + 1), 1) orelse return null);
    _ = c.snprintf(result, @intCast(n + 1), "Password for %s: ", u);
    return @ptrCast(result);
}

fn userHash(user: []const u8, out: *[17]u8) [:0]const u8 {
    return std.fmt.bufPrintZ(out, "{x:0>16}", .{hashBytes(user)}) catch unreachable;
}

fn ttyPath(io: std.Io, user: [*:0]const u8, scope: ?[*:0]const u8, out: [*c]u8, len: usize) bool {
    var raw: [c.PATH_MAX]u8 = undefined;
    if (!controllingTtyPath(io, &raw, raw.len)) return false;
    var tty: [*:0]u8 = @ptrCast(&raw);
    if (c.strncmp(tty, "/dev/", 5) == 0) tty += 5;
    var user_hash_buf: [17]u8 = undefined;
    const user_hash = userHash(std.mem.span(user), &user_hash_buf);
    const n = if (scope) |s| if (s[0] != 0)
        c.snprintf(out, len, "%s/%s_%s_%s", common.run_path, user_hash.ptr, tty, s)
    else
        c.snprintf(out, len, "%s/%s_%s", common.run_path, user_hash.ptr, tty) else c.snprintf(out, len, "%s/%s_%s", common.run_path, user_hash.ptr, tty);
    if (n < 0 or @as(usize, @intCast(n)) >= len) return false;
    var i = common.run_path.len + 1;
    while (out[i] != 0) : (i += 1) if (out[i] == '/') {
        out[i] = '_';
    };
    return true;
}

fn validPersistDir() bool {
    var st: c.struct_stat = undefined;
    if (c.lstat(common.run_path, &st) != 0) return errnoPtr().* == c.ENOENT;
    return isMode(st, c.S_IFDIR) and st.st_uid == 0 and (st.st_mode & (c.S_IWGRP | c.S_IWOTH)) == 0;
}

fn validPersistFile(st: *const c.struct_stat) bool {
    return isMode(st.*, c.S_IFREG) and st.st_uid == 0 and (st.st_mode & (c.S_IRWXG | c.S_IRWXO)) == 0;
}

fn openExisting(path: [*:0]const u8, flags: c_int) c_int {
    var before: c.struct_stat = undefined;
    if (c.lstat(path, &before) != 0) return -1;
    if (isMode(before, c.S_IFLNK)) {
        errnoPtr().* = c.ELOOP;
        return -1;
    }
    const fd = c.open(path, flags | c.O_NOFOLLOW);
    if (fd == -1) return -1;
    var after: c.struct_stat = undefined;
    if (c.fstat(fd, &after) != 0 or before.st_dev != after.st_dev or before.st_ino != after.st_ino) {
        _ = c.close(fd);
        return -1;
    }
    return fd;
}

pub fn timeoutValid(limit: c_long, now: c.time_t, modified: c.time_t) bool {
    return limit >= 0 and now != -1 and modified <= now and now - modified <= limit;
}

fn checkPersist(io: std.Io, user: [*:0]const u8, key: [*:0]const u8, data: []const u8, limit: c_long) bool {
    if (!validPersistDir()) return false;
    var path: [c.PATH_MAX]u8 = undefined;
    if (!ttyPath(io, user, key, &path, path.len)) return false;
    var st: c.struct_stat = undefined;
    if (c.lstat(&path, &st) != 0 or !validPersistFile(&st)) return false;
    const fd = openExisting(@ptrCast(&path), c.O_RDONLY | c.O_CLOEXEC);
    if (fd == -1) return false;
    defer _ = c.close(fd);
    if (c.fstat(fd, &st) != 0 or !validPersistFile(&st) or st.st_size < 0 or @as(usize, @intCast(st.st_size)) != data.len) return false;
    var buf: [512]u8 = undefined;
    var offset: usize = 0;
    while (true) {
        const got = std.posix.read(fd, &buf) catch return false;
        if (got == 0) break;
        const n = got;
        if (n > data.len - offset or !std.mem.eql(u8, data[offset..][0..n], buf[0..n])) return false;
        offset += n;
    }
    return offset == data.len and timeoutValid(limit, c.time(null), st.st_mtim.tv_sec);
}

fn updatePersist(io: std.Io, user: [*:0]const u8, key: [*:0]const u8, data: []const u8) Error!void {
    if (!validPersistDir()) return error.PersistenceFailed;
    const old = c.umask(0o077);
    if (c.mkdir(common.run_path, 0o700) != 0) {
        if (errnoPtr().* != c.EEXIST) {
            _ = c.umask(old);
            return error.PersistenceFailed;
        }
    }
    _ = c.umask(old);
    if (!validPersistDir()) return error.PersistenceFailed;
    var path: [c.PATH_MAX]u8 = undefined;
    if (!ttyPath(io, user, key, &path, path.len)) return;
    const private = c.umask(0o077);
    var fd = c.open(&path, c.O_RDWR | c.O_CREAT | c.O_EXCL | c.O_CLOEXEC, @as(c.mode_t, 0o600));
    _ = c.umask(private);
    if (fd == -1 and errnoPtr().* == c.EEXIST) fd = openExisting(@ptrCast(&path), c.O_RDWR | c.O_CLOEXEC);
    if (fd == -1) return error.PersistenceFailed;
    defer _ = c.close(fd);
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0 or !validPersistFile(&st)) return error.PersistenceFailed;
    if (c.lseek(fd, 0, c.SEEK_SET) == -1) return error.PersistenceFailed;
    if (data.len != 0) {
        var written: usize = 0;
        while (written < data.len) {
            const n = c.write(fd, data[written..].ptr, data.len - written);
            if (n < 0) return error.PersistenceFailed;
            written += @intCast(n);
        }
    }
    if (c.ftruncate(fd, @intCast(data.len)) != 0) return error.PersistenceFailed;
}

fn unlinkPath(path: [*:0]const u8) Error!void {
    if (c.unlink(path) != 0) {
        if (errnoPtr().* != c.ENOENT) return error.PersistenceFailed;
    }
}

fn reset(io: std.Io, allocator: std.mem.Allocator, user: []const u8, all: bool) Error!void {
    if (!validPersistDir()) return error.PersistenceFailed;
    const user_z = allocator.dupeZ(u8, user) catch return error.OutOfMemory;
    defer allocator.free(user_z);
    var user_hash_buf: [17]u8 = undefined;
    const user_hash = userHash(user, &user_hash_buf);
    var prefix: [c.PATH_MAX]u8 = undefined;
    var path: [c.PATH_MAX]u8 = undefined;
    var prefix_name: []const u8 = "";
    if (all) {
        _ = c.snprintf(&prefix, prefix.len, "%s/%s_", common.run_path, user_hash.ptr);
        prefix_name = std.mem.sliceTo(&prefix, 0)[common.run_path.len + 1 ..];
    } else if (ttyPath(io, user_z.ptr, null, &prefix, prefix.len)) {
        var n = c.strlen(&prefix);
        if (n + 1 < prefix.len) {
            prefix[n] = '_';
            n += 1;
            prefix[n] = 0;
            prefix_name = std.mem.sliceTo(&prefix, 0)[common.run_path.len + 1 ..];
        }
    }
    if (prefix_name.len != 0) {
        var dir = std.Io.Dir.openDirAbsolute(io, common.run_path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return error.PersistenceFailed,
        };
        if (dir) |*opened| {
            defer opened.close(io);
            var it = opened.iterateAssumeFirstIteration();
            while (it.next(io) catch return error.PersistenceFailed) |entry| {
                if (!std.mem.startsWith(u8, entry.name, prefix_name)) continue;
                if (entry.kind == .sym_link) continue;
                const full = std.fmt.bufPrintZ(&path, "{s}/{s}", .{ common.run_path, entry.name }) catch return error.PersistenceFailed;
                try unlinkPath(full.ptr);
            }
        }
    }
    if (!all and ttyPath(io, user_z.ptr, null, &path, path.len)) try unlinkPath(@ptrCast(&path));
    _ = c.snprintf(&path, path.len, "%s/%s_notty", common.run_path, user_hash.ptr);
    try unlinkPath(@ptrCast(&path));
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
};

const PamClient = pam.Pam(AppState);

fn conversation(_: std.mem.Allocator, messages: pam.Messages, app: *AppState) anyerror!void {
    var it = messages.iter();
    while (try it.next()) |message| switch (message) {
        .prompt_echo_off => |prompt| {
            var prompt_buf: [4096]u8 = undefined;
            const text = if (std.mem.eql(u8, prompt.message, "Password: ") or std.mem.eql(u8, prompt.message, "Password:"))
                try std.fmt.bufPrintZ(&prompt_buf, "Password for {s}: ", .{app.user})
            else
                try std.fmt.bufPrintZ(&prompt_buf, "{s}", .{prompt.message});
            const answer = readLine(app.io, false, text.ptr) orelse return error.Abort;
            defer c.free(answer);
            try prompt.respond(std.mem.span(answer));
        },
        .prompt_echo_on => |prompt| {
            const prompt_z = try std.heap.c_allocator.dupeZ(u8, prompt.message);
            defer std.heap.c_allocator.free(prompt_z);
            const answer = readLine(app.io, true, prompt_z.ptr) orelse return error.Abort;
            defer c.free(answer);
            try prompt.respond(std.mem.span(answer));
        },
        .error_msg => |text| {
            _ = c.fprintf(c.stderr, "%.*s\n", @as(c_int, @intCast(text.len)), text.ptr);
            _ = c.fflush(c.stderr);
        },
        .text_info => |text| {
            _ = c.fprintf(c.stdout, "%.*s\n", @as(c_int, @intCast(text.len)), text.ptr);
            _ = c.fflush(c.stdout);
        },
    };
}

pub const Session = struct {
    allocator: std.mem.Allocator,
    app: *AppState,
    state: *PamClient.ConvState,
    client: PamClient,

    pub fn deinit(self: *Session) void {
        self.client.deinit();
        self.allocator.free(self.app.user);
        self.allocator.destroy(self.state);
        self.allocator.destroy(self.app);
    }
};

pub fn pamEnvMap(session: *Session) !std.process.Environ.Map {
    return session.client.createEnvListMap();
}

pub fn authenticate(io: std.Io, allocator: std.mem.Allocator, user: []const u8, key: []const u8, data: []const u8, nopass: bool, persist: c_long) Error!Session {
    const user_z = allocator.dupeZ(u8, user) catch return error.OutOfMemory;
    errdefer allocator.free(user_z);
    const key_z = allocator.dupeZ(u8, key) catch return error.OutOfMemory;
    defer allocator.free(key_z);
    const app = allocator.create(AppState) catch return error.OutOfMemory;
    errdefer allocator.destroy(app);
    app.* = .{ .io = io, .user = user_z };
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
    const skip = nopass or (persist != 0 and checkPersist(io, user_z.ptr, key_z.ptr, data, persist));
    if (!skip) client.authenticate(.{}) catch return error.AuthenticationFailed;
    client.accountMgmt(.{}) catch return error.AuthenticationFailed;
    client.setCred(.{ .action = .establish }) catch return error.AuthenticationFailed;
    client.openSession(.{}) catch return error.AuthenticationFailed;
    if (persist != 0) try updatePersist(io, user_z.ptr, key_z.ptr, data);
    return .{ .allocator = allocator, .app = app, .state = state, .client = client };
}

fn field(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: ?[]const u8) !void {
    const bytes = value orelse "";
    var len_buf: [32]u8 = undefined;
    const prefix = try std.fmt.bufPrint(&len_buf, "{d}:", .{bytes.len});
    try out.appendSlice(allocator, prefix);
    try out.appendSlice(allocator, bytes);
    try out.append(allocator, '\n');
}

pub fn serializeCacheScope(allocator: std.mem.Allocator, context: *const common.Context, rule: *const common.Rule) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try field(&out, allocator, context.target_name);
    try field(&out, allocator, rule.who);
    try field(&out, allocator, rule.as_user);
    try field(&out, allocator, rule.cmd);
    try field(&out, allocator, rule.deny_cmd);
    for (rule.args[0..rule.argc]) |arg| try field(&out, allocator, arg);
    try field(&out, allocator, null);
    for (context.command) |arg| try field(&out, allocator, arg);
    return out.toOwnedSlice(allocator);
}

pub fn hashBytes(bytes: []const u8) c_ulong {
    var hash: c_ulong = 1469598103934665603;
    for (bytes) |byte| {
        hash ^= byte;
        hash *%= 1099511628211;
    }
    hash ^= 0xff;
    hash *%= 1099511628211;
    return hash;
}

pub fn buildCacheScope(bytes: []const u8, out: *[32]u8) []const u8 {
    return std.fmt.bufPrint(out, "{x:0>16}", .{hashBytes(bytes)}) catch unreachable;
}

test "persistence scope serialization matches C field order and format" {
    var rule = common.Rule{ .rule_type = .permit, .who = @constCast("alice"), .as_user = @constCast("root"), .cmd = @constCast("/bin/id") };
    rule.args[0] = @constCast("-u");
    rule.argc = 1;
    const context = common.Context{ .user = "alice", .target_name = "root", .command = &.{ "/bin/id", "-u" } };
    const got = try serializeCacheScope(std.testing.allocator, &context, &rule);
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings("4:root\n5:alice\n4:root\n7:/bin/id\n0:\n2:-u\n0:\n7:/bin/id\n2:-u\n", got);
}

test "persistence username hash is fixed-width lowercase hex" {
    var out: [17]u8 = undefined;
    const got = userHash("alice", &out);
    var expected_buf: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&expected_buf, "{x:0>16}", .{hashBytes("alice")});
    try std.testing.expectEqual(@as(usize, 16), got.len);
    try std.testing.expectEqualStrings(expected, got);
}

test "persistence hash matches direct C algorithm transcription" {
    var expected: c_ulong = 1469598103934665603;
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
