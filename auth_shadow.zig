const std = @import("std");
const build_options = @import("build_options");
const auth = @import("auth.zig");

const c = auth.c;
const Error = auth.Error;

const YescryptLocal = extern struct {
    base: ?*anyopaque = null,
    aligned: ?*anyopaque = null,
    base_size: usize = 0,
    aligned_size: usize = 0,
};

extern "c" fn yescrypt_init_local(local: *YescryptLocal) c_int;
extern "c" fn yescrypt_free_local(local: *YescryptLocal) c_int;
extern "c" fn yescrypt_r(
    shared: ?*const anyopaque,
    local: *YescryptLocal,
    passwd: [*]const u8,
    passwdlen: usize,
    setting: [*:0]const u8,
    key: ?*const anyopaque,
    buf: [*]u8,
    buflen: usize,
) ?[*:0]u8;

pub const Session = struct {
    allocator: std.mem.Allocator,

    pub fn deinit(_: *Session) void {}
};

pub fn envMap(session: *Session) !std.process.Environ.Map {
    return std.process.Environ.Map.init(session.allocator);
}

fn isAccountExpired(sp_expire: c_long, now_sec: c.time_t) bool {
    if (sp_expire <= 0 or now_sec < 0) return false;
    return @divFloor(@as(i64, now_sec), 86400) >= @as(i64, sp_expire);
}

fn isPasswordExpired(sp_lstchg: c_long, sp_max: c_long, sp_inact: c_long, now_sec: c.time_t) bool {
    _ = sp_inact;
    if (sp_lstchg == 0) return true;
    if (sp_lstchg < 0 or sp_max <= 0 or now_sec < 0) return false;
    const today = @divFloor(@as(i64, now_sec), 86400);
    const limit = std.math.add(i64, @as(i64, sp_lstchg), @as(i64, sp_max)) catch return false;
    return today > limit;
}

fn isUsablePasswordHash(hash: []const u8) bool {
    if (hash.len == 0) return false;
    return hash[0] != '!' and hash[0] != '*';
}

fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

fn verifyYescryptHash(password: [:0]const u8, expected_hash: [:0]const u8) bool {
    var local: YescryptLocal = .{};
    if (yescrypt_init_local(&local) != 0) return false;
    defer _ = yescrypt_free_local(&local);
    var out: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &out);
    const computed_raw = yescrypt_r(null, &local, password.ptr, password.len, expected_hash.ptr, null, &out, out.len) orelse return false;
    return constantTimeEql(std.mem.span(computed_raw), expected_hash);
}

fn verifyPasswordHash(password: [:0]const u8, expected_hash: [:0]const u8) bool {
    if (!isUsablePasswordHash(expected_hash)) return false;
    if (build_options.bundled_yescrypt and
        (std.mem.startsWith(u8, expected_hash, "$y$") or std.mem.startsWith(u8, expected_hash, "$7$")))
    {
        return verifyYescryptHash(password, expected_hash);
    }
    var data: c.struct_crypt_data = std.mem.zeroes(c.struct_crypt_data);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&data));
    const computed_raw = c.crypt_r(password.ptr, expected_hash.ptr, &data) orelse return false;
    return constantTimeEql(std.mem.span(computed_raw), expected_hash);
}

const AuthFlow = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    user: [:0]const u8,
    key: [*:0]const u8,
    data: []const u8,
    persist: c_long,
    non_interactive: bool,

    pub fn persistValid(self: *AuthFlow) bool {
        return self.persist != 0 and auth.checkPersist(self.user.ptr, self.key, self.data, self.persist);
    }

    pub fn finish(self: *AuthFlow, skip_authenticate: bool) Error!void {
        const stderr = std.Io.File.stderr();
        defer c.endspent();
        std.c._errno().* = 0;
        const entry = c.getspnam(self.user.ptr) orelse {
            const msg = if (std.c._errno().* == c.EACCES)
                "elev: cannot read /etc/shadow: permission denied\n"
            else
                "elev: no shadow entry for user\n";
            stderr.writeStreamingAll(self.io, msg) catch {};
            return error.AuthenticationFailed;
        };
        const sp_expire = entry.*.sp_expire;
        const sp_lstchg = entry.*.sp_lstchg;
        const sp_max = entry.*.sp_max;
        const sp_inact = entry.*.sp_inact;
        const raw_hash = if (entry.*.sp_pwdp) |p| std.mem.span(p) else "";
        const hash_copy = self.allocator.dupeSentinel(u8, raw_hash, 0) catch return error.OutOfMemory;
        defer {
            std.crypto.secureZero(u8, @volatileCast(hash_copy));
            self.allocator.free(hash_copy);
        }

        const now = c.time(null);
        if (isAccountExpired(sp_expire, now)) {
            stderr.writeStreamingAll(self.io, "elev: account has expired\n") catch {};
            return error.AuthenticationFailed;
        }
        if (!skip_authenticate) {
            if (isPasswordExpired(sp_lstchg, sp_max, sp_inact, now)) {
                stderr.writeStreamingAll(self.io, "elev: password has expired\n") catch {};
                return error.AuthenticationFailed;
            }
            var answer = try auth.promptPassword(self.user, self.non_interactive);
            defer answer.deinit();
            // Taken after the prompt so a terminal left waiting for input does not hold up the user's others.
            var attempt = try auth.AttemptGuard.begin(self.user);
            defer attempt.deinit();
            if (!verifyPasswordHash(answer.bytes, hash_copy)) {
                auth.sleepMs(2000);
                return error.AuthenticationFailed;
            }
            attempt.succeed();
        }
        if (self.persist != 0) try auth.updatePersist(self.user.ptr, self.key, self.data);
    }
};

pub fn authenticate(
    io: std.Io,
    allocator: std.mem.Allocator,
    user: []const u8,
    _: []const u8,
    key: []const u8,
    data: []const u8,
    nopass: bool,
    persist: c_long,
    non_interactive: bool,
) Error!Session {
    const user_z = allocator.dupeSentinel(u8, user, 0) catch return error.OutOfMemory;
    defer allocator.free(user_z);
    const key_z = allocator.dupeSentinel(u8, key, 0) catch return error.OutOfMemory;
    defer allocator.free(key_z);

    var flow = AuthFlow{
        .io = io,
        .allocator = allocator,
        .user = user_z,
        .key = key_z.ptr,
        .data = data,
        .persist = auth.persistenceForRule(nopass, persist),
        .non_interactive = non_interactive,
    };
    if (nopass or flow.persistValid()) {
        try flow.finish(true);
    } else {
        var dir = try auth.RuntimeDir.create();
        defer dir.close();
        var lock_name_buf: [auth.max_name]u8 = undefined;
        const lock_name = try auth.authLockName(user, &lock_name_buf);
        try auth.coordinateAuthentication(io, dir.fd, lock_name, 0, &flow, !non_interactive);
    }
    return .{ .allocator = allocator };
}

test "shadow account expiration checks days since epoch" {
    const day_1000: c.time_t = 1000 * 86400;
    try std.testing.expect(!isAccountExpired(-1, day_1000));
    try std.testing.expect(!isAccountExpired(0, day_1000));
    try std.testing.expect(!isAccountExpired(1001, day_1000));
    try std.testing.expect(isAccountExpired(1000, day_1000));
    try std.testing.expect(isAccountExpired(999, day_1000));
}

test "shadow password expiration enforces forced change and sp_max" {
    const day_1000: c.time_t = 1000 * 86400;
    try std.testing.expect(isPasswordExpired(0, 90, -1, day_1000));
    try std.testing.expect(!isPasswordExpired(-1, 90, -1, day_1000));
    try std.testing.expect(!isPasswordExpired(950, -1, -1, day_1000));
    try std.testing.expect(!isPasswordExpired(950, 0, -1, day_1000));
    try std.testing.expect(!isPasswordExpired(910, 90, -1, day_1000));
    try std.testing.expect(isPasswordExpired(909, 90, -1, day_1000));
}

test "shadow rejects locked and empty password hashes" {
    try std.testing.expect(!isUsablePasswordHash(""));
    try std.testing.expect(!isUsablePasswordHash("!"));
    try std.testing.expect(!isUsablePasswordHash("*"));
    try std.testing.expect(!isUsablePasswordHash("!$6$salt$hash"));
    try std.testing.expect(isUsablePasswordHash("$6$salt$hash"));
}

test "shadow verifies SHA-512 password hashes with crypt_r" {
    var data: c.struct_crypt_data = std.mem.zeroes(c.struct_crypt_data);
    const hash_raw = c.crypt_r("hunter2", "$6$elevtestsalt$", &data) orelse return error.TestUnexpectedResult;
    const hash_z = try std.testing.allocator.dupeSentinel(u8, std.mem.span(hash_raw), 0);
    defer std.testing.allocator.free(hash_z);

    try std.testing.expect(verifyPasswordHash("hunter2", hash_z));
    try std.testing.expect(!verifyPasswordHash("wrong", hash_z));
    try std.testing.expect(!verifyPasswordHash("hunter2", "!locked"));
    try std.testing.expect(!verifyPasswordHash("hunter2", ""));
}

test "shadow verifies yescrypt ($y$) password hashes" {
    if (!build_options.bundled_yescrypt) return;
    var local: YescryptLocal = .{};
    try std.testing.expectEqual(@as(c_int, 0), yescrypt_init_local(&local));
    defer _ = yescrypt_free_local(&local);
    var out: [256]u8 = undefined;
    const hash_raw = yescrypt_r(null, &local, "hunter2", "hunter2".len, "$y$j9T$elevtestsalt$", null, &out, out.len) orelse return error.TestUnexpectedResult;
    const hash_z = try std.testing.allocator.dupeSentinel(u8, std.mem.span(hash_raw), 0);
    defer std.testing.allocator.free(hash_z);

    try std.testing.expect(std.mem.startsWith(u8, hash_z, "$y$"));
    try std.testing.expect(verifyPasswordHash("hunter2", hash_z));
    try std.testing.expect(!verifyPasswordHash("wrong", hash_z));
}
