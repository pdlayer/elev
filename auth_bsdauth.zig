const std = @import("std");
const auth = @import("auth.zig");

const Error = auth.Error;

extern "c" fn auth_userokay(
    name: [*:0]const u8,
    style: ?[*:0]const u8,
    type_: ?[*:0]const u8,
    password: [*:0]const u8,
) c_int;

pub const Session = struct {
    allocator: std.mem.Allocator,

    pub fn deinit(_: *Session) void {}
};

pub fn envMap(session: *Session) !std.process.Environ.Map {
    return std.process.Environ.Map.init(session.allocator);
}

const AuthFlow = struct {
    user: [:0]const u8,
    key: [*:0]const u8,
    data: []const u8,
    persist: c_long,
    non_interactive: bool,

    pub fn persistValid(self: *AuthFlow) bool {
        return self.persist != 0 and auth.checkPersist(self.user.ptr, self.key, self.data, self.persist);
    }

    pub fn finish(self: *AuthFlow, skip_authenticate: bool) Error!void {
        if (!skip_authenticate) {
            var answer = try auth.promptPassword(self.user, self.non_interactive);
            defer answer.deinit();
            if (auth_userokay(self.user.ptr, null, null, answer.bytes.ptr) == 0)
                return error.AuthenticationFailed;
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
