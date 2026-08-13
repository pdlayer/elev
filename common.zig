const std = @import("std");

pub const c = @cImport({
    @cDefine("_FORTIFY_SOURCE", "0");
    @cInclude("errno.h");
    @cInclude("grp.h");
    @cInclude("pwd.h");
    @cInclude("stdlib.h");
    @cInclude("unistd.h");
});

pub const version = "1.0.0";
pub const config_path = "/etc/elev/conf";
pub const run_path = "/var/run/elev";
pub const safe_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const default_persist_seconds: c_long = 300;
pub const max_argc: usize = 64;
pub const max_env_keep: usize = 64;
pub const max_setenv: usize = 64;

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
    cmd: ?[]u8 = null,
    deny_cmd: ?[]u8 = null,
    args: [max_argc]?[]u8 = [_]?[]u8{null} ** max_argc,
    argc: usize = 0,
    nopass: bool = false,
    nolog: bool = false,
    persist: c_long = 0,
    keepenv: [max_env_keep]?[]u8 = [_]?[]u8{null} ** max_env_keep,
    keepenv_count: usize = 0,
    setenv: [max_setenv]?Setenv = [_]?Setenv{null} ** max_setenv,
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

pub fn uidFromUnsignedLong(value: c_ulong) ?c.uid_t {
    return std.math.cast(c.uid_t, value);
}

/// Owned Zig equivalent of C's `struct context`. `target_user` and `command`
/// borrow the command-line storage; all passwd/group results are copied.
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
    command: []const []const u8,

    pub fn init(allocator: std.mem.Allocator, target_user: []const u8, command: []const []const u8) ContextError!Context {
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
        };
        errdefer allocator.free(result.user);

        const count = c.getgroups(0, null);
        if (count == -1) return error.GroupsLookupFailed;
        if (count > 0) {
            result.groups = try allocator.alloc(c.gid_t, @intCast(count));
            errdefer allocator.free(result.groups);
            result.group_names = try allocator.alloc(?[]u8, @intCast(count));
            errdefer allocator.free(result.group_names);
            @memset(result.group_names, null);
            if (c.getgroups(count, result.groups.ptr) == -1) return error.GroupsLookupFailed;
            for (result.groups, 0..) |gid, index| {
                if (c.getgrgid(gid)) |group|
                    result.group_names[index] = try allocator.dupe(u8, std.mem.span(group.*.gr_name));
            }
        }

        const target_z = try allocator.dupeZ(u8, target_user);
        defer allocator.free(target_z);
        var end: [*c]u8 = null;
        c.__errno_location().* = 0;
        const numeric_uid = c.strtoul(target_z.ptr, &end, 10);
        const pw = if (c.__errno_location().* == 0 and end != null and end[0] == 0)
            if (uidFromUnsignedLong(numeric_uid)) |uid| c.getpwuid(uid) else null
        else
            c.getpwnam(target_z.ptr);
        const target = pw orelse return error.UnknownTargetUser;
        result.target_uid = target.*.pw_uid;
        result.target_gid = target.*.pw_gid;
        result.target_name = try allocator.dupeZ(u8, std.mem.span(target.*.pw_name));
        errdefer allocator.free(result.target_name);
        result.target_home = try allocator.dupe(u8, if (target.*.pw_dir) |p| std.mem.span(p) else "/");
        errdefer allocator.free(result.target_home);
        result.target_shell = try allocator.dupe(u8, if (target.*.pw_shell) |p| std.mem.span(p) else "/bin/sh");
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
    }
};

test "numeric UIDs are checked before conversion to uid_t" {
    try std.testing.expectEqual(@as(c.uid_t, 0), uidFromUnsignedLong(0).?);
    const uid_max = std.math.maxInt(c.uid_t);
    try std.testing.expectEqual(uid_max, uidFromUnsignedLong(@intCast(uid_max)).?);
    if (@bitSizeOf(c_ulong) > @bitSizeOf(c.uid_t))
        try std.testing.expect(uidFromUnsignedLong(@as(c_ulong, @intCast(uid_max)) + 1) == null);
}
