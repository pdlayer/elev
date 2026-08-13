const std = @import("std");
const common = @import("common.zig");
const util = @import("util.zig");

const c = @cImport({
    @cDefine("_FORTIFY_SOURCE", "0");
    @cInclude("errno.h");
    @cInclude("limits.h");
    @cInclude("pwd.h");
    @cInclude("stdlib.h");
    @cInclude("string.h");
    @cInclude("sys/stat.h");
    @cInclude("unistd.h");
});

pub const ParseError = error{
    EmptyRule,
    ExpectedRuleType,
    MissingSubject,
    EmptyGroupName,
    ExpectedAs,
    MissingTargetUser,
    UnknownUser,
    UnexpectedToken,
    MissingCommand,
    MissingDenyCommand,
    DuplicateDenyCommand,
    AbsolutePathRequired,
    UnterminatedToken,
    UnterminatedKeepenv,
    UnterminatedSetenv,
    InvalidDuration,
    InvalidKeepenv,
    InvalidSetenv,
    UnsafeKeepenv,
    UnsafeSetenv,
    DuplicateSetenv,
    TooManyArguments,
    TooManyKeepenv,
    TooManySetenv,
    OutOfMemory,
};

const Diagnostic = struct {
    err: ParseError,
    value: ?[]const u8 = null,
};

fn fail(diag: ?*Diagnostic, err: ParseError, value: ?[]const u8) ParseError {
    if (diag) |d| d.* = .{ .err = err, .value = value };
    return err;
}

const Tokenizer = struct {
    input: []const u8,
    pos: usize = 0,

    fn next(self: *Tokenizer) ParseError!?[]const u8 {
        while (self.pos < self.input.len and std.ascii.isWhitespace(self.input[self.pos])) self.pos += 1;
        if (self.pos == self.input.len) return null;

        const first = self.input[self.pos];
        if (first == '\'' or first == '"') {
            self.pos += 1;
            const start = self.pos;
            while (self.pos < self.input.len and self.input[self.pos] != first) self.pos += 1;
            if (self.pos == self.input.len) return error.UnterminatedToken;
            const token = self.input[start..self.pos];
            self.pos += 1;
            return token;
        }
        if (first == '{') {
            const start = self.pos;
            while (self.pos < self.input.len and self.input[self.pos] != '}') self.pos += 1;
            if (self.pos == self.input.len) return error.UnterminatedToken;
            self.pos += 1;
            return self.input[start..self.pos];
        }

        const start = self.pos;
        while (self.pos < self.input.len and !std.ascii.isWhitespace(self.input[self.pos])) self.pos += 1;
        return self.input[start..self.pos];
    }
};

pub fn parseDuration(value: []const u8) ParseError!i64 {
    if (value.len == 0) return error.InvalidDuration;
    var digits = value;
    var multiplier: i64 = 1;
    const last = value[value.len - 1];
    if (!std.ascii.isDigit(last)) {
        digits = value[0 .. value.len - 1];
        multiplier = switch (last) {
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            else => return error.InvalidDuration,
        };
    }
    if (digits.len == 0) return error.InvalidDuration;
    const number = std.fmt.parseInt(i64, digits, 10) catch return error.InvalidDuration;
    if (number < 0) return error.InvalidDuration;
    return std.math.mul(i64, number, multiplier) catch error.InvalidDuration;
}

fn canonicalizeUser(allocator: std.mem.Allocator, token: []const u8, diag: ?*Diagnostic) ParseError![]u8 {
    if (std.mem.eql(u8, token, "*")) return allocator.dupe(u8, token);
    const token_z = try allocator.dupeZ(u8, token);
    defer allocator.free(token_z);
    var end: [*c]u8 = null;
    c.__errno_location().* = 0;
    const numeric_uid = c.strtoul(token_z.ptr, &end, 10);
    const pw = if (c.__errno_location().* == 0 and end != null and end[0] == 0)
        if (common.uidFromUnsignedLong(numeric_uid)) |uid| c.getpwuid(uid) else null
    else
        c.getpwnam(token_z.ptr);
    const user = pw orelse return fail(diag, error.UnknownUser, token);
    return allocator.dupe(u8, std.mem.span(user.*.pw_name));
}

pub fn parseRuleLine(allocator: std.mem.Allocator, line: []const u8) ParseError!?common.Rule {
    return parseRuleLineDiagnostic(allocator, line, null);
}

fn parseRuleLineDiagnostic(allocator: std.mem.Allocator, line: []const u8, diag: ?*Diagnostic) ParseError!?common.Rule {
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    if (trimmed.len == 0 or trimmed[0] == '#' or std.mem.startsWith(u8, trimmed, "//")) return null;

    var tokens = Tokenizer{ .input = trimmed };
    const first = (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) orelse
        return fail(diag, error.EmptyRule, null);
    const rule_type: common.RuleType = if (std.mem.eql(u8, first, "permit"))
        .permit
    else if (std.mem.eql(u8, first, "deny"))
        .deny
    else
        return fail(diag, error.ExpectedRuleType, null);

    var persist: c_long = 0;
    var nopass = false;
    var nolog = false;
    var keepenv: [common.max_env_keep]?[]u8 = [_]?[]u8{null} ** common.max_env_keep;
    var keepenv_count: usize = 0;
    var setenv: [common.max_setenv]?common.Setenv = [_]?common.Setenv{null} ** common.max_setenv;
    var setenv_count: usize = 0;
    var has_setenv = false;
    var environment_owned_by_rule = false;
    errdefer if (!environment_owned_by_rule) {
        for (keepenv[0..keepenv_count]) |value| allocator.free(value.?);
        for (setenv[0..setenv_count]) |item_opt| {
            const item = item_opt.?;
            allocator.free(item.name);
            if (item.value) |value| allocator.free(value);
        }
    };

    var subject: ?[]const u8 = null;
    while (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) |token| {
        if (std.mem.eql(u8, token, "persist")) {
            persist = common.default_persist_seconds;
        } else if (std.mem.startsWith(u8, token, "persist=")) {
            persist = parseDuration(token[8..]) catch return fail(diag, error.InvalidDuration, token[8..]);
        } else if (std.mem.eql(u8, token, "nopass")) {
            nopass = true;
        } else if (std.mem.eql(u8, token, "nolog")) {
            nolog = true;
        } else if (std.mem.eql(u8, token, "keepenv")) {
            const list = (tokens.next() catch return fail(diag, error.UnterminatedKeepenv, null)) orelse
                return fail(diag, error.InvalidKeepenv, null);
            if (list.len < 2 or list[0] != '{' or list[list.len - 1] != '}')
                return fail(diag, error.InvalidKeepenv, null);
            var names = std.mem.tokenizeAny(u8, list[1 .. list.len - 1], ", ");
            while (names.next()) |name| {
                if (keepenv_count == common.max_env_keep) return fail(diag, error.TooManyKeepenv, null);
                if (!util.validEnvName(name)) return fail(diag, error.InvalidKeepenv, name);
                if (!util.isSafeKeepenvName(name)) return fail(diag, error.UnsafeKeepenv, name);
                keepenv[keepenv_count] = try allocator.dupe(u8, name);
                keepenv_count += 1;
            }
        } else if (std.mem.eql(u8, token, "setenv")) {
            if (has_setenv) return fail(diag, error.DuplicateSetenv, null);
            has_setenv = true;
            const list = (tokens.next() catch return fail(diag, error.UnterminatedSetenv, null)) orelse
                return fail(diag, error.InvalidSetenv, null);
            if (list.len < 2 or list[0] != '{' or list[list.len - 1] != '}')
                return fail(diag, error.InvalidSetenv, null);
            var entries = std.mem.tokenizeAny(u8, list[1 .. list.len - 1], ", ");
            while (entries.next()) |entry| {
                if (setenv_count == common.max_setenv) return fail(diag, error.TooManySetenv, null);
                var action: common.SetenvAction = .copy;
                var name = entry;
                var value: ?[]const u8 = null;
                if (entry[0] == '-') {
                    action = .remove;
                    name = entry[1..];
                } else if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
                    name = entry[0..eq];
                    value = entry[eq + 1 ..];
                    action = if (value.?.len != 0 and value.?[0] == '$') .copy_from else .literal;
                }
                if (!util.validEnvName(name)) return fail(diag, error.InvalidSetenv, name);
                if (util.isForbiddenEnvName(name)) return fail(diag, error.UnsafeSetenv, name);
                if (action == .copy_from) {
                    const source = value.?[1..];
                    if (!util.validEnvName(source)) return fail(diag, error.InvalidSetenv, source);
                    value = source;
                }
                const owned_name = try allocator.dupe(u8, name);
                errdefer allocator.free(owned_name);
                const owned_value = if (value) |v| try allocator.dupe(u8, v) else null;
                setenv[setenv_count] = .{ .name = owned_name, .action = action, .value = owned_value };
                setenv_count += 1;
            }
        } else {
            subject = token;
            break;
        }
    }
    const raw_subject = subject orelse return fail(diag, error.MissingSubject, null);
    const is_group = raw_subject[0] == ':';
    const subject_name = if (is_group) raw_subject[1..] else raw_subject;
    if (subject_name.len == 0) return fail(diag, error.EmptyGroupName, null);

    const as_token = (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) orelse
        return fail(diag, error.ExpectedAs, null);
    if (!std.mem.eql(u8, as_token, "as")) return fail(diag, error.ExpectedAs, null);
    const target = (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) orelse
        return fail(diag, error.MissingTargetUser, null);
    const canonical_target = try canonicalizeUser(allocator, target, diag);

    var rule = common.Rule{
        .rule_type = rule_type,
        .who = try allocator.dupe(u8, subject_name),
        .is_group = is_group,
        .as_user = canonical_target,
        .nopass = nopass,
        .nolog = nolog,
        .persist = persist,
        .keepenv = keepenv,
        .keepenv_count = keepenv_count,
        .setenv = setenv,
        .setenv_count = setenv_count,
    };
    environment_owned_by_rule = true;
    errdefer rule.deinit(allocator);

    while (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) |token| {
        if (std.mem.eql(u8, token, "cmd")) {
            const cmd = (tokens.next() catch return fail(diag, error.MissingCommand, null)) orelse
                return fail(diag, error.MissingCommand, null);
            if (cmd[0] != '/') return fail(diag, error.AbsolutePathRequired, cmd);
            rule.cmd = try allocator.dupe(u8, cmd);
            while (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) |arg| {
                if (std.mem.eql(u8, arg, "denycmd")) return fail(diag, error.UnexpectedToken, arg);
                if (rule.argc == common.max_argc) return fail(diag, error.TooManyArguments, null);
                rule.args[rule.argc] = try allocator.dupe(u8, arg);
                rule.argc += 1;
            }
            return rule;
        } else if (std.mem.eql(u8, token, "denycmd")) {
            if (rule.deny_cmd != null) return fail(diag, error.DuplicateDenyCommand, null);
            const denied = (tokens.next() catch return fail(diag, error.MissingDenyCommand, null)) orelse
                return fail(diag, error.MissingDenyCommand, null);
            rule.deny_cmd = try allocator.dupe(u8, denied);
        } else {
            return fail(diag, error.UnexpectedToken, token);
        }
    }

    return rule;
}

pub const RuleList = struct {
    items: std.ArrayList(common.Rule) = .empty,

    pub fn deinit(self: *RuleList, allocator: std.mem.Allocator) void {
        for (self.items.items) |*rule| rule.deinit(allocator);
        self.items.deinit(allocator);
    }
};

pub const ConfigError = ParseError || error{
    OpenFailed,
    ReadFailed,
    ReportedFatal,
};

fn errnoText() []const u8 {
    return std.mem.span(c.strerror(c.__errno_location().*));
}

fn fatal(comptime fmt: []const u8, args: anytype) ConfigError {
    std.debug.print("elev: " ++ fmt ++ "\n", args);
    return error.ReportedFatal;
}

fn isMode(st: c.struct_stat, kind: c.mode_t) bool {
    return (st.st_mode & c.S_IFMT) == kind;
}

fn validateSecureFd(fd: c_int, path: []const u8, final: bool) ConfigError!void {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return fatal("fstat: {s}: {s}", .{ path, errnoText() });
    if (st.st_uid != 0 or (st.st_mode & (c.S_IWGRP | c.S_IWOTH)) != 0)
        return fatal("config: insecure ownership or permissions: {s}", .{path});
    if (final) {
        if (!isMode(st, c.S_IFREG)) return fatal("config: not a regular file: {s}", .{path});
    } else if (!isMode(st, c.S_IFDIR)) {
        return fatal("config directory: not a directory: {s}", .{path});
    }
}

fn validateOpenedIdentity(fd: c_int, path: []const u8, path_z: [*:0]const u8, final: bool) ConfigError!void {
    var lst: c.struct_stat = undefined;
    var fst: c.struct_stat = undefined;
    if (c.lstat(path_z, &lst) != 0) return fatal("lstat: {s}: {s}", .{ path, errnoText() });
    if (isMode(lst, c.S_IFLNK)) return fatal("security: symbolic links are not allowed: {s}", .{path});
    if (c.fstat(fd, &fst) != 0) return fatal("fstat: {s}: {s}", .{ path, errnoText() });
    if (lst.st_dev != fst.st_dev or lst.st_ino != fst.st_ino)
        return fatal("security: path changed while opening: {s}", .{path});
    if (final) {
        if (!isMode(lst, c.S_IFREG)) return fatal("config: not a regular file: {s}", .{path});
    } else if (!isMode(lst, c.S_IFDIR)) {
        return fatal("config directory: not a directory: {s}", .{path});
    }
}

fn openSecureComponent(allocator: std.mem.Allocator, dirfd: c_int, name: []const u8, path: []const u8, final: bool) ConfigError!c_int {
    const path_z = allocator.dupeZ(u8, path) catch return error.OutOfMemory;
    defer allocator.free(path_z);
    var flags: std.posix.O = .{ .CLOEXEC = true, .NOFOLLOW = true };
    if (!final) flags.DIRECTORY = true;
    const fd = std.posix.openat(dirfd, name, flags, 0) catch
        return fatal("openat: {s}: {s}", .{ path, errnoText() });
    errdefer _ = c.close(fd);
    try validateOpenedIdentity(fd, path, path_z.ptr, final);
    try validateSecureFd(fd, path, final);
    return fd;
}

fn openSecureConfig(allocator: std.mem.Allocator, path: []const u8) ConfigError!c_int {
    if (path.len == 0 or path[0] != '/') return fatal("config: absolute path required", .{});
    var dirfd = std.posix.openat(std.posix.AT.FDCWD, "/", .{ .DIRECTORY = true, .CLOEXEC = true }, 0) catch
        return fatal("open: /: {s}", .{errnoText()});
    errdefer _ = c.close(dirfd);
    try validateSecureFd(dirfd, "/", false);

    var current = std.ArrayList(u8).empty;
    defer current.deinit(allocator);
    current.append(allocator, '/') catch return error.OutOfMemory;
    var components = std.mem.tokenizeScalar(u8, path[1..], '/');
    var component = components.next() orelse return fatal("config: not a regular file: {s}", .{path});
    while (components.next()) |next| {
        if (current.items.len != 1) current.append(allocator, '/') catch return error.OutOfMemory;
        current.appendSlice(allocator, component) catch return error.OutOfMemory;
        const fd = try openSecureComponent(allocator, dirfd, component, current.items, false);
        _ = c.close(dirfd);
        dirfd = fd;
        component = next;
    }
    if (current.items.len != 1) current.append(allocator, '/') catch return error.OutOfMemory;
    current.appendSlice(allocator, component) catch return error.OutOfMemory;
    const fd = try openSecureComponent(allocator, dirfd, component, current.items, true);
    _ = c.close(dirfd);
    dirfd = -1;
    return fd;
}

fn reportParseError(lineno: usize, diag: Diagnostic) void {
    const prefix = "elev: config:{d}: ";
    switch (diag.err) {
        error.EmptyRule => std.debug.print(prefix ++ "empty rule\n", .{lineno}),
        error.ExpectedRuleType => std.debug.print(prefix ++ "expected 'permit' or 'deny'\n", .{lineno}),
        error.MissingSubject => std.debug.print(prefix ++ "missing subject\n", .{lineno}),
        error.EmptyGroupName => std.debug.print(prefix ++ "empty group name\n", .{lineno}),
        error.ExpectedAs => std.debug.print(prefix ++ "expected 'as'\n", .{lineno}),
        error.MissingTargetUser => std.debug.print(prefix ++ "missing target user\n", .{lineno}),
        error.UnknownUser => std.debug.print(prefix ++ "unknown user: {s}\n", .{ lineno, diag.value.? }),
        error.UnexpectedToken => std.debug.print(prefix ++ "unexpected token: {s}\n", .{ lineno, diag.value.? }),
        error.MissingCommand => std.debug.print(prefix ++ "cmd requires a command path\n", .{lineno}),
        error.MissingDenyCommand => std.debug.print(prefix ++ "denycmd requires a command path\n", .{lineno}),
        error.DuplicateDenyCommand => std.debug.print(prefix ++ "duplicate denycmd\n", .{lineno}),
        error.AbsolutePathRequired => std.debug.print(prefix ++ "absolute path required: {s}\n", .{ lineno, diag.value.? }),
        error.UnterminatedToken => std.debug.print(prefix ++ "unterminated token\n", .{lineno}),
        error.UnterminatedKeepenv => std.debug.print(prefix ++ "unterminated keepenv list\n", .{lineno}),
        error.UnterminatedSetenv => std.debug.print(prefix ++ "unterminated setenv list\n", .{lineno}),
        error.InvalidDuration => std.debug.print(prefix ++ "invalid persist duration: {s}\n", .{ lineno, diag.value.? }),
        error.InvalidKeepenv => if (diag.value) |value|
            std.debug.print(prefix ++ "invalid keepenv name: {s}\n", .{ lineno, value })
        else
            std.debug.print(prefix ++ "keepenv requires a braced list\n", .{lineno}),
        error.InvalidSetenv => if (diag.value) |value|
            std.debug.print(prefix ++ "invalid setenv name: {s}\n", .{ lineno, value })
        else
            std.debug.print(prefix ++ "setenv requires a braced list\n", .{lineno}),
        error.UnsafeKeepenv => std.debug.print(prefix ++ "unsafe keepenv name: {s}\n", .{ lineno, diag.value.? }),
        error.UnsafeSetenv => std.debug.print(prefix ++ "unsafe setenv target: {s}\n", .{ lineno, diag.value.? }),
        error.DuplicateSetenv => std.debug.print(prefix ++ "duplicate setenv block\n", .{lineno}),
        error.TooManyArguments => std.debug.print(prefix ++ "too many command arguments\n", .{lineno}),
        error.TooManyKeepenv => std.debug.print(prefix ++ "too many keepenv entries\n", .{lineno}),
        error.TooManySetenv => std.debug.print(prefix ++ "too many setenv entries\n", .{lineno}),
        error.OutOfMemory => {},
    }
}

pub fn parseConfig(allocator: std.mem.Allocator, path: []const u8) ConfigError!RuleList {
    const fd = try openSecureConfig(allocator, path);
    defer _ = c.close(fd);
    var list = RuleList{};
    errdefer list.deinit(allocator);
    var contents = std.ArrayList(u8).empty;
    defer contents.deinit(allocator);
    var read_buffer: [8192]u8 = undefined;
    while (true) {
        const count = std.posix.read(fd, &read_buffer) catch return error.ReadFailed;
        if (count == 0) break;
        contents.appendSlice(allocator, read_buffer[0..count]) catch return error.OutOfMemory;
    }
    var lines = std.mem.splitScalar(u8, contents.items, '\n');
    var lineno: usize = 0;
    while (lines.next()) |line| {
        lineno += 1;
        var diag: Diagnostic = undefined;
        const rule = parseRuleLineDiagnostic(allocator, line, &diag) catch |err| {
            if (err != error.OutOfMemory) reportParseError(lineno, diag);
            return err;
        };
        if (rule) |value| list.items.append(allocator, value) catch return error.OutOfMemory;
    }
    return list;
}

pub fn findMatchingRule(rules: *const RuleList, context: common.Context) ?*const common.Rule {
    var match: ?*const common.Rule = null;
    for (rules.items.items) |*rule| {
        if (matchRule(rule, &context)) match = rule;
    }
    return match;
}

pub fn matchRule(rule: *const common.Rule, context: *const common.Context) bool {
    var user_match = !rule.is_group and (std.mem.eql(u8, rule.who, "*") or std.mem.eql(u8, rule.who, context.user));
    if (rule.is_group) {
        for (context.group_names) |group| {
            if (group) |name| {
                if (std.mem.eql(u8, name, rule.who)) {
                    user_match = true;
                    break;
                }
            }
        }
    }
    if (!user_match) return false;
    if (!std.mem.eql(u8, rule.as_user, "*") and !std.mem.eql(u8, rule.as_user, context.target_name)) return false;
    if (context.command.len == 0) return false;
    if (rule.deny_cmd) |denied| if (std.mem.eql(u8, denied, context.command[0])) return false;
    if (rule.cmd) |cmd| {
        if (!std.mem.eql(u8, cmd, context.command[0])) return false;
        if (context.command.len != rule.argc + 1) return false;
        for (rule.args[0..rule.argc], 0..) |pattern_opt, index| {
            const pattern = pattern_opt.?;
            var alternatives = std.mem.splitScalar(u8, pattern, ',');
            var found = false;
            while (alternatives.next()) |alternative| {
                if (std.mem.eql(u8, std.mem.trim(u8, alternative, " \t"), context.command[index + 1])) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
    }
    return true;
}

test "duration parser preserves elev units" {
    try std.testing.expectEqual(@as(i64, 300), try parseDuration("5m"));
    try std.testing.expectEqual(@as(i64, 7200), try parseDuration("2h"));
    try std.testing.expectError(error.InvalidDuration, parseDuration("1w"));
}

test "parse and match an exact command rule" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit persist=5m nopass nolog keepenv {TERM,LC_ALL} root as root cmd /usr/bin/id -u,--user")).?;
    defer rule.deinit(allocator);
    try std.testing.expectEqual(common.RuleType.permit, rule.rule_type);
    try std.testing.expectEqual(@as(i64, 300), rule.persist);
    try std.testing.expect(rule.nopass);
    try std.testing.expect(rule.nolog);
    try std.testing.expectEqual(@as(usize, 2), rule.keepenv_count);

    const command = [_][]const u8{ "/usr/bin/id", "-u" };
    const context = common.Context{ .user = "root", .target_name = "root", .command = &command };
    try std.testing.expect(matchRule(&rule, &context));
}

test "nolog defaults to false and survives rule matching" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit root as root cmd /usr/bin/id")).?;
    defer rule.deinit(allocator);
    try std.testing.expect(!rule.nolog);

    const command = [_][]const u8{"/usr/bin/id"};
    const context = common.Context{ .user = "root", .target_name = "root", .command = &command };
    try std.testing.expect(matchRule(&rule, &context));
    try std.testing.expect(!rule.nolog);
}

test "cmd and denycmd cannot be combined on one rule" {
    try std.testing.expectError(error.UnexpectedToken, parseRuleLine(std.testing.allocator, "permit root as root cmd /usr/bin/id denycmd /usr/bin/rm"));

    var rule = (try parseRuleLine(std.testing.allocator, "deny root as root denycmd /usr/bin/rm")).?;
    defer rule.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("/usr/bin/rm", rule.deny_cmd.?);
}

test "comments and unsafe environment entries" {
    try std.testing.expect((try parseRuleLine(std.testing.allocator, " # comment")) == null);
    try std.testing.expectError(error.UnsafeKeepenv, parseRuleLine(std.testing.allocator, "permit keepenv {PATH} alice as root cmd /usr/bin/id"));
}

test "setenv parses all forms and remains owned by the matched rule" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit nopass keepenv {TERM} setenv {TERM -DISPLAY PATH=/custom EMPTY= COPIED=$SOURCE DOLLAR=x$SOURCE} root as root cmd /usr/bin/env")).?;
    defer rule.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 6), rule.setenv_count);
    try std.testing.expectEqual(common.SetenvAction.copy, rule.setenv[0].?.action);
    try std.testing.expectEqual(common.SetenvAction.remove, rule.setenv[1].?.action);
    try std.testing.expectEqualStrings("/custom", rule.setenv[2].?.value.?);
    try std.testing.expectEqualStrings("", rule.setenv[3].?.value.?);
    try std.testing.expectEqual(common.SetenvAction.copy_from, rule.setenv[4].?.action);
    try std.testing.expectEqualStrings("SOURCE", rule.setenv[4].?.value.?);
    try std.testing.expectEqual(common.SetenvAction.literal, rule.setenv[5].?.action);
    try std.testing.expectEqualStrings("x$SOURCE", rule.setenv[5].?.value.?);

    const command = [_][]const u8{"/usr/bin/env"};
    const context = common.Context{ .user = "root", .target_name = "root", .command = &command };
    try std.testing.expect(matchRule(&rule, &context));
    try std.testing.expectEqualStrings("PATH", rule.setenv[2].?.name);
}

test "setenv defaults empty and rejects invalid, unsafe, and duplicate blocks" {
    var rule = (try parseRuleLine(std.testing.allocator, "permit root as root")).?;
    defer rule.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), rule.setenv_count);
    try std.testing.expectError(error.InvalidSetenv, parseRuleLine(std.testing.allocator, "permit setenv {1BAD=x} root as root"));
    try std.testing.expectError(error.InvalidSetenv, parseRuleLine(std.testing.allocator, "permit setenv {OK=$1BAD} root as root"));
    try std.testing.expectError(error.InvalidSetenv, parseRuleLine(std.testing.allocator, "permit setenv {-} root as root"));
    try std.testing.expectError(error.UnsafeSetenv, parseRuleLine(std.testing.allocator, "permit setenv {LD_PRELOAD=x} root as root"));
    try std.testing.expectError(error.DuplicateSetenv, parseRuleLine(std.testing.allocator, "permit setenv {A=x} setenv {B=y} root as root"));
}
