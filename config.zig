const std = @import("std");
const common = @import("common.zig");
const util = @import("util.zig");
const pattern = @import("pattern.zig");

const c = @import("elev_c");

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
    InvalidUmask,
    TrailingNotLast,
    DuplicateTrailing,
    InvalidKeepenv,
    InvalidSetenv,
    EnvNameTooLong,
    DuplicateSetenv,
    InvalidPattern,
    MissingDigest,
    InvalidDigest,
    UnsupportedDigestAlgorithm,
    DuplicateDigest,
    DigestWithoutCommand,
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

/// Only octal digits are accepted, so a decimal-looking value cannot mean
/// something other than it reads.
pub fn parseUmask(value: []const u8) ParseError!u16 {
    if (value.len == 0 or value.len > 4) return error.InvalidUmask;
    for (value) |ch| if (ch < '0' or ch > '7') return error.InvalidUmask;
    const parsed = std.fmt.parseInt(u16, value, 8) catch return error.InvalidUmask;
    if (parsed > 0o777) return error.InvalidUmask;
    return parsed;
}

fn canonicalizeUser(allocator: std.mem.Allocator, token: []const u8, diag: ?*Diagnostic) ParseError![]u8 {
    if (std.mem.eql(u8, token, "*")) return allocator.dupe(u8, token);
    const token_z = try allocator.dupeSentinel(u8, token, 0);
    defer allocator.free(token_z);
    const user = common.lookupUserZ(token_z) orelse return fail(diag, error.UnknownUser, token);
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
    var safeowner = false;
    var use_pty = false;
    var umask_value: ?u16 = null;
    var keepenv: [common.max_env_keep]?[]u8 = @splat(null);
    var keepenv_count: usize = 0;
    var setenv: [common.max_setenv]?common.Setenv = @splat(null);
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
        } else if (std.mem.eql(u8, token, "safeowner")) {
            safeowner = true;
        } else if (std.mem.eql(u8, token, "pty")) {
            use_pty = true;
        } else if (std.mem.startsWith(u8, token, "umask=")) {
            umask_value = parseUmask(token[6..]) catch return fail(diag, error.InvalidUmask, token[6..]);
        } else if (std.mem.eql(u8, token, "keepenv")) {
            const list = (tokens.next() catch return fail(diag, error.UnterminatedKeepenv, null)) orelse
                return fail(diag, error.InvalidKeepenv, null);
            if (list.len < 2 or list[0] != '{' or list[list.len - 1] != '}')
                return fail(diag, error.InvalidKeepenv, null);
            var names = std.mem.tokenizeAny(u8, list[1 .. list.len - 1], ", ");
            while (names.next()) |name| {
                if (keepenv_count == common.max_env_keep) return fail(diag, error.TooManyKeepenv, null);
                if (name.len > util.max_env_name_len) return fail(diag, error.EnvNameTooLong, name);
                if (!util.validEnvName(name)) return fail(diag, error.InvalidKeepenv, name);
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
                if (entry.len == 0) continue;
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
                if (name.len > util.max_env_name_len) return fail(diag, error.EnvNameTooLong, name);
                if (!util.validEnvName(name)) return fail(diag, error.InvalidSetenv, name);
                if (action == .copy_from) {
                    const source = value.?[1..];
                    if (source.len > util.max_env_name_len) return fail(diag, error.EnvNameTooLong, source);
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
    if (raw_subject.len == 0) return fail(diag, error.MissingSubject, null);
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
        .safeowner = safeowner,
        .pty = use_pty,
        .umask = umask_value,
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
            if (rule.deny_cmd != null) return fail(diag, error.UnexpectedToken, token);
            const cmd = (tokens.next() catch return fail(diag, error.MissingCommand, null)) orelse
                return fail(diag, error.MissingCommand, null);
            if (cmd.len == 0 or cmd[0] != '/') return fail(diag, error.AbsolutePathRequired, cmd);
            // Store the canonical spelling: policy compares argv[0] after the same
            // normalisation, so "/usr//bin/rm/" must not become a rule that can
            // never match (which would silently disable a deny).
            rule.cmd = try common.canonicalizeAbsolute(allocator, cmd);
            while (tokens.next() catch return fail(diag, error.UnterminatedToken, null)) |arg| {
                if (std.mem.eql(u8, arg, "denycmd")) return fail(diag, error.UnexpectedToken, arg);
                if (std.mem.eql(u8, arg, "digest")) {
                    if (rule.digest != null) return fail(diag, error.DuplicateDigest, null);
                    const value = (tokens.next() catch return fail(diag, error.MissingDigest, null)) orelse
                        return fail(diag, error.MissingDigest, null);
                    rule.digest = parseDigest(value) catch |err| return fail(diag, err, value);
                    if ((tokens.next() catch return fail(diag, error.UnterminatedToken, null)) != null)
                        return fail(diag, error.UnexpectedToken, value);
                    return rule;
                }
                if (rule.argc == common.max_argc) return fail(diag, error.TooManyArguments, null);
                // Must be the last matcher; a literal "..." is written "\...".
                if (std.mem.eql(u8, arg, "...")) {
                    if (rule.trailing) return fail(diag, error.DuplicateTrailing, null);
                    rule.trailing = true;
                    continue;
                }
                if (rule.trailing) return fail(diag, error.TrailingNotLast, arg);
                const kind = pattern.classify(arg);
                pattern.validate(arg, kind) catch return fail(diag, error.InvalidPattern, arg);
                rule.args[rule.argc] = try allocator.dupe(u8, arg);
                rule.argc += 1;
            }
            return rule;
        } else if (std.mem.eql(u8, token, "digest")) {
            return fail(diag, error.DigestWithoutCommand, null);
        } else if (std.mem.eql(u8, token, "denycmd")) {
            if (rule.deny_cmd != null) return fail(diag, error.DuplicateDenyCommand, null);
            const denied = (tokens.next() catch return fail(diag, error.MissingDenyCommand, null)) orelse
                return fail(diag, error.MissingDenyCommand, null);
            // The invoked command is resolved to an absolute path before policy is
            // consulted, so a relative denycmd could never match.
            if (denied.len == 0 or denied[0] != '/') return fail(diag, error.AbsolutePathRequired, denied);
            rule.deny_cmd = try common.canonicalizeAbsolute(allocator, denied);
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
    return std.mem.span(c.strerror(std.c._errno().*));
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
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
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

fn parseDigest(value: []const u8) ParseError![32]u8 {
    const prefix = "sha256:";
    if (!std.mem.startsWith(u8, value, prefix)) return error.UnsupportedDigestAlgorithm;
    const hex = value[prefix.len..];
    if (hex.len != 64) return error.InvalidDigest;
    var result: [32]u8 = undefined;
    for (0..32) |i| {
        result[i] = std.fmt.parseInt(u8, hex[i * 2 .. i * 2 + 2], 16) catch return error.InvalidDigest;
    }
    return result;
}

/// The policy may be unreadable for the caller. When elev parses it with its
/// privilege, a diagnostic names only the line and the kind of error, never a
/// value copied from the file.
pub const Diagnostics = enum { full, redacted };

fn reportParseError(lineno: usize, diag_in: Diagnostic, mode: Diagnostics) void {
    const prefix = "elev: config:{d}: ";
    var diag = diag_in;
    if (mode == .redacted and diag.value != null) diag.value = "(value withheld)";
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
        error.InvalidUmask => std.debug.print(prefix ++ "invalid octal umask: {s}\n", .{ lineno, diag.value.? }),
        error.TrailingNotLast => std.debug.print(prefix ++ "'...' must be the last argument matcher: {s}\n", .{ lineno, diag.value.? }),
        error.DuplicateTrailing => std.debug.print(prefix ++ "duplicate '...'\n", .{lineno}),
        error.InvalidKeepenv => if (diag.value) |value|
            std.debug.print(prefix ++ "invalid keepenv name: {s}\n", .{ lineno, value })
        else
            std.debug.print(prefix ++ "keepenv requires a braced list\n", .{lineno}),
        error.InvalidSetenv => if (diag.value) |value|
            std.debug.print(prefix ++ "invalid setenv name: {s}\n", .{ lineno, value })
        else
            std.debug.print(prefix ++ "setenv requires a braced list\n", .{lineno}),
        error.EnvNameTooLong => std.debug.print(prefix ++ "environment name too long: {s}\n", .{ lineno, diag.value.? }),
        error.DuplicateSetenv => std.debug.print(prefix ++ "duplicate setenv block\n", .{lineno}),
        error.InvalidPattern => std.debug.print(prefix ++ "invalid argument pattern: {s}\n", .{ lineno, diag.value.? }),
        error.MissingDigest => std.debug.print(prefix ++ "digest requires sha256:<64 hex>\n", .{lineno}),
        error.InvalidDigest => std.debug.print(prefix ++ "invalid sha256 digest: {s}\n", .{ lineno, diag.value.? }),
        error.UnsupportedDigestAlgorithm => std.debug.print(prefix ++ "unsupported digest algorithm: {s}\n", .{ lineno, diag.value.? }),
        error.DuplicateDigest => std.debug.print(prefix ++ "duplicate digest\n", .{lineno}),
        error.DigestWithoutCommand => std.debug.print(prefix ++ "digest requires cmd\n", .{lineno}),
        error.TooManyArguments => std.debug.print(prefix ++ "too many command arguments\n", .{lineno}),
        error.TooManyKeepenv => std.debug.print(prefix ++ "too many keepenv entries\n", .{lineno}),
        error.TooManySetenv => std.debug.print(prefix ++ "too many setenv entries\n", .{lineno}),
        error.OutOfMemory => {},
    }
}

pub fn parseConfig(allocator: std.mem.Allocator, path: []const u8) ConfigError!RuleList {
    return parseConfigWith(allocator, path, .full);
}

/// For the privileged path: diagnostics carry no bytes from the policy file.
pub fn parseConfigRedacted(allocator: std.mem.Allocator, path: []const u8) ConfigError!RuleList {
    return parseConfigWith(allocator, path, .redacted);
}

fn parseConfigWith(allocator: std.mem.Allocator, path: []const u8, mode: Diagnostics) ConfigError!RuleList {
    const fd = try openSecureConfig(allocator, path);
    defer _ = c.close(fd);
    return readAndParse(allocator, fd, mode);
}

/// For --check, where the file is read with the caller's own privileges and the
/// ownership rules that apply to the installed policy are not the question.
pub fn parseUnprivileged(allocator: std.mem.Allocator, path: []const u8) ConfigError!RuleList {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer allocator.free(path_z);
    const fd = std.posix.openat(std.posix.AT.FDCWD, path_z, .{ .CLOEXEC = true }, 0) catch
        return fatal("open: {s}: {s}", .{ path, errnoText() });
    defer _ = c.close(fd);
    return readAndParse(allocator, fd, .full);
}

fn readAndParse(allocator: std.mem.Allocator, fd: c_int, mode: Diagnostics) ConfigError!RuleList {
    var contents = std.ArrayList(u8).empty;
    defer contents.deinit(allocator);
    var read_buffer: [8192]u8 = undefined;
    while (true) {
        const count = std.posix.read(fd, &read_buffer) catch return error.ReadFailed;
        if (count == 0) break;
        contents.appendSlice(allocator, read_buffer[0..count]) catch return error.OutOfMemory;
    }
    return parseRulesWith(allocator, contents.items, mode);
}

pub fn parseRules(allocator: std.mem.Allocator, contents: []const u8) ConfigError!RuleList {
    return parseRulesWith(allocator, contents, .full);
}

fn parseRulesWith(allocator: std.mem.Allocator, contents: []const u8, mode: Diagnostics) ConfigError!RuleList {
    var list = RuleList{};
    errdefer list.deinit(allocator);
    var lines = std.mem.splitScalar(u8, contents, '\n');
    var lineno: usize = 0;
    while (lines.next()) |line| {
        lineno += 1;
        var diag: Diagnostic = undefined;
        const rule = parseRuleLineDiagnostic(allocator, line, &diag) catch |err| {
            if (err == error.OutOfMemory) return err;
            reportParseError(lineno, diag, mode);
            return error.ReportedFatal;
        };
        if (rule) |value| {
            var owned = value;
            owned.line = lineno;
            list.items.append(allocator, owned) catch {
                owned.deinit(allocator);
                return error.OutOfMemory;
            };
        }
    }
    resolveDenyIdentities(&list);
    return list;
}

/// Done once, up front, so rule matching stays free of filesystem access.
pub fn resolveDenyIdentities(rules: *RuleList) void {
    for (rules.items.items) |*rule| {
        if (rule.deny_cmd) |denied| rule.deny_cmd_id = common.fileId(denied);
        if (rule.rule_type == .deny) {
            if (rule.cmd) |cmd| rule.cmd_id = common.fileId(cmd);
        }
    }
}

fn subjectExists(rule: *const common.Rule) bool {
    if (!rule.is_group and std.mem.eql(u8, rule.who, "*")) return true;
    var buf: [common.max_path]u8 = undefined;
    const name = std.mem.printSentinel(&buf, "{s}", .{rule.who}, 0) catch return false;
    if (rule.is_group) return c.getgrnam(name.ptr) != null;
    return c.getpwnam(name.ptr) != null;
}

/// Problems that do not make the policy invalid but usually mean it does not
/// say what its author intended. Reported by --check only. Returns the count.
pub fn reportWarnings(rules: *const RuleList) usize {
    var count: usize = 0;
    for (rules.items.items, 0..) |*rule, index| {
        if (!subjectExists(rule)) {
            std.debug.print("elev: config:{d}: warning: unknown {s}: {s}; this rule never matches\n", .{
                rule.line,
                if (rule.is_group) "group" else "user",
                rule.who,
            });
            count += 1;
        }
        for (rule.args[0..rule.argc]) |arg_opt| {
            const arg = arg_opt.?;
            const kind = pattern.classify(arg);
            if (kind == .literal) continue;
            std.debug.print("elev: config:{d}: warning: argument matcher {s} is read as {s}; escape special characters with \\ for a literal\n", .{
                rule.line,
                arg,
                switch (kind) {
                    .literal => "a literal",
                    .alternatives => "comma-separated alternatives",
                    .glob => "a glob pattern",
                    .regex => "a regular expression",
                },
            });
            count += 1;
        }
        switch (pathDenialIssue(rules, index)) {
            .none => {},
            .bypassable => |line| {
                if (line == rule.line) {
                    std.debug.print("elev: config:{d}: warning: denycmd on a rule without cmd does not confine: a copy of the program or an interpreter bypasses it\n", .{rule.line});
                } else {
                    std.debug.print("elev: config:{d}: warning: the permit on line {d} lets the same user run any command as the same target, so this denial by path can be bypassed with a copy of the program or an interpreter\n", .{ rule.line, line });
                }
                count += 1;
            },
            .overridden => |line| {
                std.debug.print("elev: config:{d}: warning: the later permit on line {d} matches the same user and target and overrides this denial\n", .{ rule.line, line });
                count += 1;
            },
        }
    }
    return count;
}

/// Why a denial by command path may not hold. The payload is the line of the
/// rule responsible (the rule's own line for a permit that carries denycmd).
pub const DenialIssue = union(enum) {
    none,
    bypassable: usize,
    overridden: usize,
};

/// A denial by path only matters for subjects and targets it shares with a
/// permit that allows any command; unrelated broad permits are not reported.
pub fn pathDenialIssue(rules: *const RuleList, index: usize) DenialIssue {
    const items = rules.items.items;
    const rule = &items[index];
    const denied: []const u8 = blk: {
        if (rule.rule_type == .deny) break :blk rule.cmd orelse return .none;
        // cmd and denycmd cannot share a rule; a permit for one program
        // carries no denial.
        if (rule.cmd != null) return .none;
        break :blk rule.deny_cmd orelse return .none;
    };
    // Last match wins: a later permit for any command decides instead.
    var later = items.len;
    while (later > index + 1) {
        later -= 1;
        const other = &items[later];
        if (!isAnyCommandPermit(other) or !overlaps(rule, other)) continue;
        if (other.deny_cmd) |again| if (std.mem.eql(u8, again, denied)) continue;
        return .{ .overridden = other.line };
    }
    if (rule.rule_type == .permit) return .{ .bypassable = rule.line };
    for (items[0..index]) |*other| {
        if (isAnyCommandPermit(other) and overlaps(rule, other)) return .{ .bypassable = other.line };
    }
    return .none;
}

fn isAnyCommandPermit(rule: *const common.Rule) bool {
    return rule.rule_type == .permit and rule.cmd == null;
}

fn overlaps(a: *const common.Rule, b: *const common.Rule) bool {
    return subjectsOverlap(a, b) and targetsOverlap(a, b);
}

fn isEveryone(rule: *const common.Rule) bool {
    return !rule.is_group and std.mem.eql(u8, rule.who, "*");
}

fn subjectsOverlap(a: *const common.Rule, b: *const common.Rule) bool {
    if (isEveryone(a) or isEveryone(b)) return true;
    if (a.is_group == b.is_group) return std.mem.eql(u8, a.who, b.who);
    if (a.is_group) return userInGroup(b.who, a.who);
    return userInGroup(a.who, b.who);
}

fn targetsOverlap(a: *const common.Rule, b: *const common.Rule) bool {
    return std.mem.eql(u8, a.as_user, "*") or std.mem.eql(u8, b.as_user, "*") or
        std.mem.eql(u8, a.as_user, b.as_user);
}

fn userInGroup(user: []const u8, group: []const u8) bool {
    var group_buf: [common.max_path]u8 = undefined;
    const group_z = std.mem.printSentinel(&group_buf, "{s}", .{group}, 0) catch return false;
    const entry = c.getgrnam(group_z.ptr);
    if (entry == null) return false;
    const gid = entry.*.gr_gid;
    const members = entry.*.gr_mem;
    if (members != null) {
        var i: usize = 0;
        while (members[i] != null) : (i += 1) {
            if (std.mem.eql(u8, std.mem.span(members[i]), user)) return true;
        }
    }
    var user_buf: [common.max_path]u8 = undefined;
    const user_z = std.mem.printSentinel(&user_buf, "{s}", .{user}, 0) catch return false;
    const account = c.getpwnam(user_z.ptr);
    if (account == null) return false;
    return account.*.pw_gid == gid;
}

fn sameFile(left: ?common.FileId, right: ?common.FileId) bool {
    const a = left orelse return false;
    const b = right orelse return false;
    return a.eql(b);
}

pub fn findMatchingRule(rules: *const RuleList, context: common.Context) ?*const common.Rule {
    var match: ?*const common.Rule = null;
    for (rules.items.items) |*rule| {
        if (matchRule(rule, &context)) match = rule;
    }
    return match;
}

pub fn matchSubject(rule: *const common.Rule, context: *const common.Context) bool {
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
    return user_match;
}

pub fn matchRule(rule: *const common.Rule, context: *const common.Context) bool {
    if (!matchSubject(rule, context)) return false;
    if (!std.mem.eql(u8, rule.as_user, "*") and !std.mem.eql(u8, rule.as_user, context.target_name)) return false;
    if (context.command.len == 0) return false;
    const invoked = context.command[0];
    // A denial also fires for another name of the forbidden file; a permission
    // still requires the exact configured path.
    if (rule.deny_cmd) |denied| {
        if (std.mem.eql(u8, denied, invoked)) return false;
        if (sameFile(rule.deny_cmd_id, context.command_id)) return false;
    }
    if (rule.cmd) |cmd| {
        var command_match = std.mem.eql(u8, cmd, invoked);
        if (!command_match and rule.rule_type == .deny)
            command_match = sameFile(rule.cmd_id, context.command_id);
        if (!command_match) return false;
        // No argument matchers means "any arguments"; only an explicit list (or
        // "...") constrains the tail.
        if (rule.argc != 0) {
            if (rule.trailing) {
                if (context.command.len < rule.argc + 1) return false;
            } else {
                if (context.command.len != rule.argc + 1) return false;
            }
            for (rule.args[0..rule.argc], 0..) |argument_opt, index| {
                const argument = argument_opt.?;
                const value = context.command[index + 1];
                // An absolute-path matcher names a location; a ".." component would
                // let the argument step out of the directory the pattern describes.
                if (argument.len != 0 and argument[0] == '/' and hasParentComponent(value)) return false;
                if (!pattern.matches(argument, pattern.classify(argument), value)) return false;
            }
        }
    }
    return true;
}

fn hasParentComponent(path: []const u8) bool {
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |part| {
        if (std.mem.eql(u8, part, "..")) return true;
    }
    return false;
}

test "duration parser preserves elev units" {
    try std.testing.expectEqual(@as(i64, 300), try parseDuration("5m"));
    try std.testing.expectEqual(@as(i64, 7200), try parseDuration("2h"));
    try std.testing.expectError(error.InvalidDuration, parseDuration("1w"));
}

test "parsed rules carry the line they came from" {
    const allocator = std.testing.allocator;
    const contents =
        \\# comment
        \\permit root as root cmd /usr/bin/id
        \\
        \\deny root as root cmd /usr/bin/rm
    ;
    var rules = try parseRules(allocator, contents);
    defer rules.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), rules.items.items.len);
    try std.testing.expectEqual(@as(usize, 2), rules.items.items[0].line);
    try std.testing.expectEqual(@as(usize, 4), rules.items.items[1].line);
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

test "broad authorization does not special-case destructive operands" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit alice as root")).?;
    defer rule.deinit(allocator);

    // Matching only: this command is never executed.
    const command = [_][]const u8{ "/usr/bin/rm", "-rf", "/" };
    const context = common.Context{ .user = "alice", .target_name = "root", .command = &command };
    try std.testing.expect(matchRule(&rule, &context));
}

test "glob and regex arguments use full-argument matching" {
    const allocator = std.testing.allocator;
    var glob_rule = (try parseRuleLine(allocator, "permit root as root cmd /usr/bin/systemctl restart app-*.service")).?;
    defer glob_rule.deinit(allocator);
    const glob_ok = [_][]const u8{ "/usr/bin/systemctl", "restart", "app-api.service" };
    const glob_bad = [_][]const u8{ "/usr/bin/systemctl", "restart", "evil-app-api.service" };
    try std.testing.expect(matchRule(&glob_rule, &.{ .user = "root", .target_name = "root", .command = &glob_ok }));
    try std.testing.expect(!matchRule(&glob_rule, &.{ .user = "root", .target_name = "root", .command = &glob_bad }));

    var regex_rule = (try parseRuleLine(allocator, "permit root as root cmd /bin/kill -9 [0-9]+")).?;
    defer regex_rule.deinit(allocator);
    const regex_ok = [_][]const u8{ "/bin/kill", "-9", "1234" };
    const regex_bad = [_][]const u8{ "/bin/kill", "-9", "12x" };
    try std.testing.expect(matchRule(&regex_rule, &.{ .user = "root", .target_name = "root", .command = &regex_ok }));
    try std.testing.expect(!matchRule(&regex_rule, &.{ .user = "root", .target_name = "root", .command = &regex_bad }));
}

test "digest parses only trailing sha256 values" {
    const allocator = std.testing.allocator;
    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    var rule = (try parseRuleLine(allocator, "permit root as root cmd /usr/bin/id digest sha256:" ++ hex)).?;
    defer rule.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0x01), rule.digest.?[0]);
    try std.testing.expectEqual(@as(u8, 0xef), rule.digest.?[31]);
    try std.testing.expectError(error.DigestWithoutCommand, parseRuleLine(allocator, "permit root as root digest sha256:" ++ hex));
    try std.testing.expectError(error.InvalidDigest, parseRuleLine(allocator, "permit root as root cmd /usr/bin/id digest sha256:00"));
    try std.testing.expectError(error.UnsupportedDigestAlgorithm, parseRuleLine(allocator, "permit root as root cmd /usr/bin/id digest sha512:" ++ hex));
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

test "comments and explicit keepenv accept valid bounded names" {
    try std.testing.expect((try parseRuleLine(std.testing.allocator, " # comment")) == null);
    var rule = (try parseRuleLine(std.testing.allocator, "permit keepenv {PATH,LD_PRELOAD,PYTHONPATH} root as root")).?;
    defer rule.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), rule.keepenv_count);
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

test "setenv defaults empty and rejects invalid names and duplicate blocks" {
    var rule = (try parseRuleLine(std.testing.allocator, "permit root as root")).?;
    defer rule.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), rule.setenv_count);
    try std.testing.expectError(error.InvalidSetenv, parseRuleLine(std.testing.allocator, "permit setenv {1BAD=x} root as root"));
    try std.testing.expectError(error.InvalidSetenv, parseRuleLine(std.testing.allocator, "permit setenv {OK=$1BAD} root as root"));
    try std.testing.expectError(error.InvalidSetenv, parseRuleLine(std.testing.allocator, "permit setenv {-} root as root"));
    var ld_rule = (try parseRuleLine(std.testing.allocator, "permit setenv {LD_PRELOAD=x,LD_LIBRARY_PATH,-LD_AUDIT,LD_DEBUG=$DISPLAY} root as root")).?;
    defer ld_rule.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 4), ld_rule.setenv_count);
    try std.testing.expectEqual(common.SetenvAction.literal, ld_rule.setenv[0].?.action);
    try std.testing.expectEqual(common.SetenvAction.copy, ld_rule.setenv[1].?.action);
    try std.testing.expectEqual(common.SetenvAction.remove, ld_rule.setenv[2].?.action);
    try std.testing.expectEqual(common.SetenvAction.copy_from, ld_rule.setenv[3].?.action);
    try std.testing.expectError(error.DuplicateSetenv, parseRuleLine(std.testing.allocator, "permit setenv {A=x} setenv {B=y} root as root"));
}

test "empty quoted tokens are reported instead of indexed" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.MissingSubject, parseRuleLine(allocator, "permit '' as root"));
    try std.testing.expectError(error.AbsolutePathRequired, parseRuleLine(allocator, "permit alice as root cmd ''"));
    try std.testing.expectError(error.AbsolutePathRequired, parseRuleLine(allocator, "permit alice as root denycmd ''"));
}

test "denycmd requires an absolute path to be able to match" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.AbsolutePathRequired, parseRuleLine(allocator, "permit alice as root denycmd rm"));
    var rule = (try parseRuleLine(allocator, "permit alice as root denycmd /usr/bin/rm")).?;
    defer rule.deinit(allocator);
    try std.testing.expectEqualStrings("/usr/bin/rm", rule.deny_cmd.?);
}

test "environment names stay bounded while all setenv actions are accepted" {
    const allocator = std.testing.allocator;
    const long = "LC_" ++ @as([util.max_env_name_len + 1]u8, @splat('X'));
    try std.testing.expectError(error.EnvNameTooLong, parseRuleLine(allocator, "permit keepenv {" ++ long ++ "} root as root"));
    try std.testing.expectError(error.EnvNameTooLong, parseRuleLine(allocator, "permit setenv {" ++ long ++ "=x} root as root"));
    var broad = (try parseRuleLine(allocator, "permit setenv {PATH HOME=$OTHER -DYLD_INSERT_LIBRARIES PYTHONPATH=/tmp/python} root as root")).?;
    defer broad.deinit(allocator);
    try std.testing.expectEqual(common.SetenvAction.copy, broad.setenv[0].?.action);
    try std.testing.expectEqual(common.SetenvAction.copy_from, broad.setenv[1].?.action);
    try std.testing.expectEqual(common.SetenvAction.remove, broad.setenv[2].?.action);
    try std.testing.expectEqual(common.SetenvAction.literal, broad.setenv[3].?.action);
}

test "trailing ellipsis accepts further arguments and only at the end" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit alice as root cmd /usr/bin/systemctl restart ...")).?;
    defer rule.deinit(allocator);
    try std.testing.expect(rule.trailing);
    try std.testing.expectEqual(@as(usize, 1), rule.argc);

    const none = [_][]const u8{ "/usr/bin/systemctl", "restart" };
    const one = [_][]const u8{ "/usr/bin/systemctl", "restart", "nginx.service" };
    const many = [_][]const u8{ "/usr/bin/systemctl", "restart", "a.service", "b.service" };
    const other = [_][]const u8{ "/usr/bin/systemctl", "reload", "nginx.service" };
    try std.testing.expect(matchRule(&rule, &.{ .user = "alice", .target_name = "root", .command = &none }));
    try std.testing.expect(matchRule(&rule, &.{ .user = "alice", .target_name = "root", .command = &one }));
    try std.testing.expect(matchRule(&rule, &.{ .user = "alice", .target_name = "root", .command = &many }));
    try std.testing.expect(!matchRule(&rule, &.{ .user = "alice", .target_name = "root", .command = &other }));

    var strict = (try parseRuleLine(allocator, "permit alice as root cmd /usr/bin/systemctl restart")).?;
    defer strict.deinit(allocator);
    try std.testing.expect(!strict.trailing);
    try std.testing.expect(matchRule(&strict, &.{ .user = "alice", .target_name = "root", .command = &none }));
    try std.testing.expect(!matchRule(&strict, &.{ .user = "alice", .target_name = "root", .command = &one }));

    try std.testing.expectError(error.TrailingNotLast, parseRuleLine(allocator, "permit alice as root cmd /bin/x ... tail"));
    try std.testing.expectError(error.DuplicateTrailing, parseRuleLine(allocator, "permit alice as root cmd /bin/x ... ..."));

    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    var digested = (try parseRuleLine(allocator, "permit alice as root cmd /bin/x ... digest sha256:" ++ hex)).?;
    defer digested.deinit(allocator);
    try std.testing.expect(digested.trailing);
    try std.testing.expect(digested.digest != null);

    // An escaped token is an ordinary literal argument, not the wildcard.
    var literal = (try parseRuleLine(allocator, "permit alice as root cmd /bin/x \\...")).?;
    defer literal.deinit(allocator);
    try std.testing.expect(!literal.trailing);
    try std.testing.expectEqual(@as(usize, 1), literal.argc);
    const dots = [_][]const u8{ "/bin/x", "..." };
    const extra = [_][]const u8{ "/bin/x", "...", "more" };
    try std.testing.expect(matchRule(&literal, &.{ .user = "alice", .target_name = "root", .command = &dots }));
    try std.testing.expect(!matchRule(&literal, &.{ .user = "alice", .target_name = "root", .command = &extra }));
}

test "a cmd rule without argument matchers accepts any arguments" {
    const allocator = std.testing.allocator;
    var deny = (try parseRuleLine(allocator, "deny alice as root cmd /usr/bin/rm")).?;
    defer deny.deinit(allocator);
    const bare = [_][]const u8{"/usr/bin/rm"};
    const with_args = [_][]const u8{ "/usr/bin/rm", "-rf", "/" };
    try std.testing.expect(matchRule(&deny, &.{ .user = "alice", .target_name = "root", .command = &bare }));
    try std.testing.expect(matchRule(&deny, &.{ .user = "alice", .target_name = "root", .command = &with_args }));

    var permit = (try parseRuleLine(allocator, "permit alice as root cmd /usr/bin/id")).?;
    defer permit.deinit(allocator);
    const id_args = [_][]const u8{ "/usr/bin/id", "-u" };
    try std.testing.expect(matchRule(&permit, &.{ .user = "alice", .target_name = "root", .command = &id_args }));
}

test "command paths are canonicalised before they are stored" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "deny alice as root cmd /usr//bin/./rm/")).?;
    defer rule.deinit(allocator);
    try std.testing.expectEqualStrings("/usr/bin/rm", rule.cmd.?);
}

test "an absolute argument matcher refuses a parent component" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit alice as root cmd /usr/bin/tee -a /var/log/app/*")).?;
    defer rule.deinit(allocator);
    const ok = [_][]const u8{ "/usr/bin/tee", "-a", "/var/log/app/x.log" };
    const escape = [_][]const u8{ "/usr/bin/tee", "-a", "/var/log/app/../../../root/x" };
    try std.testing.expect(matchRule(&rule, &.{ .user = "alice", .target_name = "root", .command = &ok }));
    try std.testing.expect(!matchRule(&rule, &.{ .user = "alice", .target_name = "root", .command = &escape }));
}

test "umask and safeowner are parsed as rule options" {
    const allocator = std.testing.allocator;
    var rule = (try parseRuleLine(allocator, "permit safeowner umask=027 alice as root cmd /usr/local/bin/deploy")).?;
    defer rule.deinit(allocator);
    try std.testing.expect(rule.safeowner);
    try std.testing.expectEqual(@as(u16, 0o027), rule.umask.?);

    var plain = (try parseRuleLine(allocator, "permit alice as root")).?;
    defer plain.deinit(allocator);
    try std.testing.expect(!plain.safeowner);
    try std.testing.expect(plain.umask == null);

    try std.testing.expectEqual(@as(u16, 0o022), try parseUmask("0022"));
    try std.testing.expectEqual(@as(u16, 0o7), try parseUmask("7"));
    try std.testing.expectError(error.InvalidUmask, parseUmask(""));
    try std.testing.expectError(error.InvalidUmask, parseUmask("082"));
    try std.testing.expectError(error.InvalidUmask, parseUmask("7777"));
    try std.testing.expectError(error.InvalidUmask, parseRuleLine(allocator, "permit umask=999 root as root"));
}

test "a denial recognizes another name for the same command file" {
    const allocator = std.testing.allocator;
    const linked = common.fileId("/bin/env") orelse return error.SkipZigTest;
    const direct = common.fileId("/usr/bin/env") orelse return error.SkipZigTest;
    if (!linked.eql(direct)) return error.SkipZigTest;

    const permit = (try parseRuleLine(allocator, "permit alice as root")).?;
    const deny = (try parseRuleLine(allocator, "deny alice as root cmd /bin/env")).?;
    const blocked = (try parseRuleLine(allocator, "permit alice as root denycmd /bin/env")).?;
    var list = RuleList{};
    defer list.deinit(allocator);
    try list.items.append(allocator, permit);
    try list.items.append(allocator, deny);
    resolveDenyIdentities(&list);

    const command = [_][]const u8{"/usr/bin/env"};
    const context = common.Context{
        .user = "alice",
        .target_name = "root",
        .command = &command,
        .command_id = direct,
    };
    const matched = findMatchingRule(&list, context).?;
    try std.testing.expectEqual(common.RuleType.deny, matched.rule_type);

    var guarded = RuleList{};
    defer guarded.deinit(allocator);
    try guarded.items.append(allocator, blocked);
    resolveDenyIdentities(&guarded);
    try std.testing.expect(findMatchingRule(&guarded, context) == null);

    // A permission still requires the exact configured path.
    var strict = (try parseRuleLine(allocator, "permit alice as root cmd /bin/env")).?;
    defer strict.deinit(allocator);
    strict.cmd_id = linked;
    try std.testing.expect(!matchRule(&strict, &context));
}

test "path denial warnings only consider permits for the same user and target" {
    const allocator = std.testing.allocator;
    const Case = struct { text: []const u8, index: usize, expected: std.meta.Tag(DenialIssue) };
    const cases = [_]Case{
        .{ .text = "permit root as root\ndeny root as root cmd /usr/bin/rm", .index = 1, .expected = .bypassable },
        .{ .text = "permit * as root\ndeny root as root cmd /usr/bin/rm", .index = 1, .expected = .bypassable },
        .{ .text = "permit elevtestnobody as root\ndeny root as root cmd /usr/bin/rm", .index = 1, .expected = .none },
        .{ .text = "permit root as root cmd /usr/bin/id\ndeny root as root cmd /usr/bin/rm", .index = 1, .expected = .none },
        .{ .text = "deny root as root cmd /usr/bin/rm\npermit root as root", .index = 0, .expected = .overridden },
        .{ .text = "deny root as root cmd /usr/bin/rm\npermit elevtestnobody as root", .index = 0, .expected = .none },
        .{ .text = "permit root as root denycmd /usr/bin/rm", .index = 0, .expected = .bypassable },
    };
    for (cases) |case| {
        var rules = try parseRules(allocator, case.text);
        defer rules.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(pathDenialIssue(&rules, case.index)));
    }
}
