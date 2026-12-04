const std = @import("std");
const common = @import("common.zig");
const config = @import("config.zig");
const execution = @import("execution.zig");
const pam = @import("pam.zig");
const util = @import("util.zig");

const c = @import("elev_c");

const Options = struct {
    target_user: []const u8 = "root",
    owned_target_user: ?[]u8 = null,
    reset_timestamp: bool = false,
    reset_all_timestamps: bool = false,
    non_interactive: bool = false,
    mode: common.Mode = .command,
    check: bool = false,
    list: bool = false,
    check_path: []const u8 = common.config_path,
    owned_check_path: ?[]u8 = null,
    command: []const []const u8 = &.{},

    fn deinit(self: *Options, allocator: std.mem.Allocator) void {
        if (self.owned_target_user) |value| allocator.free(value);
        if (self.owned_check_path) |value| allocator.free(value);
    }
};

const CliError = error{
    MissingCommand,
    UnexpectedCommand,
    ConflictingModes,
    InvalidOption,
    HelpRequested,
    VersionRequested,
    OutOfMemory,
};

/// A closed standard descriptor would be taken by the next file elev opens, and
/// diagnostics or a PAM prompt would be written into that file.
fn ensureStdFds() bool {
    for ([_]std.posix.fd_t{ 0, 1, 2 }) |fd| {
        if (std.c.fcntl(fd, std.posix.F.GETFD) != -1) continue;
        const flags: std.posix.O = if (fd == 0) .{ .ACCMODE = .RDONLY } else .{ .ACCMODE = .WRONLY };
        const opened = std.posix.openat(std.posix.AT.FDCWD, "/dev/null", flags, 0) catch return false;
        if (opened != fd) {
            _ = c.close(opened);
            return false;
        }
    }
    return true;
}

pub fn main(init: std.process.Init) !void {
    if (!ensureStdFds()) std.process.exit(1);
    common.audit.open();
    const allocator = std.heap.c_allocator;
    var args_it = std.process.Args.Iterator.init(init.minimal.args);
    var argv = std.ArrayList([]const u8).empty;
    defer argv.deinit(allocator);
    while (args_it.next()) |arg| try argv.append(allocator, arg);

    var options = parseArgs(allocator, argv.items) catch |err| {
        const stderr = std.Io.File.stderr();
        switch (err) {
            error.MissingCommand => try writeAll(init.io, stderr, "elev: missing command\n"),
            error.UnexpectedCommand => try writeAll(init.io, stderr, "elev: -s and -i take no command\n"),
            error.ConflictingModes => try writeAll(init.io, stderr, "elev: -s and -i are mutually exclusive\n"),
            error.InvalidOption => {},
            error.HelpRequested => {
                try printHelp(init.io, std.Io.File.stdout());
                return;
            },
            error.VersionRequested => {
                try printBanner(init.io, std.Io.File.stdout());
                return;
            },
            error.OutOfMemory => try writeAll(init.io, stderr, "elev: calloc\n"),
        }
        try printSynopsis(init.io, stderr);
        try writeAll(init.io, stderr, "Try 'elev --help' for more information.\n");
        std.process.exit(1);
    };
    defer options.deinit(allocator);

    const current = c.getpwuid(c.getuid()) orelse {
        try writeAll(init.io, std.Io.File.stderr(), "elev: getpwuid\n");
        std.process.exit(1);
    };
    // getpwuid and getpwnam share one static result buffer, so copy the name
    // before the target user, the groups, or the policy file can overwrite it.
    const current_user = allocator.dupe(u8, std.mem.span(current.*.pw_name)) catch {
        try writeAll(init.io, std.Io.File.stderr(), "elev: calloc\n");
        std.process.exit(1);
    };
    defer allocator.free(current_user);
    var tty_buf: [common.max_path]u8 = undefined;
    const tty = common.audit.ttyName(&tty_buf);
    if (options.reset_timestamp) pam.resetPersistence(init.io, allocator, current_user) catch |err| {
        writeAll(init.io, std.Io.File.stderr(), switch (err) {
            error.NoTerminal => "elev: -k: no controlling terminal to identify cached authentication\n",
            else => "elev: -k: could not remove cached authentication\n",
        }) catch {};
        std.process.exit(1);
    };
    if (options.reset_all_timestamps) pam.resetAllPersistence(init.io, allocator, current_user) catch std.process.exit(1);
    // The timestamp reset is a privileged action, so it runs before --check
    // gives the setuid privilege up. A bare reset still exits here.
    if ((options.reset_timestamp or options.reset_all_timestamps) and options.command.len == 0 and !options.check) return;
    if (options.check) std.process.exit(try runCheck(init.io, allocator, &options));
    if (options.list) std.process.exit(try runList(init.io, allocator, &options));

    var context = common.Context.init(allocator, options.target_user, options.command, options.mode) catch |err| {
        const stderr = std.Io.File.stderr();
        switch (err) {
            error.CurrentUserLookupFailed => try writeAll(init.io, stderr, "elev: getpwuid\n"),
            error.GroupsLookupFailed => try writeAll(init.io, stderr, "elev: getgroups\n"),
            error.UnknownTargetUser => {
                try writeAll(init.io, stderr, "elev: unknown user: ");
                try writeAll(init.io, stderr, options.target_user);
                try writeAll(init.io, stderr, "\n");
            },
            error.OutOfMemory => try writeAll(init.io, stderr, "elev: calloc\n"),
        }
        std.process.exit(1);
    };
    defer context.deinit(allocator);

    var rules = config.parseConfigRedacted(allocator, common.config_path) catch |err| {
        if (err != error.ReportedFatal)
            try writeAll(init.io, std.Io.File.stderr(), "elev: config: parse error\n");
        std.process.exit(1);
    };
    defer rules.deinit(allocator);

    const match = config.findMatchingRule(&rules, context) orelse {
        common.audit.record(.{
            .kind = "denied",
            .user = context.user,
            .target = context.target_name,
            .tty = tty,
            .command = context.command,
            .detail = "no matching rule",
        });
        try writeAll(init.io, std.Io.File.stderr(), "elev: access denied\n");
        std.process.exit(1);
    };
    if (match.rule_type == .deny) {
        var detail_buf: [32]u8 = undefined;
        common.audit.record(.{
            .kind = "denied",
            .user = context.user,
            .target = context.target_name,
            .tty = tty,
            .command = context.command,
            .detail = std.mem.print(&detail_buf, "deny rule {d}", .{match.line}) catch "deny rule",
        });
        try writeAll(init.io, std.Io.File.stderr(), "elev: access denied\n");
        std.process.exit(1);
    }
    var rule_buf: [32]u8 = undefined;
    const rule_detail = std.mem.print(&rule_buf, "rule {d}", .{match.line}) catch "rule";

    const scope_data = pam.serializeCacheScope(allocator, &context) catch {
        try writeAll(init.io, std.Io.File.stderr(), "elev: calloc\n");
        std.process.exit(1);
    };
    defer allocator.free(scope_data);
    var scope_buffer: [17]u8 = undefined;
    const scope = pam.buildCacheScope(scope_data, &scope_buffer);
    var session = pam.authenticate(init.io, allocator, context.user, context.target_name, scope, scope_data, match.nopass, match.persist, options.non_interactive) catch |err| {
        const stderr = std.Io.File.stderr();
        switch (err) {
            error.PasswordRequired => {
                common.audit.record(.{
                    .kind = "password required",
                    .user = context.user,
                    .target = context.target_name,
                    .tty = tty,
                    .command = context.command,
                    .detail = rule_detail,
                });
                try writeAll(init.io, stderr, "elev: a password is required\n");
            },
            error.TerminalRequired => {
                common.audit.record(.{
                    .kind = "terminal required",
                    .user = context.user,
                    .target = context.target_name,
                    .tty = tty,
                    .command = context.command,
                    .detail = rule_detail,
                });
                try writeAll(init.io, stderr, "elev: a terminal is required to authenticate\n");
            },
            error.AuthenticationCoordinationFailed => {
                common.audit.record(.{
                    .kind = "auth coordination failed",
                    .user = context.user,
                    .target = context.target_name,
                    .tty = tty,
                    .command = context.command,
                    .detail = rule_detail,
                });
                try writeAll(init.io, stderr, "elev: authentication coordination failed\n");
            },
            else => {
                common.audit.record(.{
                    .kind = "auth failed",
                    .user = context.user,
                    .target = context.target_name,
                    .tty = tty,
                    .command = context.command,
                    .detail = rule_detail,
                });
                try writeAll(init.io, stderr, "elev: auth failed\n");
            },
        }
        std.process.exit(1);
    };
    defer session.deinit();

    const status = execution.run(init.io, allocator, &context, match, &session) catch |err| {
        switch (err) {
            error.PipeFailed => try writeAll(init.io, std.Io.File.stderr(), "elev: pipe\n"),
            error.ForkFailed => try writeAll(init.io, std.Io.File.stderr(), "elev: fork\n"),
            error.PtyFailed => try writeAll(init.io, std.Io.File.stderr(), "elev: pty\n"),
            error.OutOfMemory => try writeAll(init.io, std.Io.File.stderr(), "elev: calloc\n"),
        }
        std.process.exit(1);
    };
    std.process.exit(@intCast(status));
}

/// --check performs no privileged action, so it gives up the setuid privilege
/// first: the policy file is then read as the caller, and a diagnostic quoting a
/// file the caller cannot read is impossible.
fn dropPrivileges() bool {
    if (c.setgid(c.getgid()) != 0) return false;
    if (c.setuid(c.getuid()) != 0) return false;
    return c.getuid() == c.geteuid() and c.getgid() == c.getegid();
}

fn runCheck(io: std.Io, allocator: std.mem.Allocator, options: *const Options) !u8 {
    const stdout = std.Io.File.stdout();
    const stderr = std.Io.File.stderr();
    if (!dropPrivileges()) {
        try writeAll(io, stderr, "elev: could not drop privileges\n");
        return 1;
    }
    // Ownership and permissions only decide whether the installed policy is
    // usable, so they are checked where elev would read it.
    const installed = std.mem.eql(u8, options.check_path, common.config_path);
    var rules = (if (installed)
        config.parseConfig(allocator, options.check_path)
    else
        config.parseUnprivileged(allocator, options.check_path)) catch |err| {
        if (err != error.ReportedFatal) try writeAll(io, stderr, "elev: config: parse error\n");
        return 1;
    };
    defer rules.deinit(allocator);

    const warnings = config.reportWarnings(&rules);
    var line: [common.max_path + 64]u8 = undefined;
    try writeAll(io, stdout, std.mem.print(&line, "elev: {s}: ok, {d} rules, {d} warnings\n", .{
        options.check_path,
        rules.items.items.len,
        warnings,
    }) catch "elev: ok\n");
    if (options.mode == .command and options.command.len == 0) return 0;

    var context = common.Context.init(allocator, options.target_user, options.command, options.mode) catch |err| {
        switch (err) {
            error.UnknownTargetUser => {
                try writeAll(io, stderr, "elev: unknown user: ");
                try writeAll(io, stderr, options.target_user);
                try writeAll(io, stderr, "\n");
            },
            else => try writeAll(io, stderr, "elev: check: lookup failed\n"),
        }
        return 1;
    };
    defer context.deinit(allocator);

    const match = config.findMatchingRule(&rules, context) orelse {
        try writeAll(io, stdout, "deny (no matching rule)\n");
        return 1;
    };
    const verdict = if (match.rule_type == .deny)
        "deny"
    else if (match.nopass)
        "permit nopass"
    else
        "permit";
    try writeAll(io, stdout, std.mem.print(&line, "{s} (rule {d})\n", .{ verdict, match.line }) catch "\n");
    return if (match.rule_type == .deny) 1 else 0;
}

/// Escape arbitrary policy bytes so every rule occupies exactly one line.
fn writeQuoted(writer: *std.Io.Writer, value: []const u8) !void {
    const hex = "0123456789abcdef";
    try writer.writeByte('"');
    for (value) |byte| {
        if (byte >= 0x20 and byte < 0x7f and byte != '"' and byte != '\\') {
            try writer.writeByte(byte);
        } else {
            try writer.writeAll(&.{ '\\', 'x', hex[byte >> 4], hex[byte & 15] });
        }
    }
    try writer.writeByte('"');
}

fn listRule(writer: *std.Io.Writer, rule: *const common.Rule) !void {
    try writer.print("{d} {s} as=", .{ rule.line, if (rule.rule_type == .permit) "permit" else "deny" });
    try writeQuoted(writer, rule.as_user);
    if (rule.rule_type == .permit) try writer.print(" auth={s}", .{if (rule.nopass) "nopass" else "pam"});
    try writer.writeAll(" cmd=");
    if (rule.cmd) |cmd| try writeQuoted(writer, cmd) else try writer.writeByte('*');
    for (rule.args[0..rule.argc]) |arg| {
        try writer.writeAll(" arg=");
        try writeQuoted(writer, arg.?);
    }
    if (rule.trailing) try writer.writeAll(" args=...");
    if (rule.deny_cmd) |denied| {
        try writer.writeAll(" denycmd=");
        try writeQuoted(writer, denied);
    }
    try writer.writeByte('\n');
}

fn listMatches(rule: *const common.Rule, context: *const common.Context, filter_target: bool) bool {
    return config.matchSubject(rule, context) and
        (!filter_target or std.mem.eql(u8, rule.as_user, "*") or std.mem.eql(u8, rule.as_user, context.target_name));
}

fn runList(io: std.Io, allocator: std.mem.Allocator, options: *const Options) !u8 {
    // Listing reads the policy, which may be root-only. Do it without the setuid
    // privilege, like --check: a user who cannot read the file does not get its
    // contents through elev.
    if (!dropPrivileges()) {
        try writeAll(io, std.Io.File.stderr(), "elev: could not drop privileges\n");
        return 1;
    }
    var context = common.Context.init(allocator, options.target_user, &.{}, .command) catch {
        try writeAll(io, std.Io.File.stderr(), "elev: list: user lookup failed\n");
        return 1;
    };
    defer context.deinit(allocator);
    var rules = config.parseConfig(allocator, common.config_path) catch |err| {
        if (err != error.ReportedFatal) try writeAll(io, std.Io.File.stderr(), "elev: config: parse error\n");
        return 1;
    };
    defer rules.deinit(allocator);
    var output = std.Io.Writer.Allocating.init(allocator);
    defer output.deinit();
    for (rules.items.items) |*rule| {
        if (!listMatches(rule, &context, options.owned_target_user != null)) continue;
        try listRule(&output.writer, rule);
    }
    try writeAll(io, std.Io.File.stdout(), output.written());
    return 0;
}

fn parseArgs(allocator: std.mem.Allocator, args: []const []const u8) CliError!Options {
    var z_args = std.ArrayList([:0]u8).empty;
    defer {
        for (z_args.items) |arg| allocator.free(arg);
        z_args.deinit(allocator);
    }
    var c_argv = std.ArrayList([*c]u8).empty;
    defer c_argv.deinit(allocator);
    for (args) |arg| {
        const z = allocator.dupeSentinel(u8, arg, 0) catch return error.OutOfMemory;
        z_args.append(allocator, z) catch return error.OutOfMemory;
        c_argv.append(allocator, z.ptr) catch return error.OutOfMemory;
    }
    c_argv.append(allocator, null) catch return error.OutOfMemory;

    var result = Options{};
    errdefer result.deinit(allocator);
    // Zero, not one: a second call in the same process has to reinitialize
    // getopt's own bookkeeping, not just its index.
    c.optind = 0;
    if (@hasDecl(c, "optreset")) c.optreset = 1;
    c.opterr = 1;
    const long_options = [_]c.struct_option{
        .{ .name = "help", .has_arg = c.no_argument, .flag = null, .val = 'h' },
        .{ .name = "version", .has_arg = c.no_argument, .flag = null, .val = 'v' },
        .{ .name = "user", .has_arg = c.required_argument, .flag = null, .val = 'u' },
        .{ .name = "non-interactive", .has_arg = c.no_argument, .flag = null, .val = 'n' },
        .{ .name = "reset-timestamp", .has_arg = c.no_argument, .flag = null, .val = 'k' },
        .{ .name = "reset-all-timestamps", .has_arg = c.no_argument, .flag = null, .val = 'K' },
        .{ .name = "shell", .has_arg = c.no_argument, .flag = null, .val = 's' },
        .{ .name = "login", .has_arg = c.no_argument, .flag = null, .val = 'i' },
        .{ .name = "list", .has_arg = c.no_argument, .flag = null, .val = 'l' },
        .{ .name = "check", .has_arg = c.optional_argument, .flag = null, .val = 'C' },
        .{ .name = null, .has_arg = 0, .flag = null, .val = 0 },
    };
    var shell = false;
    var login = false;
    while (true) {
        const ch = c.getopt_long(@intCast(args.len), c_argv.items.ptr, "+nu:vhkKsilC::", &long_options, null);
        if (ch == -1) break;
        switch (ch) {
            'k' => result.reset_timestamp = true,
            'K' => result.reset_all_timestamps = true,
            'n' => result.non_interactive = true,
            'l' => result.list = true,
            's' => shell = true,
            'i' => login = true,
            'C' => {
                result.check = true;
                if (result.owned_check_path) |old| allocator.free(old);
                result.owned_check_path = null;
                result.check_path = common.config_path;
                if (c.optarg) |arg| {
                    const owned = allocator.dupe(u8, std.mem.span(arg)) catch return error.OutOfMemory;
                    result.owned_check_path = owned;
                    result.check_path = owned;
                }
            },
            'u' => {
                if (result.owned_target_user) |old| allocator.free(old);
                const owned = allocator.dupe(u8, std.mem.span(c.optarg)) catch return error.OutOfMemory;
                result.owned_target_user = owned;
                result.target_user = owned;
            },
            'v' => return error.VersionRequested,
            'h' => return error.HelpRequested,
            else => return error.InvalidOption,
        }
    }
    if (shell and login) return error.ConflictingModes;
    if (login) result.mode = .login else if (shell) result.mode = .shell;
    result.command = args[@intCast(c.optind)..];
    if (result.list and (result.check or shell or login or result.reset_timestamp or
        result.reset_all_timestamps or result.non_interactive or result.command.len != 0)) return error.InvalidOption;
    // A shell invocation supplies its own command, and --check only reads policy.
    if (result.mode != .command and result.command.len != 0) return error.UnexpectedCommand;
    if (result.command.len == 0 and result.mode == .command and !result.check and !result.list and
        !result.reset_timestamp and !result.reset_all_timestamps)
        return error.MissingCommand;
    return result;
}

fn writeAll(io: std.Io, file: std.Io.File, bytes: []const u8) !void {
    try file.writeStreamingAll(io, bytes);
}

fn printBanner(io: std.Io, file: std.Io.File) !void {
    try writeAll(
        io,
        file,
        "        .__               \n" ++
            "  ____ |  |   _______  __\n" ++
            "_/ __ \\|  | _/ __ \\  \\/ /\n" ++
            "\\  ___/|  |_\\  ___/\\   / \n" ++
            " \\___  >____/\\___  >\\_/  \n" ++
            "     \\/          \\/      \n\n" ++
            "elev " ++ common.version ++ "\n",
    );
}

fn printSynopsis(io: std.Io, file: std.Io.File) !void {
    try writeAll(io, file, "Usage: elev [options] command [args...]\n");
}

fn printHelp(io: std.Io, file: std.Io.File) !void {
    try printBanner(io, file);
    try writeAll(io, file, "Run a command as another user under /etc/elev/conf policy.\n\n");
    try printSynopsis(io, file);
    try writeAll(
        io,
        file,
        "\nOptions:\n" ++
            "  -h, --help                  Show this help text and exit.\n" ++
            "  -v, --version               Show version information and exit.\n" ++
            "  -u, --user user             Run the command as user instead of root.\n" ++
            "                              A user may be named, or given as a numeric\n" ++
            "                              id, optionally written as #id.\n" ++
            "  -s, --shell                 Run the target user's shell.\n" ++
            "  -i, --login                 Run it as a login shell, from the target's\n" ++
            "                              home directory.\n" ++
            "  -l, --list                  List applicable policy rules.\n" ++
            "  -n, --non-interactive       Never prompt; fail if a password is needed.\n" ++
            "  -k, --reset-timestamp       Drop the current TTY authentication cache.\n" ++
            "  -K, --reset-all-timestamps  Drop all authentication caches for this user.\n" ++
            "  -C, --check[=file]          Check a policy file and exit, without any\n" ++
            "                              privilege. With a command, report whether it\n" ++
            "                              would be permitted.\n",
    );
}

test "list options reject commands and incompatible modes" {
    const allocator = std.testing.allocator;
    var list = try parseArgs(allocator, &.{ "elev", "--list", "-u", "root" });
    defer list.deinit(allocator);
    try std.testing.expect(list.list);
    try std.testing.expectEqualStrings("root", list.target_user);
    try std.testing.expectError(error.InvalidOption, parseArgs(allocator, &.{ "elev", "-l", "/bin/id" }));
    try std.testing.expectError(error.InvalidOption, parseArgs(allocator, &.{ "elev", "-lC" }));
    try std.testing.expectError(error.InvalidOption, parseArgs(allocator, &.{ "elev", "-ls" }));
}

test "list filters subjects and target and preserves rule order" {
    var list = try config.parseRules(std.testing.allocator, "permit alice as root cmd /usr/bin/id\n" ++
        "deny :ops as root cmd /usr/bin/id -u\n" ++
        "permit bob as root cmd /usr/bin/id\n" ++
        "permit alice as nobody cmd /usr/bin/env\n");
    defer list.deinit(std.testing.allocator);
    const groups = [_]?[]u8{@constCast("ops")};
    const context = common.Context{ .user = "alice", .group_names = @constCast(&groups), .target_name = "root", .command = &.{} };
    var output = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer output.deinit();
    for (list.items.items) |*rule| if (listMatches(rule, &context, true)) try listRule(&output.writer, rule);
    try std.testing.expectEqualStrings("1 permit as=\"root\" auth=pam cmd=\"/usr/bin/id\"\n" ++
        "2 deny as=\"root\" cmd=\"/usr/bin/id\" arg=\"-u\"\n", output.written());
    try std.testing.expect(listMatches(&list.items.items[3], &context, false));
}

test "list output escapes control characters and quotes" {
    var rule = common.Rule{ .rule_type = .permit, .line = 7, .who = @constCast("alice"), .as_user = @constCast("root"), .cmd = @constCast("/bin/id") };
    rule.nopass = true;
    rule.args[0] = @constCast("a\nb\"\\");
    rule.argc = 1;
    var output = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer output.deinit();
    try listRule(&output.writer, &rule);
    try std.testing.expectEqualStrings("7 permit as=\"root\" auth=nopass cmd=\"/bin/id\" arg=\"a\\x0ab\\x22\\x5c\"\n", output.written());
}

test "native CLI uses getopt grouping, attached arguments, and stops at command" {
    const args = [_][]const u8{ "elev", "-kKudaemon", "/bin/echo", "-n" };
    var options = try parseArgs(std.testing.allocator, &args);
    defer options.deinit(std.testing.allocator);
    try std.testing.expect(options.reset_timestamp);
    try std.testing.expect(options.reset_all_timestamps);
    try std.testing.expectEqualStrings("daemon", options.target_user);
    try std.testing.expectEqual(@as(usize, 2), options.command.len);
    try std.testing.expectEqualStrings("-n", options.command[1]);
    // The option belongs to the command, not to elev.
    try std.testing.expect(!options.non_interactive);
}

test "long options and non-interactive mode are accepted" {
    const args = [_][]const u8{ "elev", "--non-interactive", "--user=daemon", "--", "/bin/echo", "hi" };
    var options = try parseArgs(std.testing.allocator, &args);
    defer options.deinit(std.testing.allocator);
    try std.testing.expect(options.non_interactive);
    try std.testing.expectEqualStrings("daemon", options.target_user);
    try std.testing.expectEqual(@as(usize, 2), options.command.len);
    try std.testing.expectEqualStrings("/bin/echo", options.command[0]);

    const spaced = [_][]const u8{ "elev", "-n", "--user", "#0", "/bin/echo" };
    var second = try parseArgs(std.testing.allocator, &spaced);
    defer second.deinit(std.testing.allocator);
    try std.testing.expect(second.non_interactive);
    try std.testing.expectEqualStrings("#0", second.target_user);
}

test "native CLI accepts reset without a command" {
    const args = [_][]const u8{ "elev", "-k" };
    var options = try parseArgs(std.testing.allocator, &args);
    defer options.deinit(std.testing.allocator);
    try std.testing.expect(options.reset_timestamp);
    try std.testing.expectEqual(@as(usize, 0), options.command.len);
}

test "shell and login modes replace the command and exclude each other" {
    const allocator = std.testing.allocator;
    var shell = try parseArgs(allocator, &[_][]const u8{ "elev", "-s" });
    defer shell.deinit(allocator);
    try std.testing.expectEqual(common.Mode.shell, shell.mode);
    try std.testing.expectEqual(@as(usize, 0), shell.command.len);

    var login = try parseArgs(allocator, &[_][]const u8{ "elev", "--login", "-u", "daemon" });
    defer login.deinit(allocator);
    try std.testing.expectEqual(common.Mode.login, login.mode);
    try std.testing.expectEqualStrings("daemon", login.target_user);

    try std.testing.expectError(error.UnexpectedCommand, parseArgs(allocator, &[_][]const u8{ "elev", "-s", "/bin/sh" }));
    try std.testing.expectError(error.ConflictingModes, parseArgs(allocator, &[_][]const u8{ "elev", "-si" }));
}

test "check takes an optional path and an optional command" {
    const allocator = std.testing.allocator;
    var bare = try parseArgs(allocator, &[_][]const u8{ "elev", "--check" });
    defer bare.deinit(allocator);
    try std.testing.expect(bare.check);
    try std.testing.expectEqualStrings(common.config_path, bare.check_path);
    try std.testing.expectEqual(@as(usize, 0), bare.command.len);

    var with_command = try parseArgs(allocator, &[_][]const u8{ "elev", "--check=/tmp/draft", "/usr/bin/id" });
    defer with_command.deinit(allocator);
    try std.testing.expectEqualStrings("/tmp/draft", with_command.check_path);
    try std.testing.expectEqual(@as(usize, 1), with_command.command.len);

    // An optional argument to a short option has to be attached.
    var attached = try parseArgs(allocator, &[_][]const u8{ "elev", "-C/tmp/draft" });
    defer attached.deinit(allocator);
    try std.testing.expectEqualStrings("/tmp/draft", attached.check_path);
}

test "a later bare check returns to the installed policy" {
    const allocator = std.testing.allocator;
    var options = try parseArgs(allocator, &[_][]const u8{ "elev", "-C/tmp/draft", "--check" });
    defer options.deinit(allocator);
    try std.testing.expect(options.check);
    try std.testing.expectEqualStrings(common.config_path, options.check_path);
    try std.testing.expect(options.owned_check_path == null);
}

test "import module tests" {
    _ = common;
    _ = config;
    _ = execution;
    _ = pam;
    _ = util;
}
