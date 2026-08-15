const std = @import("std");
const common = @import("common.zig");
const config = @import("config.zig");
const execution = @import("execution.zig");
const pam = @import("pam.zig");
const util = @import("util.zig");

const c = @cImport({
    @cInclude("getopt.h");
    @cInclude("pwd.h");
    @cInclude("unistd.h");
});

const Options = struct {
    target_user: []const u8 = "root",
    owned_target_user: ?[]u8 = null,
    reset_timestamp: bool = false,
    reset_all_timestamps: bool = false,
    non_interactive: bool = false,
    command: []const []const u8 = &.{},

    fn deinit(self: *Options, allocator: std.mem.Allocator) void {
        if (self.owned_target_user) |value| allocator.free(value);
    }
};

const CliError = error{
    MissingCommand,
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
    _ = init.minimal.environ;
    var args_it = std.process.Args.Iterator.init(init.minimal.args);
    var argv = std.ArrayList([]const u8).empty;
    defer argv.deinit(allocator);
    while (args_it.next()) |arg| try argv.append(allocator, arg);

    var options = parseArgs(allocator, argv.items) catch |err| {
        const stderr = std.Io.File.stderr();
        switch (err) {
            error.MissingCommand => try writeAll(init.io, stderr, "elev: missing command\n"),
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

    _ = util;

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
    if (options.reset_timestamp) pam.resetPersistence(init.io, allocator, current_user) catch std.process.exit(1);
    if (options.reset_all_timestamps) pam.resetAllPersistence(init.io, allocator, current_user) catch std.process.exit(1);
    if ((options.reset_timestamp or options.reset_all_timestamps) and options.command.len == 0) return;

    var context = common.Context.init(allocator, options.target_user, options.command) catch |err| {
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

    var rules = config.parseConfig(allocator, common.config_path) catch |err| {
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
        common.audit.record(.{
            .kind = "denied",
            .user = context.user,
            .target = context.target_name,
            .tty = tty,
            .command = context.command,
            .detail = "deny rule",
        });
        try writeAll(init.io, std.Io.File.stderr(), "elev: access denied\n");
        std.process.exit(1);
    }

    const scope_data = pam.serializeCacheScope(allocator, &context, match) catch {
        try writeAll(init.io, std.Io.File.stderr(), "elev: calloc\n");
        std.process.exit(1);
    };
    defer allocator.free(scope_data);
    var scope_buffer: [17]u8 = undefined;
    const scope = pam.buildCacheScope(scope_data, &scope_buffer);
    var session = pam.authenticate(init.io, allocator, context.user, scope, scope_data, match.nopass, match.persist, options.non_interactive) catch |err| {
        const stderr = std.Io.File.stderr();
        switch (err) {
            error.PasswordRequired => {
                common.audit.record(.{
                    .kind = "password required",
                    .user = context.user,
                    .target = context.target_name,
                    .tty = tty,
                    .command = context.command,
                });
                try writeAll(init.io, stderr, "elev: a password is required\n");
            },
            error.AuthenticationCoordinationFailed => {
                common.audit.record(.{
                    .kind = "auth coordination failed",
                    .user = context.user,
                    .target = context.target_name,
                    .tty = tty,
                    .command = context.command,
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

fn parseArgs(allocator: std.mem.Allocator, args: []const []const u8) CliError!Options {
    var z_args = std.ArrayList([:0]u8).empty;
    defer {
        for (z_args.items) |arg| allocator.free(arg);
        z_args.deinit(allocator);
    }
    var c_argv = std.ArrayList([*c]u8).empty;
    defer c_argv.deinit(allocator);
    for (args) |arg| {
        const z = allocator.dupeZ(u8, arg) catch return error.OutOfMemory;
        z_args.append(allocator, z) catch return error.OutOfMemory;
        c_argv.append(allocator, z.ptr) catch return error.OutOfMemory;
    }
    c_argv.append(allocator, null) catch return error.OutOfMemory;

    var result = Options{};
    errdefer result.deinit(allocator);
    c.optind = 1;
    c.opterr = 1;
    const long_options = [_]c.struct_option{
        .{ .name = "help", .has_arg = c.no_argument, .flag = null, .val = 'h' },
        .{ .name = "version", .has_arg = c.no_argument, .flag = null, .val = 'v' },
        .{ .name = "user", .has_arg = c.required_argument, .flag = null, .val = 'u' },
        .{ .name = "non-interactive", .has_arg = c.no_argument, .flag = null, .val = 'n' },
        .{ .name = "reset-timestamp", .has_arg = c.no_argument, .flag = null, .val = 'k' },
        .{ .name = "reset-all-timestamps", .has_arg = c.no_argument, .flag = null, .val = 'K' },
        .{ .name = null, .has_arg = 0, .flag = null, .val = 0 },
    };
    while (true) {
        const ch = c.getopt_long(@intCast(args.len), c_argv.items.ptr, "+nu:vhkK", &long_options, null);
        if (ch == -1) break;
        switch (ch) {
            'k' => result.reset_timestamp = true,
            'K' => result.reset_all_timestamps = true,
            'n' => result.non_interactive = true,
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
    result.command = args[@intCast(c.optind)..];
    if (result.command.len == 0 and !result.reset_timestamp and !result.reset_all_timestamps)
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
            "  -n, --non-interactive       Never prompt; fail if a password is needed.\n" ++
            "  -k, --reset-timestamp       Drop the current TTY authentication cache.\n" ++
            "  -K, --reset-all-timestamps  Drop all authentication caches for this user.\n",
    );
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

test "import module tests" {
    _ = common;
    _ = config;
    _ = execution;
    _ = pam;
    _ = util;
}
