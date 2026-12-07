const std = @import("std");
const pam = @import("pam");
const auth = @import("auth.zig");

const c = auth.c;
const Error = auth.Error;

const AppState = struct {
    io: std.Io,
    user: [:0]u8,
    non_interactive: bool = false,
    refused_prompt: bool = false,
    no_terminal: bool = false,
};

const PamClient = pam.Pam(AppState);

fn respondPrompt(app: *AppState, prompt: anytype, echo: bool, text: [*:0]const u8) anyerror!void {
    if (app.non_interactive) {
        app.refused_prompt = true;
        return error.PromptRefused;
    }
    if (!auth.hasPromptTerminal()) {
        app.no_terminal = true;
        return error.Abort;
    }
    var answer = auth.readLine(echo, text) orelse return error.Abort;
    defer answer.deinit();
    try prompt.respond(answer.bytes);
}

fn conversation(_: std.mem.Allocator, messages: pam.Messages, app: *AppState) anyerror!void {
    var it = messages.iter();
    while (try it.next()) |message| switch (message) {
        .prompt_echo_off => |prompt| {
            var prompt_buf: [4096]u8 = undefined;
            const text = if (std.mem.eql(u8, prompt.message, "Password: ") or std.mem.eql(u8, prompt.message, "Password:"))
                try std.mem.printSentinel(&prompt_buf, "Password for {s}: ", .{app.user}, 0)
            else
                try std.mem.printSentinel(&prompt_buf, "{s}", .{prompt.message}, 0);
            try respondPrompt(app, prompt, false, text.ptr);
        },
        .prompt_echo_on => |prompt| {
            const prompt_z = try std.heap.c_allocator.dupeSentinel(u8, prompt.message, 0);
            defer std.heap.c_allocator.free(prompt_z);
            try respondPrompt(app, prompt, true, prompt_z.ptr);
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

    pub fn deinit(self: *Session) void {
        if (self.closed) return;
        self.closed = true;
        self.client.deinit();
        self.allocator.free(self.app.user);
        self.allocator.destroy(self.state);
        self.allocator.destroy(self.app);
    }
};

pub fn envMap(session: *Session) !std.process.Environ.Map {
    return session.client.createEnvListMap();
}

const AuthFlow = struct {
    client: *PamClient,
    app: *AppState,
    user: [*:0]const u8,
    target: [:0]const u8,
    key: [*:0]const u8,
    data: []const u8,
    persist: c_long,

    pub fn persistValid(self: *AuthFlow) bool {
        return self.persist != 0 and auth.checkPersist(self.user, self.key, self.data, self.persist);
    }

    fn authFailure(self: *AuthFlow) Error {
        if (self.app.no_terminal) return error.TerminalRequired;
        return if (self.app.refused_prompt) error.PasswordRequired else error.AuthenticationFailed;
    }

    pub fn finish(self: *AuthFlow, skip_authenticate: bool) Error!void {
        if (!skip_authenticate) self.client.authenticate(.{}) catch return self.authFailure();
        self.client.accountMgmt(.{}) catch return error.AuthenticationFailed;
        self.client.setItem(.{ .user = self.target }) catch return error.AuthenticationFailed;
        self.client.setCred(.{ .action = .establish }) catch return error.AuthenticationFailed;
        self.client.openSession(.{}) catch return error.AuthenticationFailed;
        if (self.persist != 0) try auth.updatePersist(self.user, self.key, self.data);
    }
};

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
    if (auth.controllingTtyPath(&tty)) |tty_z| {
        client.setItem(.{ .tty = tty_z }) catch return error.AuthenticationFailed;
    }
    var flow = AuthFlow{
        .client = &client,
        .app = app,
        .user = user_z.ptr,
        .target = target_z,
        .key = key_z.ptr,
        .data = data,
        .persist = auth.persistenceForRule(nopass, persist),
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
    return .{ .allocator = allocator, .app = app, .state = state, .client = client };
}
