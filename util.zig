const std = @import("std");

pub const max_env_name_len: usize = 128;
pub const max_keepenv_value_len: usize = 1024;
pub const max_setenv_value_len: usize = 4096;

pub fn validEnvName(name: []const u8) bool {
    if (name.len == 0 or !isNameStart(name[0])) return false;
    for (name[1..]) |ch| {
        if (!isNameContinue(ch)) return false;
    }
    return true;
}

pub fn isPamEnvName(name: []const u8) bool {
    if (!validEnvName(name)) return false;
    return std.mem.eql(u8, name, "TERM") or
        std.mem.eql(u8, name, "LANG") or
        std.mem.eql(u8, name, "LANGUAGE") or
        std.mem.startsWith(u8, name, "LC_");
}

/// TERM and locale values imported automatically or from PAM reach lookup
/// machinery, so anything that could name a file or carry a format directive is
/// refused.
pub fn isSafeInheritedValue(value: []const u8) bool {
    if (value.len > max_keepenv_value_len) return false;
    for (value) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return false;
        if (ch == '/' or ch == '%') return false;
    }
    return true;
}

/// An administrator-requested value only needs to fit the bounded environment
/// representation. Zig slices cannot contain an embedded terminator when they
/// come from the process environment or the line-oriented policy parser.
pub fn isRepresentablePolicyValue(value: []const u8) bool {
    return value.len <= max_setenv_value_len and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn isNameStart(ch: u8) bool {
    return std.ascii.isAlphabetic(ch) or ch == '_';
}

fn isNameContinue(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '_';
}

test "environment variable name validation matches C behavior" {
    try std.testing.expect(validEnvName("TERM"));
    try std.testing.expect(validEnvName("_ELEV"));
    try std.testing.expect(!validEnvName(""));
    try std.testing.expect(!validEnvName("1BAD"));
    try std.testing.expect(!validEnvName("BAD-NAME"));
}

test "PAM names remain narrow while explicit names use normal validation" {
    try std.testing.expect(validEnvName("PATH"));
    try std.testing.expect(validEnvName("LD_PRELOAD"));
    try std.testing.expect(validEnvName("PYTHONPATH"));

    try std.testing.expect(isPamEnvName("TERM"));
    try std.testing.expect(isPamEnvName("LANGUAGE"));
    try std.testing.expect(isPamEnvName("LC_TIME"));
    try std.testing.expect(!isPamEnvName("PATH"));
    try std.testing.expect(!isPamEnvName("LD_PRELOAD"));
}

test "automatic and PAM values stay narrow while policy values are neutral" {
    try std.testing.expect(isSafeInheritedValue("xterm-256color"));
    try std.testing.expect(isSafeInheritedValue("en_US.UTF-8"));
    try std.testing.expect(!isSafeInheritedValue("../../tmp/evil"));
    try std.testing.expect(!isSafeInheritedValue("%s%s"));
    try std.testing.expect(!isSafeInheritedValue("a\nb"));
    try std.testing.expect(!isSafeInheritedValue(&@as([max_keepenv_value_len + 1]u8, @splat('x'))));

    try std.testing.expect(isRepresentablePolicyValue("/caller/bin:/usr/bin"));
    try std.testing.expect(isRepresentablePolicyValue("line\nbreak\t%value"));
    try std.testing.expect(!isRepresentablePolicyValue("a\x00b"));
    try std.testing.expect(!isRepresentablePolicyValue(&@as([max_setenv_value_len + 1]u8, @splat('x'))));
}
