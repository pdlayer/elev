const std = @import("std");

pub const max_env_name_len: usize = 128;
pub const max_keepenv_value_len: usize = 1024;
pub const max_setenv_value_len: usize = 4096;

pub fn validEnvName(name: []const u8) bool {
    if (name.len == 0 or !(std.ascii.isAlphabetic(name[0]) or name[0] == '_')) return false;
    for (name[1..]) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '_')) return false;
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

/// Reject control chars, '/', and '%' in auto-inherited TERM/locale values.
pub fn isSafeInheritedValue(value: []const u8) bool {
    if (value.len > max_keepenv_value_len) return false;
    for (value) |ch| {
        if (ch < 0x20 or ch >= 0x7f or ch == '/' or ch == '%') return false;
    }
    return true;
}

pub fn isRepresentablePolicyValue(value: []const u8) bool {
    return value.len <= max_setenv_value_len and std.mem.indexOfScalar(u8, value, 0) == null;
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
