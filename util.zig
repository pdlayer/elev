const std = @import("std");

pub fn validEnvName(name: []const u8) bool {
    if (name.len == 0 or !isNameStart(name[0])) return false;
    for (name[1..]) |ch| {
        if (!isNameContinue(ch)) return false;
    }
    return true;
}

pub fn isSafeKeepenvName(name: []const u8) bool {
    if (!validEnvName(name)) return false;
    return std.mem.eql(u8, name, "TERM") or
        std.mem.eql(u8, name, "LANG") or
        std.mem.eql(u8, name, "LANGUAGE") or
        std.mem.startsWith(u8, name, "LC_");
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

test "only the current safe keepenv family is accepted" {
    try std.testing.expect(isSafeKeepenvName("TERM"));
    try std.testing.expect(isSafeKeepenvName("LANG"));
    try std.testing.expect(isSafeKeepenvName("LC_ALL"));
    try std.testing.expect(!isSafeKeepenvName("PATH"));
    try std.testing.expect(!isSafeKeepenvName("LD_PRELOAD"));
}
