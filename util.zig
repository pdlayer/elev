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

pub fn isForbiddenEnvName(name: []const u8) bool {
    const exact = [_][]const u8{
        "ARGV0",             "BASHOPTS",            "BASH_ENV",                "CDPATH",            "CHARSET",          "ENV",                     "FPATH",
        "GCC_EXEC_PREFIX",   "GCONV_PATH",          "GEM_HOME",                "GEM_PATH",          "GETCONF_DIR",      "GIT_CONFIG",              "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS",   "GIT_CONFIG_SYSTEM", "GIT_EXEC_PATH",    "GLIBC_TUNABLES",          "HOSTALIASES",
        "IFS",               "INPUTRC",             "INSIDE_EMACS",            "JAVA_TOOL_OPTIONS", "LESSCLOSE",        "LESSOPEN",                "LOCALDOMAIN",
        "LPATH",             "LUA_CPATH",           "LUA_INIT",                "LUA_INIT_5_1",      "LUA_INIT_5_2",     "LUA_INIT_5_3",            "LUA_INIT_5_4",
        "LUA_PATH",          "MALLOC_ARENA_MAX",    "MALLOC_CHECK_",           "MALLOC_CONF",       "MALLOC_TRACE",     "NLSPATH",                 "NODE_OPTIONS",
        "PERL5DB",           "PERL5LIB",            "PERL5OPT",                "PERLLIB",           "PYTHONBREAKPOINT", "PYTHONDONTWRITEBYTECODE", "PYTHONHOME",
        "PYTHONINSPECT",     "PYTHONPATH",          "PYTHONPROFILEIMPORTTIME", "PYTHONSTARTUP",     "PYTHONUSERBASE",   "RBENV_DIR",               "RBENV_HOOK_PATH",
        "RBENV_ROOT",        "RES_OPTIONS",         "RUBYLIB",                 "RUBYOPT",           "TERMINFO",         "TERMINFO_DIRS",           "TERMPATH",
        "TMPDIR",            "XDG_CONFIG_DIRS",     "XDG_DATA_DIRS",           "ZDOTDIR",
    };
    for (exact) |forbidden| if (std.mem.eql(u8, name, forbidden)) return true;
    const prefixes = [_][]const u8{
        "BASH_FUNC_", "DYLD_", "LD_", "LIBPATH", "LOCPATH", "MALLOC_", "PERLIO_", "PYTHON", "RUBY",
    };
    for (prefixes) |prefix| if (std.mem.startsWith(u8, name, prefix)) return true;
    return false;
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

test "loader and runtime injection variables remain forbidden to setenv" {
    try std.testing.expect(isForbiddenEnvName("LD_PRELOAD"));
    try std.testing.expect(isForbiddenEnvName("DYLD_INSERT_LIBRARIES"));
    try std.testing.expect(isForbiddenEnvName("PYTHONPATH"));
    try std.testing.expect(isForbiddenEnvName("BASH_FUNC_x"));
    try std.testing.expect(!isForbiddenEnvName("PATH"));
    try std.testing.expect(!isForbiddenEnvName("HOME"));
}
