const std = @import("std");

/// Upper bound for an environment variable name accepted from the policy file.
/// Enforced during configuration parsing so no later stage has to deal with
/// names it cannot represent.
pub const max_env_name_len: usize = 128;
/// Upper bound for a caller-supplied value that elev is willing to forward
/// through `keepenv` or PAM.
pub const max_keepenv_value_len: usize = 1024;
/// Upper bound for a caller-supplied value copied by an explicit `setenv`
/// request.
pub const max_setenv_value_len: usize = 4096;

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

/// Values inherited from the caller through `keepenv` or PAM reach locale and
/// terminfo lookups in the privileged child, which is no longer AT_SECURE once
/// the target identity has been assumed. Anything that could name a file or
/// carry a format directive is refused.
pub fn isSafeKeepenvValue(value: []const u8) bool {
    if (value.len > max_keepenv_value_len) return false;
    for (value) |ch| {
        if (ch < 0x20 or ch >= 0x7f) return false;
        if (ch == '/' or ch == '%') return false;
    }
    return true;
}

/// Values copied by an explicit `setenv` request keep their contents, but must
/// still be a single printable line of bounded length.
pub fn isSafeSetenvValue(value: []const u8) bool {
    if (value.len > max_setenv_value_len) return false;
    for (value) |ch| {
        if (ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

/// Names that elev refuses to set at all: loader, interpreter, and library
/// module search paths, plus anything else that turns a privileged program into
/// an arbitrary code loader.
pub fn isForbiddenEnvName(name: []const u8) bool {
    const exact = [_][]const u8{
        "ARGV0",         "BASHOPTS",       "BASH_ENV",           "BASH_XTRACEFD",               "CDPATH",
        "CHARSET",       "CLASSPATH",      "ENV",                "FPATH",                       "GCC_EXEC_PREFIX",
        "GETCONF_DIR",   "HISTFILE",       "HOSTALIASES",        "IFS",                         "INPUTRC",
        "INSIDE_EMACS",  "LESSCLOSE",      "LESSOPEN",           "LOCALDOMAIN",                 "LPATH",
        "NLSPATH",       "PROMPT_COMMAND", "PS4",                "RES_OPTIONS",                 "SHELLOPTS",
        "TERMCAP",       "TZ",             "TZDIR",              "XDG_CONFIG_DIRS",             "XDG_DATA_DIRS",
        "ZDOTDIR",       "TMPDIR",         "GLIBC_TUNABLES",     "GCONV_PATH",                  "NODE_OPTIONS",
        "NODE_PATH",     "OPENSSL_CONF",   "OPENSSL_ENGINES",    "OPENSSL_MODULES",             "GTK_MODULES",
        "GTK_PATH",      "GIO_MODULE_DIR", "QT_PLUGIN_PATH",     "QT_QPA_PLATFORM_PLUGIN_PATH", "SSL_CERT_DIR",
        "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE",
    };
    for (exact) |forbidden| if (std.mem.eql(u8, name, forbidden)) return true;
    const prefixes = [_][]const u8{
        "BASH_FUNC_", "DYLD_",    "LD_",   "LIBPATH", "LOCPATH", "MALLOC_", "PERLIO_",    "PERL5",
        "PERLLIB",    "PYTHON",   "RUBY",  "LUA_",    "GEM_",    "RBENV_",  "GIT_CONFIG", "GIT_EXEC",
        "TERMINFO",   "TERMPATH", "JAVA_", "_JAVA",   "KRB5_",
    };
    for (prefixes) |prefix| if (std.mem.startsWith(u8, name, prefix)) return true;
    return false;
}

/// Names that may be set to a literal value by policy, but must never inherit
/// the caller's value: they steer which files and helper programs the
/// privileged command reaches.
pub fn isCallerValueForbiddenName(name: []const u8) bool {
    const exact = [_][]const u8{
        "PATH",            "HOME",   "SHELL", "USER",     "LOGNAME",
        "EDITOR",          "VISUAL", "PAGER", "MANPAGER", "MANPATH",
        "PKG_CONFIG_PATH",
    };
    for (exact) |forbidden| if (std.mem.eql(u8, name, forbidden)) return true;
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

test "shell tracing, module loading, and file clobber targets are forbidden" {
    for ([_][]const u8{
        "SHELLOPTS",         "PS4",          "BASH_XTRACEFD", "HISTFILE",
        "PROMPT_COMMAND",    "OPENSSL_CONF", "GTK_MODULES",   "QT_PLUGIN_PATH",
        "GIO_MODULE_DIR",    "NODE_PATH",    "CLASSPATH",     "_JAVA_OPTIONS",
        "JAVA_TOOL_OPTIONS", "KRB5_CONFIG",  "TZ",            "TERMCAP",
        "PERL5LIB",          "LUA_PATH",     "GEM_HOME",      "TERMINFO_DIRS",
    }) |name| {
        std.testing.expect(isForbiddenEnvName(name)) catch |err| {
            std.debug.print("expected forbidden: {s}\n", .{name});
            return err;
        };
    }
}

test "caller values may not be copied into path and helper variables" {
    try std.testing.expect(isCallerValueForbiddenName("PATH"));
    try std.testing.expect(isCallerValueForbiddenName("HOME"));
    try std.testing.expect(isCallerValueForbiddenName("EDITOR"));
    try std.testing.expect(!isCallerValueForbiddenName("TERM"));
    try std.testing.expect(!isCallerValueForbiddenName("DISPLAY"));
}

test "inherited values reject paths, formats, and control bytes" {
    try std.testing.expect(isSafeKeepenvValue("xterm-256color"));
    try std.testing.expect(isSafeKeepenvValue("en_US.UTF-8"));
    try std.testing.expect(!isSafeKeepenvValue("../../tmp/evil"));
    try std.testing.expect(!isSafeKeepenvValue("%s%s"));
    try std.testing.expect(!isSafeKeepenvValue("a\nb"));
    try std.testing.expect(!isSafeKeepenvValue("x" ** (max_keepenv_value_len + 1)));

    try std.testing.expect(isSafeSetenvValue("/caller/bin:/usr/bin"));
    try std.testing.expect(!isSafeSetenvValue("a\tb\x00" ++ "c"));
    try std.testing.expect(!isSafeSetenvValue("x" ** (max_setenv_value_len + 1)));
}
