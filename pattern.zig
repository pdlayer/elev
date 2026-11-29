const std = @import("std");

pub const Kind = enum { literal, alternatives, glob, regex };
pub const Error = error{InvalidPattern};

pub fn classify(text: []const u8) Kind {
    var escaped = false;
    var comma = false;
    var glob = false;
    for (text) |ch| {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (ch == '\\') {
            escaped = true;
            continue;
        }
        switch (ch) {
            '+', '|', '(', ')', '{', '}', '^', '$' => return .regex,
            '*', '?', '[' => glob = true,
            ',' => comma = true,
            else => {},
        }
    }
    if (glob) return .glob;
    if (comma) return .alternatives;
    return .literal;
}

pub fn validate(text: []const u8, kind: Kind) Error!void {
    switch (kind) {
        .literal, .alternatives => try validateEscapes(text),
        .glob => try validateGlob(text),
        .regex => try validateRegex(text),
    }
}

pub fn matches(text: []const u8, kind: Kind, value: []const u8) bool {
    return switch (kind) {
        .literal => literalMatch(text, value),
        .alternatives => alternativesMatch(text, value),
        .glob => globMatch(text, value),
        .regex => regexMatch(text, value),
    };
}

fn validateEscapes(text: []const u8) Error!void {
    var escaped = false;
    for (text) |ch| {
        if (escaped) escaped = false else if (ch == '\\') escaped = true;
    }
    if (escaped) return error.InvalidPattern;
}

fn literalMatch(text: []const u8, value: []const u8) bool {
    var p: usize = 0;
    var v: usize = 0;
    while (p < text.len) {
        if (text[p] == '\\') p += 1;
        if (p == text.len or v == value.len or text[p] != value[v]) return false;
        p += 1;
        v += 1;
    }
    return v == value.len;
}

fn alternativesMatch(text: []const u8, value: []const u8) bool {
    var start: usize = 0;
    var escaped = false;
    for (text, 0..) |ch, i| {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (ch == '\\') escaped = true else if (ch == ',') {
            if (literalMatch(std.mem.trim(u8, text[start..i], " \t"), value)) return true;
            start = i + 1;
        }
    }
    return literalMatch(std.mem.trim(u8, text[start..], " \t"), value);
}

fn classEnd(text: []const u8, start: usize) ?usize {
    var i = start + 1;
    if (i < text.len and (text[i] == '!' or text[i] == '^')) i += 1;
    if (i == text.len or text[i] == ']') return null;
    var escaped = false;
    while (i < text.len) : (i += 1) {
        if (escaped) escaped = false else if (text[i] == '\\') escaped = true else if (text[i] == ']') return i;
    }
    return null;
}

fn validateGlob(text: []const u8) Error!void {
    var i: usize = 0;
    while (i < text.len) {
        if (text[i] == '\\') {
            i += 1;
            if (i == text.len) return error.InvalidPattern;
        } else if (text[i] == '[') {
            i = classEnd(text, i) orelse return error.InvalidPattern;
        }
        i += 1;
    }
}

fn classMatches(class: []const u8, byte: u8) bool {
    var i: usize = 0;
    var negate = false;
    if (i < class.len and (class[i] == '!' or class[i] == '^')) {
        negate = true;
        i += 1;
    }
    var found = false;
    while (i < class.len) {
        var first = class[i];
        if (first == '\\' and i + 1 < class.len) {
            i += 1;
            first = class[i];
        }
        if (i + 2 < class.len and class[i + 1] == '-') {
            var last_index = i + 2;
            if (class[last_index] == '\\' and last_index + 1 < class.len) last_index += 1;
            if (first <= byte and byte <= class[last_index]) found = true;
            i = last_index + 1;
        } else {
            if (first == byte) found = true;
            i += 1;
        }
    }
    return if (negate) !found else found;
}

fn globMatch(text: []const u8, value: []const u8) bool {
    var p: usize = 0;
    var v: usize = 0;
    var star_after: ?usize = null;
    var star_value: usize = 0;
    while (v < value.len) {
        if (p < text.len and text[p] == '*') {
            while (p < text.len and text[p] == '*') p += 1;
            star_after = p;
            star_value = v;
        } else if (p < text.len and text[p] == '?' and value[v] != '/') {
            p += 1;
            v += 1;
        } else if (p < text.len and text[p] == '[') {
            const close = classEnd(text, p) orelse return false;
            if (value[v] != '/' and classMatches(text[p + 1 .. close], value[v])) {
                p = close + 1;
                v += 1;
            } else if (!retryGlob(star_after, &p, &star_value, &v, value)) return false;
        } else {
            var next = p;
            if (next < text.len and text[next] == '\\') next += 1;
            if (next < text.len and text[next] == value[v]) {
                p = next + 1;
                v += 1;
            } else if (!retryGlob(star_after, &p, &star_value, &v, value)) return false;
        }
    }
    while (p < text.len and text[p] == '*') p += 1;
    return p == text.len;
}

/// A wildcard never crosses a path separator: `*`, `?` and bracket classes match
/// inside one component only, as a shell glob does. Otherwise a pattern such as
/// /var/log/app/* would also accept /var/log/app/../../etc/shadow.
fn retryGlob(star_after: ?usize, p: *usize, star_value: *usize, v: *usize, value: []const u8) bool {
    const after = star_after orelse return false;
    if (star_value.* == value.len) return false;
    if (value[star_value.*] == '/') return false;
    star_value.* += 1;
    v.* = star_value.*;
    p.* = after;
    return true;
}

const Atom = struct { start: usize, end: usize, min: usize = 1, max: ?usize = 1 };

pub const max_pattern_len: usize = 1024;

fn nextAtom(text: []const u8, index: *usize) Error!Atom {
    var atom = Atom{ .start = index.*, .end = undefined };
    if (index.* >= text.len) return error.InvalidPattern;
    if (text[index.*] == '[') {
        const close = classEnd(text, index.*) orelse return error.InvalidPattern;
        index.* = close + 1;
    } else if (text[index.*] == '\\') {
        index.* += 1;
        if (index.* == text.len) return error.InvalidPattern;
        index.* += 1;
    } else switch (text[index.*]) {
        '(', ')', '|', '{', '}', '^', '$', '*', '+', '?' => return error.InvalidPattern,
        else => index.* += 1,
    }
    atom.end = index.*;
    if (index.* < text.len) switch (text[index.*]) {
        '*' => {
            atom.min = 0;
            atom.max = null;
            index.* += 1;
        },
        '+' => {
            atom.min = 1;
            atom.max = null;
            index.* += 1;
        },
        '?' => {
            atom.min = 0;
            atom.max = 1;
            index.* += 1;
        },
        else => {},
    };
    return atom;
}

fn validateRegex(text: []const u8) Error!void {
    var program: Program = undefined;
    try compile(text, &program);
}

fn atomMatches(atom: []const u8, byte: u8) bool {
    if (atom[0] == '[') return classMatches(atom[1 .. atom.len - 1], byte);
    if (atom[0] == '\\') return atom[1] == byte;
    return atom[0] == '.' or atom[0] == byte;
}

// A concatenation of atoms, matched by walking the value once and keeping the set
// of atoms it could currently be inside. The state set is bounded by the pattern,
// so an argument of any length is matched exactly.
const Repeat = enum { once, optional, star };

const Program = struct {
    text: []const u8 = &.{},
    start: [max_pattern_len]u16 = undefined,
    end: [max_pattern_len]u16 = undefined,
    repeat: [max_pattern_len]Repeat = undefined,
    len: usize = 0,

    fn atom(self: *const Program, index: usize) []const u8 {
        return self.text[self.start[index]..self.end[index]];
    }
};

const StateSet = std.StaticBitSet(max_pattern_len + 1);

fn compile(text: []const u8, out: *Program) Error!void {
    if (text.len > max_pattern_len) return error.InvalidPattern;
    out.* = .{ .text = text };
    var i: usize = 0;
    while (i < text.len) {
        const atom = try nextAtom(text, &i);
        // '+' is one mandatory repetition followed by any number of further ones.
        const repeats: []const Repeat = if (atom.max == null)
            if (atom.min == 0) &.{.star} else &.{ .once, .star }
        else if (atom.min == 0) &.{.optional} else &.{.once};
        for (repeats) |repeat| {
            if (out.len == max_pattern_len) return error.InvalidPattern;
            out.start[out.len] = @intCast(atom.start);
            out.end[out.len] = @intCast(atom.end);
            out.repeat[out.len] = repeat;
            out.len += 1;
        }
    }
}

/// A skippable atom only ever leads to the next one, so one forward sweep closes
/// the set.
fn closeSkippable(program: *const Program, states: *StateSet) void {
    for (0..program.len) |i| {
        if (states.isSet(i) and program.repeat[i] != .once) states.set(i + 1);
    }
}

fn regexMatch(text: []const u8, value: []const u8) bool {
    var program: Program = undefined;
    compile(text, &program) catch return false;
    var current = StateSet.empty;
    current.set(0);
    closeSkippable(&program, &current);
    for (value) |byte| {
        var next = StateSet.empty;
        var it = current.iterator(.{});
        while (it.next()) |state| {
            if (state == program.len) continue;
            if (!atomMatches(program.atom(state), byte)) continue;
            next.set(if (program.repeat[state] == .star) state else state + 1);
        }
        closeSkippable(&program, &next);
        if (next.findFirstSet() == null) return false;
        current = next;
    }
    return current.isSet(program.len);
}

test "classification, escaping, alternatives, and full matching" {
    try std.testing.expectEqual(Kind.literal, classify("nginx.service"));
    try std.testing.expectEqual(Kind.alternatives, classify("restart,reload"));
    try std.testing.expectEqual(Kind.glob, classify("app-*.service"));
    try std.testing.expectEqual(Kind.regex, classify("[0-9]+"));
    try std.testing.expectEqual(Kind.literal, classify("file\\*name"));
    try std.testing.expectEqual(Kind.literal, classify("a\\,b"));
    try std.testing.expect(matches("file\\*name", .literal, "file*name"));
    try std.testing.expect(matches("a\\,b", .literal, "a,b"));
    try std.testing.expect(matches("one,two", .alternatives, "two"));
    try std.testing.expect(matches("app-*.service", .glob, "app-api.service"));
    try std.testing.expect(!matches("app-*.service", .glob, "evil-app-api.service"));
    try std.testing.expect(matches("[0-9]+", .regex, "12345"));
    try std.testing.expect(!matches("[0-9]+", .regex, "12x"));
}

test "glob wildcards never cross a path separator" {
    try std.testing.expect(matches("/var/log/app/*", .glob, "/var/log/app/x.log"));
    try std.testing.expect(!matches("/var/log/app/*", .glob, "/var/log/app/../../etc/shadow"));
    try std.testing.expect(!matches("*", .glob, "a/b"));
    try std.testing.expect(!matches("?", .glob, "/"));
    try std.testing.expect(!matches("[!x]", .glob, "/"));
    try std.testing.expect(matches("a*b", .glob, "axxb"));
}

test "invalid escapes and classes fail validation" {
    try std.testing.expectError(error.InvalidPattern, validate("name\\", .literal));
    try std.testing.expectError(error.InvalidPattern, validate("app-[", .glob));
    try std.testing.expectError(error.InvalidPattern, validate("[0-9", .regex));
}

test "regex matching remains bounded on adversarial repetitions" {
    const value = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";
    try std.testing.expect(!matches("a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*c", .regex, value));
    try std.testing.expect(matches("a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", .regex, value));
}

test "unbounded atoms keep their semantics while scanning linearly" {
    try std.testing.expect(matches("a+b", .regex, "aaab"));
    try std.testing.expect(!matches("a+b", .regex, "b"));
    try std.testing.expect(matches("a*b", .regex, "b"));
    try std.testing.expect(matches("[0-9]+", .regex, "1234567890"));
    try std.testing.expect(!matches("[0-9]+", .regex, "12 34"));
    try std.testing.expect(matches(".+x", .regex, "anything-x"));
    try std.testing.expect(matches("a+a+b", .regex, "aab"));
    try std.testing.expect(!matches("a+a+b", .regex, "ab"));
    try std.testing.expect(matches("a?b+c", .regex, "bbc"));
    try std.testing.expect(matches("x+y?z+", .regex, "xxzz"));
}

test "a long argument against a repetitive pattern stays fast" {
    var pattern_buf: [1024]u8 = undefined;
    var index: usize = 0;
    while (index + 2 <= pattern_buf.len - 1) : (index += 2) {
        pattern_buf[index] = 'a';
        pattern_buf[index + 1] = '+';
    }
    pattern_buf[index] = 'b';
    const text = pattern_buf[0 .. index + 1];

    var value_buf: [4096]u8 = undefined;
    @memset(&value_buf, 'a');
    try std.testing.expectEqual(Kind.regex, classify(text));
    try validate(text, .regex);
    try std.testing.expect(!matches(text, .regex, &value_buf));
}

test "an argument longer than the pattern bound is still matched exactly" {
    var value: [8192]u8 = undefined;
    @memset(&value, 'a');
    try std.testing.expect(matches("a+", .regex, &value));
    try std.testing.expect(!matches("a+b", .regex, &value));
    value[4095] = 'x';
    try std.testing.expect(!matches("a+", .regex, &value));
    try std.testing.expect(matches("a+[x]a+", .regex, &value));
    try std.testing.expect(matches(".+", .regex, &value));
}

test "an overlong pattern is rejected instead of never matching" {
    const long = repeatPair(max_pattern_len / 2 + 1);
    try std.testing.expectEqual(Kind.regex, classify(long));
    try std.testing.expectError(error.InvalidPattern, validate(long, .regex));

    const limit = repeatPair(max_pattern_len / 2);
    try validate(limit, .regex);
    try std.testing.expect(matches(limit, .regex, &@as([600]u8, @splat('a'))));
}

fn repeatPair(comptime count: usize) *const [count * 2]u8 {
    return comptime blk: {
        var result: [count * 2]u8 = undefined;
        for (0..count) |i| {
            result[i * 2] = 'a';
            result[i * 2 + 1] = '+';
        }
        const value = result;
        break :blk &value;
    };
}
