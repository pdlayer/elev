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
        } else if (p < text.len and text[p] == '?') {
            p += 1;
            v += 1;
        } else if (p < text.len and text[p] == '[') {
            const close = classEnd(text, p) orelse return false;
            if (classMatches(text[p + 1 .. close], value[v])) {
                p = close + 1;
                v += 1;
            } else if (!retryGlob(star_after, &p, &star_value, &v, value.len)) return false;
        } else {
            var next = p;
            if (next < text.len and text[next] == '\\') next += 1;
            if (next < text.len and text[next] == value[v]) {
                p = next + 1;
                v += 1;
            } else if (!retryGlob(star_after, &p, &star_value, &v, value.len)) return false;
        }
    }
    while (p < text.len and text[p] == '*') p += 1;
    return p == text.len;
}

fn retryGlob(star_after: ?usize, p: *usize, star_value: *usize, v: *usize, value_len: usize) bool {
    const after = star_after orelse return false;
    if (star_value.* == value_len) return false;
    star_value.* += 1;
    v.* = star_value.*;
    p.* = after;
    return true;
}

const Atom = struct { start: usize, end: usize, min: usize = 1, max: ?usize = 1 };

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
    var i: usize = 0;
    while (i < text.len) _ = try nextAtom(text, &i);
}

fn atomMatches(atom: []const u8, byte: u8) bool {
    if (atom[0] == '[') return classMatches(atom[1 .. atom.len - 1], byte);
    if (atom[0] == '\\') return atom[1] == byte;
    return atom[0] == '.' or atom[0] == byte;
}

// The restricted regex is a concatenation of atoms. Dynamic programming keeps
// only reachable argument offsets, and an unbounded atom scans each byte of the
// argument at most once per atom, so matching is O(pattern_atoms * value.len)
// and cannot be pushed into quadratic behaviour by a repetitive pattern.
fn regexMatch(text: []const u8, value: []const u8) bool {
    if (value.len > 4096 or text.len > 4096) return false;
    var current: [4097]bool = [_]bool{false} ** 4097;
    var next: [4097]bool = [_]bool{false} ** 4097;
    current[0] = true;
    var p: usize = 0;
    while (p < text.len) {
        const atom = nextAtom(text, &p) catch return false;
        @memset(next[0 .. value.len + 1], false);
        var covered: ?usize = null;
        for (0..value.len + 1) |start| {
            if (!current[start]) continue;
            if (atom.min == 0) next[start] = true;
            // An unbounded atom consumes a maximal run of matching bytes. A run
            // that starts inside an already scanned run ends at the same byte,
            // so every offset it would mark is marked already.
            if (atom.max == null) {
                if (covered) |limit| {
                    if (start <= limit) continue;
                }
            }
            var end = start;
            while (end < value.len and atomMatches(text[atom.start..atom.end], value[end]) and (atom.max == null or end - start < atom.max.?)) {
                end += 1;
                if (end - start >= atom.min) next[end] = true;
            }
            if (atom.max == null) covered = end;
        }
        current = next;
    }
    return current[value.len];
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
