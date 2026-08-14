Implemented config extensions for argument patterns and SHA-256 command digests.

Changed files:
- `common.zig` — optional SHA-256 digest in a rule.
- `config.zig` — digest grammar/validation, pattern validation and matching, tests.
- `pattern.zig` — automatic literal/alternatives/glob/restricted-regex classification and full-argument matching.
- `execution.zig` — hash opened descriptor, constant-time comparison, Linux `execveat(..., AT_EMPTY_PATH)`, script rejection, tests.
- `elev.5`, `elev.7` — grammar, examples, limitations, and security guidance.

Preserved the existing uncommitted `PKGBUILD` and `build.zig` changes. Nothing was staged.

Validation:
- `zig build test --summary all`: 27/27 tests passed.
- `zig build --summary all`: succeeded.
- `git diff --check`: clean.
- Consulted installed Zig 0.16.0 std source for `Sha256`, `std.posix.read/openat`, and Linux `execveat`.

Open risks/questions:
- Digest execution is Linux-only because the implementation relies on `execveat` with `EMPTY_PATH`.
- Shebang scripts are deliberately rejected for digest rules; no unsafe pathname fallback occurs.
- Regex is intentionally restricted to literals, `.`, bracket classes, escaped literals, and `*`, `+`, `?`. Grouping and alternation are not supported.
- Pattern matching works byte-wise, not as Unicode character classes.
- The supplied `context.md` and `plan.md` files were absent; implementation followed the explicit task and inherited agreed plan.

Recommended next step: review the restricted regex semantics and Linux-only digest policy before release packaging.