Implemented the reviewed fixes for pattern matching, digest portability, packaging, documentation, and tests.

Changed files:
- `pattern.zig`
- `execution.zig`
- `elev.5`
- `PKGBUILD`
- Existing feature changes remain in `common.zig`, `config.zig`, `elev.7`, and user-modified `build.zig`.

Key fixes:
- Replaced recursive exponential regex backtracking with bounded dynamic programming.
- Added backslash escaping without `re:`/`glob:` prefixes:
  - `app-*.service` remains a glob.
  - `[0-9]+` remains a regex.
  - `file\*name` is literal `file*name`.
  - `a\,b` is one literal argument, while `a,b` remains alternatives.
- Removed unconditional non-Linux compile error; unsupported digest execution now fails safely at runtime.
- Digest test now uses `std.testing.tmpDir` and exclusive file creation.
- Added `pattern.zig` to `PKGBUILD` and regenerated all 19 checksums.
- Consulted installed Zig 0.16 standard-library source for `std.testing.tmpDir` and `std.os.linux.execveat`.

Validation:
- Native unit tests: 28/28 passed.
- Native build passed.
- All package source checksums passed.
- `zig fmt --check` passed.
- `bash -n PKGBUILD` passed.
- `git diff --check` passed.
- FreeBSD cross-build reached PAM dependency translation and failed because no FreeBSD PAM system library/sysroot is installed; importantly, there is no longer a digest-related unconditional compile failure.

Open risks:
- Regex DP uses fixed 4097-entry state buffers and rejects patterns or values longer than 4096 bytes.
- Full non-Linux linking still requires the corresponding PAM library/sysroot.
- `context.md` and `plan.md` were requested but absent from `/home/pdlayer/elev`.
- `.pi-subagents/` was left untouched as required.

Recommended next step: review the clean-syntax escape semantics and, if accepted, test a native BSD build in an environment with PAM development files.