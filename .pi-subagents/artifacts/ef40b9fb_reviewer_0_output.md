## Review

No changes were made. The requested `/home/pdlayer/elev/plan.md` and `progress.md` were absent; I reviewed the complete uncommitted diff and available worker record directly.

### Blockers

- **Blocker — release packaging omits the new source file.**  
  `config.zig:4` imports `pattern.zig`, but `PKGBUILD:11` does not include `pattern.zig` in `source=()`, and `PKGBUILD:12-29` consequently has no checksum for it. A clean Arch package build will fail when Zig resolves the missing import. The current checksum edits only update `build.zig`; checksums for modified `common.zig`, `config.zig`, `execution.zig`, `elev.5`, and `elev.7` are also stale (`PKGBUILD:13-14,16,20-21`) relative to their current contents.

### High severity

- **High — non-Linux builds are unconditionally rejected, despite documentation saying only digest rules are Linux-only.**  
  `execution.zig:358` places `@compileError` inside a runtime `if (digest_fd >= 0)`. Since the compiler analyzes that branch regardless of runtime configuration, any non-Linux build reaching this function fails at compile time. This conflicts with `elev.5:110`, which says only digest rules are unavailable outside Linux. Gate the implementation at compile time while leaving ordinary execution available, or reject digest rules at parse/runtime on unsupported platforms.

- **High — the restricted regex matcher has exponential worst-case complexity and attacker-controlled arguments can trigger it in a privileged process.**  
  `pattern.zig:188-201` recursively tries every repetition length for every quantified atom. Patterns such as `a*a*a*a*...b` against long `aaaa...` arguments produce combinatorial backtracking. Policy patterns are bounded indirectly by line length, but command arguments are not bounded here, so a permitted caller can cause severe CPU consumption before authentication/execution. Use a linear-time DP/NFA matcher or memoize `(pattern_offset, value_offset)` states.

### Medium severity

- **Medium — automatic classifier semantics make documented literal arguments unexpectedly invalid or broadened.**  
  `pattern.zig:14-27` treats every unescaped `+`, `^`, `$`, `(`, `)`, `{`, `}`, `*`, `?`, or `[` as pattern syntax, regardless of context. Thus common intended literals such as `C++` are classified as regex and rejected by `nextAtom` (`pattern.zig:155-157`); `file[1]` becomes a glob class; and `foo?bar`/`price$` cannot be expressed literally under the config tokenizer. This contradicts `elev.5:92-100`, which describes arguments “with no pattern metacharacters” as literals but does not document how to escape glob metacharacters, while glob matching itself has no escape handling. An explicit syntax discriminator or consistently implemented/documented escaping is needed.

- **Medium — pattern kind can change under characters that are otherwise literal, producing surprising policy broadening.**  
  Classification gives regex precedence (`pattern.zig:7-10`). Consequently a matcher like `foo*,bar+` is one regex, where comma and `*` have regex semantics, rather than comma alternatives or a glob; adding `+` anywhere changes interpretation of all other metacharacters. This is a parser/policy ambiguity and can silently grant a different argument set than the administrator intended. An explicit `glob:`/`regex:` grammar would avoid this class of ambiguity.

### Notes / verified behavior

- **Correct:** Digest grammar is narrowly constrained: only trailing `digest sha256:<64 hex>` after `cmd` is accepted (`config.zig:262-269`, `config.zig:278-279`, `config.zig:386-397`).
- **Correct:** Digest execution opens once with `NOFOLLOW`, verifies a regular file, hashes that descriptor, rejects shebang scripts, and passes the same descriptor to Linux `execveat(..., AT_EMPTY_PATH)` (`execution.zig:308-317`, `execution.zig:347-361`). Installed Zig 0.16.0 confirms `std.os.linux.execveat` returns the raw syscall result (`/usr/lib/zig/std/os/linux.zig:652-654`); reading `errno` afterward on failure is appropriate.
- **Correct:** The executable descriptor remains open through privilege drop and FD cleanup (`execution.zig:352-361`), while the status pipe remains available to report execution failure. On successful ELF execution, `CLOEXEC` closes the digest FD.
- **Correct:** Digest verification occurs before `initgroups`/`setgid`/`setuid` (`execution.zig:347-355`), which is necessary to open root-owned executables; no privileged pathname reopen occurs after hashing.
- **Note:** The same-open-file guarantee protects against pathname replacement, but not concurrent in-place writes to the opened inode after hashing. The docs’ wording at `elev.7` is somewhat stronger than this nuance; a writable executable could change between final hash read and kernel image loading.
- **Note:** `openDigestCommand` deliberately rejects final symlinks (`execution.zig:309`), matching `elev.5:107-109`, but this is a compatibility restriction administrators should understand.
- **Note:** `pam.zig` was not modified. `build.zig:21` independently enables PIE; this is security-positive on supported targets, but is unrelated to the feature. `.pi-subagents/` is untracked orchestration material and should not be packaged or committed.
- **Note:** The digest test uses a fixed `/tmp/elev-digest-test` path (`execution.zig:448-464`), making parallel test runs collide and allowing pre-creation by another local user. It currently catches open failure by skipping the test, so that coverage can silently disappear. Use a unique temporary directory/file.
- **Residual risk:** A full non-Linux portability validation was not possible because cross-building first failed in the PAM dependency for lack of target PAM libraries. The unconditional `@compileError` remains evident by source inspection.
- **Residual risk:** No integration test actually forks and executes a digest-bound ELF descriptor through the privilege-transition path; unit coverage only tests hashing/opening/script rejection.

No blocker was found in the Linux descriptor lifecycle, privilege transition ordering, or raw `execveat` failure handling. There **is** a release blocker in `PKGBUILD`.