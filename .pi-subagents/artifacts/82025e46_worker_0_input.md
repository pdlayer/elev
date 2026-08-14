# Task for worker

[Read from: /home/pdlayer/elev/context.md, /home/pdlayer/elev/plan.md]

You are a delegated subagent running from a fork of the parent session. Treat the inherited conversation as reference-only context, not a live thread to continue. Do not continue or answer prior messages as if they are waiting for a reply. Your sole job is to execute the task below and return a focused result for that task using your tools.

Task:
Fix the reviewed implementation in /home/pdlayer/elev.
Required fixes:
1. Add pattern.zig to PKGBUILD source/checksum and regenerate all affected checksums without clobbering the user's prior PKGBUILD/build.zig changes.
2. Make ordinary non-Linux builds possible; digest use may be rejected safely on unsupported OS, but no unconditional compile failure for the whole program.
3. Replace exponential regex backtracking with bounded linear/polynomial matching (NFA/DP/memoization) suitable for a setuid program.
4. Resolve automatic-classification literal ambiguity while keeping the user-required clean syntax examples app-*.service (glob) and [0-9]+ (regex), with no re:/glob: prefixes. Add a coherent escape mechanism and document it. Preserve comma alternatives predictably. Do not revert to explicit prefixes.
5. Use a unique safe temp path for digest tests so coverage cannot silently skip.
6. Recheck docs and add adversarial tests for complexity/classification/escaping.
7. Consult Zig 0.16.0 official docs or installed std source for APIs used.
Run zig fmt, zig build test --summary all, zig build --summary all, git diff --check, and packaging-relevant validation. Do not commit. Remove no user files and do not touch .pi-subagents.

## Acceptance Contract
Acceptance level: checked
Completion is not accepted from prose alone. End with a structured acceptance report.

Criteria:
- criterion-1: Return concrete findings with file paths and severity when applicable

Required evidence: changed-files, tests-added, commands-run, residual-risks, no-staged-files, validation-output, diff-summary

Finish with a fenced JSON block tagged `acceptance-report` in this shape:
Use empty arrays when no items apply; array fields contain strings unless object entries are shown.
`criteriaSatisfied[].status` must be exactly one of: satisfied, not-satisfied, not-applicable.
`commandsRun[].result` must be exactly one of: passed, failed, not-run.
`manualNotes` and `notes` are optional strings; an empty string means no note and does not satisfy `manual-notes` evidence.
```acceptance-report
{
  "criteriaSatisfied": [
    {
      "id": "criterion-1",
      "status": "satisfied",
      "evidence": "specific proof"
    }
  ],
  "changedFiles": [
    "src/file.ts"
  ],
  "testsAddedOrUpdated": [
    "test/file.test.ts"
  ],
  "commandsRun": [
    {
      "command": "command",
      "result": "passed",
      "summary": "short result"
    }
  ],
  "validationOutput": [
    "validation output or concise summary"
  ],
  "residualRisks": [
    "none"
  ],
  "noStagedFiles": true,
  "diffSummary": "short description of the diff",
  "reviewFindings": [
    "blocker: file.ts:12 - issue found, or no blockers"
  ],
  "manualNotes": "anything else the parent should know"
}
```