# Task for worker

[Read from: /home/pdlayer/elev/context.md, /home/pdlayer/elev/plan.md]

You are a delegated subagent running from a fork of the parent session. Treat the inherited conversation as reference-only context, not a live thread to continue. Do not continue or answer prior messages as if they are waiting for a reply. Your sole job is to execute the task below and return a focused result for that task using your tools.

Task:
Implement the agreed elev config extensions in /home/pdlayer/elev:
- Preserve the existing OpenDoas-like one-line readable grammar.
- Add argument matching with automatic literal / glob / regex classification: app-*.service is glob; [0-9]+ is regex; full-argument matching; preserve current comma literal alternatives where unambiguous.
- Add command digest syntax: permit user as root cmd /path [args...] digest sha256:<64 hex>.
- Digest execution must avoid TOCTOU: hash an opened fd and execute that fd where Zig/Linux APIs permit. Be explicit and safe for scripts/portability.
- Update tests and elev.5/elev.7.
- Inspect current source thoroughly and preserve the user's existing uncommitted PKGBUILD/build.zig changes.
- Mandatory: consult official Zig 0.16.0 std documentation at https://ziglang.org/documentation/0.16.0/std/ and/or the installed Zig 0.16.0 std source for every API used; do not rely on older Zig APIs.
- Run zig build test and relevant builds.
Return changed files, validation output, and residual risks. Do not commit.

## Acceptance Contract
Acceptance level: checked
Completion is not accepted from prose alone. End with a structured acceptance report.

Criteria:
- criterion-1: Implement the requested change without widening scope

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