# Task for reviewer

[Read from: /home/pdlayer/elev/plan.md, /home/pdlayer/elev/progress.md]

Review the uncommitted implementation in /home/pdlayer/elev for correctness and security.
Focus on parser ambiguity, pattern classifier/matcher correctness and pathological complexity, digest grammar, TOCTOU guarantees, fd lifecycle, privilege transitions, execveat semantics, script handling, portability, docs accuracy, and unintended changes (including pam.zig/build.zig/PKGBUILD).
Consult Zig 0.16.0 official docs or installed std source where API semantics matter.
Run tests or targeted checks if useful. Do not modify files. Return prioritized findings with exact file/line references; say explicitly if no blockers.

## Acceptance Contract
Acceptance level: attested
Completion is not accepted from prose alone. End with a structured acceptance report.

Criteria:
- criterion-1: Return concrete findings with file paths and severity when applicable

Required evidence: review-findings, residual-risks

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