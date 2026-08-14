# Task for reviewer

[Read from: /home/pdlayer/elev/plan.md, /home/pdlayer/elev/progress.md]

Perform an independent adversarial security audit of the uncommitted elev changes in /home/pdlayer/elev. This is a setuid privilege-escalation utility, so assume hostile local users and fail closed.
Audit the actual diff and surrounding code, not the prior summary. Focus on config parser ambiguity/bypasses, glob/regex overmatching and complexity/stack/memory DoS, escaping, digest parsing, file open flags, symlink/hardlink/in-place mutation races, TOCTOU, fd leaks, CLOEXEC, execveat argv/env semantics, privilege-drop order, error paths, status pipe, scripts/interpreters, ownership/mode assumptions, portability, logging, and tests.
Consult Zig 0.16.0 official docs or installed std source for every relevant API. Run targeted tests and sanitizers/fuzz/property tests if practical. Do not modify files.
Report only evidence-backed findings with severity and exact file:line. Distinguish exploitable vulnerabilities, hardening gaps, design limitations, and false positives. State what remains unverified.
Primary lens: parser and pattern-language semantics; create adversarial cases.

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