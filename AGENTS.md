# Repository Boundary & Upstream Bug Reporting Policy

## Strict Single-Repository Write Boundary
- Only modify files within the current project repository (`libwebgrep-corpus`).
- Treat upstream dependency repositories (such as `../libwebgrep`) as **strictly read-only**: NEVER edit source code, build scripts, headers, docs, or git state in an upstream repository unless the user explicitly instructs you to edit that upstream repository.
- When launching subagents or Swarm workers, propagate this read-only boundary explicitly in every brief.

## Upstream Bug Discovery Protocol
When conformance tests, C ABI checks, fuzzers, or CLI parity runs expose a bug, memory leak, or contract discrepancy in upstream code:
1. **Report immediately** to the user — do NOT attempt to patch upstream yourself and do NOT silently weaken assertions or hide the failure.
2. Provide an actionable handoff report containing:
   - **Minimal reproducer**: exact command, fixture/input path, and flags.
   - **Expected vs. actual behavior**: oracle output (e.g., `rg`, `expected_counts.json`, or C ABI contract) vs. observed output.
   - **Pinpointed root-cause clue** (read-only inspection): suspected upstream `file:line` and contract clause.
3. Keep all code changes strictly inside `libwebgrep-corpus` (e.g., documenting the finding, gating/tracking the regression check if needed, and re-verifying once upstream delivers the fix).
