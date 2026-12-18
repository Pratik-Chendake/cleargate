---
name: milestone-handoff
description: >-
  Validate file ownership, forbidden-package compliance, and test execution,
  then write a specialist handoff report matching docs/handoffs/TEMPLATE.md.
  Use at the end of every specialist task before reporting completion.
---

# Specialist Milestone Handoff

Follow this checklist before finishing any specialist assignment in the workspace.

## Steps

1. **Read Requirements & Template**
   - Review [AGENTS.md](../../../AGENTS.md) and [docs/handoffs/TEMPLATE.md](../../../docs/handoffs/TEMPLATE.md).

2. **Audit File Ownership & Clean-Room Boundaries**
   - Confirm you modified **only** files within your assigned ownership paths.
   - Confirm `contracts/openapi.yaml`, `contracts/worker_schemas.json`, `AGENTS.md`, and `.agents/hooks.json` were not overwritten unless your brief explicitly owns them.
   - In shared working trees (`inherit`), do **not** run `git add` or `git commit`.

3. **Run Security & Supply-Chain Sanity Checks**
   - Verify no Python file imports `fitz`, `pymupdf`, `litellm`, or `llm_guard`, and no `.pkl`/`.pt` weights are loaded.
   - Verify all test fixtures, credentials, and examples contain 100% synthetic data (zero real PII).

4. **Execute Final Verification Commands**
   - Run all unit, lint, typecheck, and security tests relevant to your owned boundary **after** your final edit (never skip security tests).
   - Capture the exact command strings and verbatim stdout/stderr.

5. **Write the Handoff Document**
   Create `docs/handoffs/<milestone>-<worker_name>.md` using all 7 required sections from `docs/handoffs/TEMPLATE.md`:
   1. **Files Created / Modified** (with concise purpose per file)
   2. **Features Implemented**
   3. **Tests Executed** (exact commands run)
   4. **Actual Test Output (Verbatim)** (exact stdout/stderr inside a fenced `text` block; if any check could not run because upstream dependencies are pending, state that explicitly)
   5. **Known Limitations / TODOs**
   6. **Security Concerns / Audit Notes**
   7. **Integration Requirements**

6. **Report Completion**
   - Post `@coordinator [done] <concise summary>` on the swarm board once the handoff file is written and verified.
