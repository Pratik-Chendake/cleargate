# Specialist Handoff — `w1-prd-validation`

1. **Files Created / Modified**
   - `docs/product/mvp-prd.md` — Document-first MVP PRD covering Phase 0 (browser-only Hidden-Leak Inspector) and Phase 1 MVP (PDF/DOCX/XLSX/CSV/TXT/image -> Tier-0 + local ONNX + RapidOCR/Tesseract -> 3-pane human review -> forensic redaction + fail-closed `PostExportVerifier` + SHA-256 certificate -> 24h TTL purge; zero external LLMs).
   - `docs/product/compliance-profiles.md` — Detailed policy & sanitization preset specifications for `india-dpdp-strict`, `recruitment-blind-cv`, and `legal-privilege-clean`, mapped to frozen `contracts/openapi.yaml` and `contracts/worker_schemas.json` enums and database constraints.
   - `docs/validation/90-day-validation-plan.md` — 90-day execution plan with 30-interview quotas (10 Recruitment, 10 Metro CA, 10 Boutique Legal), non-leading 18-question Mom-Test script (Q1–Q18), segment-specific probes, scoring rubric, and `>= 5` refundable ₹2,999/month pilot Go/No-Go gate.
   - `docs/validation/brand-clearance-checklist.md` — `ClearGate`/`cleargate` internal codename retirement checklist, engineering/template decoupling gates, and step-by-step IP India Trade Marks Registry clearance & Form TM-A filing workflow for Nice Class 9 & Class 42.
   - `docs/handoffs/w1-prd-validation.md` — This specialist handoff document.

2. **Features Implemented**
   - Aligned MVP product scope with `contracts/openapi.yaml` (`/api/v1/documents/*`, `/policies`, `/audit/*`, `/billing/*`, `SanitizeRequest`, `EntityItem` action enums) and `contracts/worker_schemas.json` (`NormalizedDocument`, `TextSpan`, `DetectedEntityCandidate`, `RedactionDecision`, `VerificationReport`, `RedactionOutput`).
   - Enforced all architectural invariants in product & compliance specs: zero external LLMs in MVP, zero PyMuPDF/LiteLLM/llm-guard, Verhoeff D5 Aadhaar (`XXXX XXXX 1234`, forbidden in `pseudonym_mappings`), zero raw PII in DB/logs, India residency (`blr1` / `ap-south-1`), and fail-closed `DOC_REDACTION_VERIFICATION_FAILED`.
   - Delivered a complete 18-question non-leading discovery script with explicit behavioral commitment ask at Q18 (₹2,999/month 100% refundable pilot) and Go/Pivot/Kill decision matrix.
   - Defined concrete IP India Class 9 & 42 clearance, DPIIT/MSME fee rebate check, TM vs `®` legal guardrails (Section 107), and Section 9/11 prosecution steps.

3. **Tests Executed**
   - Verified file creation, line/byte counts, 18-Q script completeness (`Q1`–`Q18`), compliance preset coverage, IP India Nice Class coverage, OpenAPI/worker schema symbol alignment, and owned-path `git status`:
     ```powershell
     Write-Output "=== FILE LINE & BYTE COUNTS ==="; Get-ChildItem -Path docs/product/*.md, docs/validation/*.md | ForEach-Object { $lines = (Get-Content $_.FullName).Count; Write-Output "$($_.Name): $lines lines, $($_.Length) bytes" }; Write-Output "=== KEY INVARIANT CHECKS ==="; Write-Output ("18-Q Script Count (Q1..Q18): " + ((Select-String -Path docs/validation/90-day-validation-plan.md -Pattern "\*\*Q\d+\b").Count)); Write-Output ("Compliance Presets Referenced: " + ((Select-String -Path docs/product/compliance-profiles.md -Pattern "india-dpdp-strict|recruitment-blind-cv|legal-privilege-clean").Count)); Write-Output ("IP India Nice Classes Referenced: " + ((Select-String -Path docs/validation/brand-clearance-checklist.md -Pattern "Class 9|Class 42").Count)); Write-Output ("OpenAPI/Worker Contract Terms in PRD: " + ((Select-String -Path docs/product/mvp-prd.md -Pattern "DOC_REDACTION_VERIFICATION_FAILED|NormalizedDocument|DetectedEntityCandidate|SanitizeRequest|PostExportVerifier").Count)); Write-Output "=== GIT STATUS (OWNED PATHS ONLY) ==="; git status --short -- docs/product docs/validation docs/handoffs/w1-prd-validation.md
     ```

4. **Actual Test Output (Verbatim)**
   ```text
   === FILE LINE & BYTE COUNTS ===
   compliance-profiles.md: 122 lines, 12038 bytes
   mvp-prd.md: 136 lines, 17173 bytes
   90-day-validation-plan.md: 107 lines, 11291 bytes
   brand-clearance-checklist.md: 62 lines, 7354 bytes
   === KEY INVARIANT CHECKS ===
   18-Q Script Count (Q1..Q18): 18
   Compliance Presets Referenced: 8
   IP India Nice Classes Referenced: 7
   OpenAPI/Worker Contract Terms in PRD: 7
   === GIT STATUS (OWNED PATHS ONLY) ===
   ?? docs/product/
   ?? docs/validation/
   ```

5. **Known Limitations / TODOs**
   - `privacy_policies` seed JSON/SQL payloads for `india-dpdp-strict`, `recruitment-blind-cv`, and `legal-privilege-clean` are specified functionally in `docs/product/compliance-profiles.md` and should be mirrored into `privacy-core` seed fixtures/migrations if not already seeded in Wave 1.
   - Brand candidate shortlist (5–8 coined names) requires founder/TM counsel execution of the `tmrsearch.ipindia.gov.in` Class 9 & 42 search steps prior to public beta.

6. **Security Concerns / Audit Notes**
   - Confirm `apps/web` displays a neutral brand placeholder (`Privacy Workspace` / env-configured title) rather than hardcoded `ClearGate` before exposing Phase 0 Leak Inspector externally.
   - Confirm `india-dpdp-strict` enforces that confirmed Verhoeff-valid `AADHAAR` entities cannot be downgraded to `PSEUDONYMIZE` or `IGNORE` via `PATCH /api/v1/documents/{doc_id}/entities/{entity_id}`.
   - Discovery interviews must use only synthetic documents or the 0-byte browser-only Phase 0 Leak Inspector—never ingest real prospect PII during pre-pilot calls.

7. **Integration Requirements**
   - **`be-core-api` (`apps/api/app/policies`)**: Seed the 3 system preset identifiers (`india-dpdp-strict`, `recruitment-blind-cv`, `legal-privilege-clean`) matching `docs/product/compliance-profiles.md`.
   - **`fe-design-shell` / `fe-review-studio` (`apps/web`)**: Keep public brand titles decoupled via config/env for post-clearance swap, and expose the 3 compliance presets + `paranoid_rasterize_all_pages` + `aadhaar_mode` controls in the review workspace.
   - **`docs-dx-lead` / Lead Orchestrator**: Link `docs/product/mvp-prd.md`, `docs/product/compliance-profiles.md`, and `docs/validation/*` from top-level docs if desired at Wave 1 integration.
