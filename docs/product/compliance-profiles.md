# Compliance Profiles & Policy Presets Specification

> **Status:** Wave 1 Frozen Specification (Aligned with `contracts/openapi.yaml` & `contracts/worker_schemas.json`)
> **Applies To:** `privacy-core` Policy Engine (`apps/api/app/policies`), `doc-worker` Redaction & Verification (`services/worker/app/redaction`), and `web-studio` Review Presets (`apps/web`).

---

## 1. Policy Engine & Precedence Invariants

Every workspace organization selects a default compliance profile (overridable per document at sanitization time). All profiles compile into immutable `privacy_policies` + `policy_rules` versions and obey these non-negotiable engine rules:

1. **Strict Action Precedence (Highest to Lowest):**
   ```text
   BLOCK  >  REQUIRE_APPROVAL  >  REDACT  >  MASK_LAST4  >  PSEUDONYMIZE  >  ALLOW (IGNORE)
   ```
   When multiple rules match overlapping spans or entity types, the stricter action always wins.
2. **Entity-Level Override Enum (`contracts/openapi.yaml`):**
   Reviewers in the 3-pane studio may override individual detected entities to `REDACT`, `MASK_LAST4`, `PSEUDONYMIZE`, or `IGNORE` **except** where a hard security invariant forbids weakening the rule.
3. **Hard-Blocked Credential & Aadhaar Invariants:**
   - `AADHAAR`: Validated via Verhoeff dihedral D5 checksum. In `pseudonym_mappings`, `AADHAAR` is **database-constraint forbidden (`CHECK`)**. Allowed export actions are strictly `MASK_LAST4` (`XXXX XXXX 1234` per UIDAI norms) or `REDACT` (`#000000` blackout / `[REDACTED_AADHAAR]`). Reviewers cannot downgrade a confirmed Verhoeff-valid Aadhaar to `PSEUDONYMIZE` or `IGNORE` under `india-dpdp-strict`.
   - `PASSWORD`, `CVV`, `API_KEY`, `PRIVATE_KEY`, `JWT`: **Database-constraint forbidden** in `pseudonym_mappings`; default action is `REDACT` (or `BLOCK` upload/export if configured for secret-leak prevention).
4. **Fail-Closed Verification & Zero Raw PII:**
   All profiles enforce `PostExportVerifier` (`DOC_REDACTION_VERIFICATION_FAILED` on any residual text, metadata, hidden-layer, or OCR match) and zero raw PII persistence in DB or logs.

---

## 2. Preset Matrix Overview

| Profile ID | Display Name | Primary Segment | `aadhaar_mode` Default | `paranoid_rasterize_all_pages` | Retention TTL | Mandatory Hidden-Layer Strip |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`india-dpdp-strict`** | India DPDP & UIDAI Strict | Metro CA / Tax, BFSI, Compliance | `mask_last4` | `false` *(auto-enabled on high-risk scans)* | `24 hours` | Full PDF tree rebuild; XLSX hidden/veryHidden sheets; DOCX revisions/comments |
| **`recruitment-blind-cv`** | Blind CV & Candidate Anonymizer | Recruitment & Staffing Agencies | `redact` | `false` | `24 hours` | DOCX headers/footers/comments/`w:del`/`w:rsid*`; PDF `/Info`/XMP/links |
| **`legal-privilege-clean`** | Legal Privilege & Clean-Room | Boutique Law Firms & CS Practices | `redact` | `true` *(recommended default)* | `12 hours` *(or immediate on download)* | Aggressive strip of all `w:del`/`w:rsid*`/comments/headers/footers/footnotes/OLE + all PDF annotations & `%%EOF` |

---

## 3. Detailed Profile Specifications

### Profile 1: `india-dpdp-strict` (India DPDP Act 2023 / DPDP Rules 2025)
**Regulatory & Operational Basis:**
Designed for Indian Chartered Accountants, tax advisors, and compliance teams sharing GST invoices, KYC packets, bank statements, and financial schedules with third-party auditors, sub-contractors, or external portals under **DPDP Act Section 8(2) & Rule 6(1)(f)** reasonable security safeguards, **UIDAI Aadhaar masking rules**, and **CERT-In 2022** auditability.

**Entity Action Defaults:**
| Entity Type | Detection Tier | Default Action | Output Representation | Human-Attention Trigger |
| :--- | :--- | :--- | :--- | :--- |
| `AADHAAR` | Tier-0 (Verhoeff D5) | `MASK_LAST4` *(configurable to `REDACT`)* | `XXXX XXXX 1234` (UIDAI format) | OCR confidence `< 0.80` or partial digit crop |
| `PAN` | Tier-0 (Regex + 4th-char entity check) | `REDACT` | `#000000` burn-in / `[REDACTED_PAN]` | Any scan with `< 0.80` OCR confidence |
| `GSTIN` | Tier-0 (State + PAN + mod-36) | `ALLOW` *(entity-level `IGNORE`)* for supplier billing, or `REDACT` when flagged personal | Preserved if corporate invoice header; user-overridable | Ambiguous 15-char alphanumeric match |
| `BANK_ACCOUNT` / `IFSC` / `UPI_VPA` | Tier-0 + label proximity | `REDACT` (`MASK_LAST4` optional for reconciliation) | `XXXX...1234` or full blackout | 12-digit **UTR / reference numbers** suppressed when UTR label proximity detected |
| `CREDIT_CARD` | Tier-0 (Luhn) | `REDACT` | Full blackout | Always verify if near CVV |
| `INDIAN_MOBILE` / `EMAIL` | Tier-0 (`phonenumbers` + Devanagari norm) | `REDACT` | Full blackout | Flagged if inside signatory block |
| `PERSON_NAME` / `ADDRESS` | ONNX NER (`MODEL_DIR`) | `REDACT` | Full blackout | Confidence `< 0.80` |
| `API_KEY` / `JWT` / `PASSWORD` / `PRIVATE_KEY` | Tier-0 entropy/prefix | `REDACT` (or `BLOCK` export if policy strict) | Full blackout | Mandatory audit event |

**Document Hygiene & Sanitization Settings (`SanitizeRequest`):**
- `aadhaar_mode`: `"mask_last4"` (burn `XXXX XXXX 1234` onto 300-DPI rasterized page).
- `burn_labels`: `true` (renders `[PAN]`, `[MOBILE]`, or UIDAI mask cleanly).
- `include_certificate`: `true` (produces SHA-256 Sanitization Certificate for DPDP accountability).
- `paranoid_rasterize_all_pages`: `false` by default (rasterizes touched pages + rebuilds tree via `pikepdf.Pdf.new()`; user can toggle `true`).
- **XLSX / CSV:** Drops `hidden` and `veryHidden` worksheets, deletes cell comments and defined names, strips `docProps/core.xml` & `custom.xml`, and escapes `=`, `+`, `-`, `@`, `\t`, `\r` formula prefixes in CSV exports.
- **DOCX:** Accepts `w:ins`, physically excises `w:del`/`w:delText`/`w:rsid*`, strips `comments.xml`, `core.xml`, `custom.xml`, and embedded OLE objects.

---

### Profile 2: `recruitment-blind-cv` (Blind CV & Candidate Privacy)
**Operational Basis:**
Designed for staffing firms and executive search teams sending candidate profiles to hiring clients. Eliminates direct contact leakage (preventing client backdoor poaching) and removes identity/protected-attribute markers (photo, age/DOB, Aadhaar, PAN, current compensation) while preserving skills, project history, and tenure.

**Entity Action Defaults:**
| Entity Type | Detection Tier | Default Action | Output Representation | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `PERSON_NAME` | ONNX NER + top-of-page heuristic | `PSEUDONYMIZE` | `[CANDIDATE_A]` (deterministic per document) | Preserves clean client readability |
| `INDIAN_MOBILE` / `EMAIL` / `LINKEDIN_URL` / `GITHUB_URL` | Tier-0 | `REDACT` | Full blackout / `[CONTACT_REDACTED]` | Prevents direct candidate bypass |
| `AADHAAR` / `PAN` / `PASSPORT` | Tier-0 | `REDACT` | Full blackout | Strictly never pseudonymized for Aadhaar |
| `DOB` / `AGE` / `MARITAL_STATUS` / `GENDER` | Tier-0 + ONNX NER | `REDACT` | Full blackout | Anti-bias blind screening |
| `ADDRESS` / `PIN_CODE` | ONNX NER + label proximity | `REDACT` *(city/state optionally kept via override)* | Full blackout | Reviewer can `IGNORE` city name if role requires relocation check |
| `SALARY_CTC` / `BANK_ACCOUNT` / `UPI_VPA` | Tier-0 + label proximity | `REDACT` | Full blackout | Prevents premature comp anchoring |
| `CURRENT_EMPLOYER` / `ORG_NAME` | ONNX NER | `IGNORE` *(default)* or `PSEUDONYMIZE` (`[EMPLOYER_1]`) | Configurable toggle in profile | Recruiters often keep company pedigree or mask stealth clients |
| **Embedded Candidate Photo / Portrait** | Image bounding-box detector (page 1 top quadrant) | `REDACT` (flagged for human attention) | Blackout box | Avoids unconscious bias & visual identification |

**Document Hygiene & Sanitization Settings:**
- **DOCX (Critical for CVs):** Strips `word/header*.xml` and `word/footer*.xml` (where recruiters/candidates routinely place phone/email/watermarks), strips `word/comments.xml` (internal recruiter notes like *"willing to take 15% hike"*), accepts `w:ins`, excises `w:del` and `w:rsid*`, removes `core.xml`/`custom.xml` (author name = candidate's PC username).
- **PDF:** Strips `/Annots` and `/URI` clickable hyperlinks (a hidden `mailto:` or `tel:` link behind text like *"LinkedIn"* or *"Email Me"* would otherwise survive visual masking!), burns touched pages at 300 DPI, rebuilds PDF tree.
- `aadhaar_mode`: `"redact"`.
- `burn_labels`: `true`.
- `include_certificate`: `true`.

---

### Profile 3: `legal-privilege-clean` (Legal Privilege & Clean-Room Disclosure)
**Operational Basis:**
Designed for boutique law firms, M&A/VC transaction counsel, litigation teams, and Company Secretaries (CS) preparing opposing-party redlines, court annexures, or clean-room diligence disclosures where **metadata, tracked changes, and hidden comments** constitute a severe privilege waiver or malpractice risk.

**Entity Action Defaults:**
| Entity Type | Detection Tier | Default Action | Output Representation | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `AADHAAR` / `PAN` / `PASSPORT` | Tier-0 | `REDACT` | Full blackout (`[REDACTED_ID]`) | Zero tolerance in public filings |
| `BANK_ACCOUNT` / `IFSC` / `UPI_VPA` / `CREDIT_CARD` | Tier-0 | `REDACT` | Full blackout | Protects escrow & client bank coords |
| `PERSON_NAME` / `CLIENT_NAME` / `SIGNATORY` | ONNX NER | `PSEUDONYMIZE` (`[PARTY_A]`, `[WITNESS_1]`) or `REDACT` | Reviewer chooses per matter | Preserves contractual role clarity across clauses |
| `INDIAN_MOBILE` / `EMAIL` / `ADDRESS` | Tier-0 + ONNX | `REDACT` | Full blackout | Scrubs personal service addresses |
| `DOCX_REVISION` (`w:ins`, `w:del`, `w:delText`, `w:rsid*`) | Structural OOXML Inspector | **Mandatory Auto-Scrub** (`REQUIRE_APPROVAL` if unaccepted `w:del` > 0) | `w:ins` accepted; `w:del` & `w:rsid*` physically excised | Never merely "hide" markup visually |
| `DOCX_COMMENT` (`comments.xml`) | Structural OOXML Inspector | **Mandatory Auto-Strip** | Part removed + relationships cleaned | Eliminates internal associate/partner notes |
| `XLSX_HIDDEN_SHEET` / `DEFINED_NAMES` | Structural OOXML Inspector | **Mandatory Auto-Drop** | Hidden & `veryHidden` sheets physically removed | Prevents cap-table / valuation tab leaks |
| `PDF_ANNOTATIONS` / `EMBEDDED_FILES` / `JS` / `XMP` | Structural `pikepdf` Inspector | **Mandatory Auto-Strip** | All `/Annots`, `/EmbeddedFiles`, `/JavaScript`, `/AA`, `/OpenAction`, `/Info`, XMP purged | Blocks active payloads and hidden attachments |

**Document Hygiene & Sanitization Settings:**
- `paranoid_rasterize_all_pages`: **`true` by default** for PDF exports (rasterizes *every* page at 300 DPI + fresh `pikepdf.Pdf.new()` rebuild so zero invisible/layered text, vector paths beneath text, or `%%EOF` history can survive).
- `aadhaar_mode`: `"redact"`.
- `burn_labels`: `true` (legal Bates/privilege labels e.g. `[PRIVILEGED / REDACTED]`).
- `include_certificate`: `true` (admissible forensic SHA-256 chain-of-custody verification report).
- **Retention:** Default `12h` TTL (configurable down to immediate purge upon verified download).

---

## 4. Custom Policy Rules & Governance Controls (Wave 1 vs Wave 2)

- **Wave 1 MVP:**
  - Three pre-seeded immutable system presets (`india-dpdp-strict`, `recruitment-blind-cv`, `legal-privilege-clean`) available immediately upon org creation (`GET /api/v1/policies`).
  - Org `owner`/`admin` can clone a preset and add organization-specific safe regex rules (validated against ReDoS/catastrophic backtracking in `privacy-core`) via `POST /api/v1/policies`, creating a new immutable policy version.
  - `approval_requests` table enforces four-eyes approval (`requested_by != decided_by` DB `CHECK`) whenever a rule triggers `REQUIRE_APPROVAL` (e.g., exporting a legal document that contained unaccepted `w:del` tracked changes or `> 5` low-confidence OCR spans).
- **Wave 2 (Post-Validation):**
  - Sector-specific sub-presets (Healthcare / Clinical ABHA, SEBI/Capital Markets Insider Trading lists) and custom allowlist dictionaries.
