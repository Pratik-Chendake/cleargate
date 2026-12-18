# Brand Clearance Checklist & Codename Retirement (IP India Nice Class 9 & 42)

> **Policy:** `cleargate` / `ClearGate` is strictly an **internal workspace codename** and MUST be retired prior to public launch, public beta website deployment, payment gateway KYC, or customer-facing invoicing.
> **Neutral Internal Package Scopes:** `privacy-core` (`apps/api`), `doc-worker` (`services/worker`), `web-studio` (`apps/web`).

---

## 1. Codename Retirement & Engineering Decoupling Gates

Before onboarding external pilot customers or publishing marketing assets, verify every item below:

- [ ] **Zero Public `ClearGate` Branding in UI:** `apps/web` displays a configurable neutral workspace title (e.g., `Privacy Workspace` or environment/config-driven brand token) rather than hardcoded `ClearGate`.
- [ ] **Neutral Package & Repo Identifiers Preserved:** Internal Python packages (`privacy-core`, `doc-worker`), npm package (`web-studio`), PostgreSQL roles (`app_migrator`, `app_runtime`), and API contract titles (`Privacy Workspace Control Plane API`) remain brand-agnostic so a final brand swap requires zero schema or code refactor.
- [ ] **Certificate & Email Templates Decoupled:** `SanitizationCertificate` JSON/PDF generator and auth verification/invitation email templates pull `BRAND_DISPLAY_NAME`, `BRAND_DOMAIN`, and `SUPPORT_EMAIL` from environment configuration.
- [ ] **Pilot Legal Entity Separation:** Refundable ₹2,999/month pilot invoices during the 90-day validation phase use the founder's existing registered entity / clean DBA while trademark clearance completes.

---

## 2. Nice Classification Scope (India Trade Marks Act, 1999)

Every candidate brand name MUST be cleared and filed across both core software/SaaS classes:

| Nice Class | Official Scope Relevant to Product | Example Goods / Services Description for Form TM-A |
| :--- | :--- | :--- |
| **Class 9** | Downloadable, recorded, and client-side software, browser utilities, ONNX/AI detection modules, cryptographic verification tools | *"Computer software for document sanitization, redaction, optical character recognition (OCR), sensitive data detection, metadata removal, and cryptographic hash verification; downloadable software applications for data privacy and compliance."* |
| **Class 42** | Software as a Service (SaaS), cloud computing, cybersecurity & privacy-preserving document processing, compliance verification APIs | *"Software as a service (SaaS) featuring software for automated document redaction, personally identifiable information (PII) masking, forensic metadata scrubbing, and compliance audit verification; computer security consultancy and data privacy technical services."* |
| **Adjacent Watch (Search Only)** | **Class 35** (business/HR recruitment/tax admin), **Class 45** (legal compliance services) | Checked during clearance search to avoid well-known mark or cross-class confusion objections under Section 11. |

---

## 3. Step-by-Step IP India Clearance & Filing Checklist

### Step 1: Candidate Name Generation & Distinctiveness Filter (Section 9)
- [ ] Generate **5–8 coined or suggestive brand candidates** (avoid purely descriptive combinations like *"IndiaRedactor"* or *"SecureDocCheck"* which face **Section 9(1)(b)** absolute-grounds refusal for lack of distinctiveness).
- [ ] Verify clean pronunciation and spelling in English and major Indian metro business contexts (avoid unintended slang or negative meanings).
- [ ] Confirm no prohibited emblems/names under the **Emblems and Names (Prevention of Improper Use) Act, 1950** (e.g., no *"National"*, *"UIDAI"*, *"Aadhaar"*, *"DPDP"*, *"Bharat"* official-implying prefixes).

### Step 2: IP India Official Public Search (`tmrsearch.ipindia.gov.in`)
Run all searches on the **IP India Trade Marks Registry Public Search** portal for **Class 9** and **Class 42** (plus **Class 35 / 45** defensive check):
- [ ] **Wordmark "Starts With" & "Contains" Search:** Check exact match, root stem, and common prefixes/suffixes across Registered, Accepted & Advertised, Opposed, and Objected/Pending marks (pending earlier marks still block under Section 11!).
- [ ] **Phonetic Search:** Search phonetic equivalents (e.g., `K`/`C`, `Z`/`S`, `F`/`PH`, `V`/`W`, double letters) in Class 9 and Class 42.
- [ ] **Vienna Classification Search (if using a logo/device mark):** Identify applicable Vienna codes (e.g., shields, locks, documents, geometric polygons) and search Class 9 & 42 for visually similar marks.
- [ ] **Export & Archive Search PDFs:** Save timestamped search result exports for founder/TM attorney review.

### Step 3: Commercial, Corporate & Common-Law Conflict Check
- [ ] **MCA / ROC Name Check (`mca.gov.in`):** Verify company/LLP name availability if incorporating a dedicated entity.
- [ ] **Domain Availability:** Confirm availability of primary `.in`, `.co.in`, and `.com` domains (do not register domains until IP India search passes Step 2 to avoid wasted spend or cybersquatting signals).
- [ ] **Ecosystem & Common-Law Search:** Search Google India, LinkedIn, MCA, GitHub, PyPI, npm, Chrome Web Store, and global SaaS directories for unregistered ("common-law" passing-off) usage in cybersecurity, legal-tech, reg-tech, or HR-tech.
- [ ] **Attorney Clearance Sign-Off:** Obtain a written TM counsel clearance opinion (green/amber/red) on the top 1–2 candidates before filing.

### Step 4: Form TM-A Filing (IP India E-Filing)
- [ ] **Verify Fee Concession Eligibility:** Confirm DPIIT Startup Recognition Certificate or MSME Udyam Registration to qualify for the **50% statutory filing fee rebate** (₹4,500 vs ₹9,000 per class for e-filing).
- [ ] **Choose Filing Strategy:** File **Form TM-A** for **Class 9** and **Class 42** (separate class applications are often safer than a single multiclass TM-A in India because an objection/opposition in one class does not stall the other).
- [ ] **Select Usage Basis Accurately:** File as *"Proposed to be Used"* if pre-launch, OR include a notarized **User Affidavit** with dated invoices/screenshots if prior commercial use exists (never backdate or fabricate use).
- [ ] **Record Application Numbers &TM Symbol Policy:** Once TM-A receipt is issued, use **`™`** (NOT `®`, which is a punishable offense under **Section 107 of the Trade Marks Act, 1999** until registration is granted).

### Step 5: Prosecution, Journal Publication & Registration Tracking
- [ ] **Vienna Codification & Formality Check:** Monitor IP India status (`tmrsearch.ipindia.gov.in` e-Register) until status moves to *"Send to Vienna Codification"* -> *"Marked for Exam"*.
- [ ] **Examination Report Response:** If an Examination Report issues **Section 9** (distinctiveness) or **Section 11** (similar prior marks) objections, file written reply within **1 month** of receipt (strict statutory deadline).
- [ ] **Show-Cause Hearing (if scheduled):** Counsel attends TM Registry hearing to overcome citations or narrow specification if needed.
- [ ] **Trade Marks Journal Advertisement & 4-Month Opposition Window:** Track the 4-month statutory opposition period after publication in the Trade Marks Journal.
- [ ] **Registration Certificate & Renewal:** Archive Digital Registration Certificate (valid **10 years** from filing date, renewable via Form TM-R) and update public footer/brand assets from `™` to `®`.
