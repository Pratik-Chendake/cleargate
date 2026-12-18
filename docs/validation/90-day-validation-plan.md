# 90-Day Customer Validation Plan & 30-Interview Non-Leading Script

> **Objective:** Validate real customer pain, workflow fit, and willingness-to-pay for the Document-First Forensic Redaction MVP before committing to Wave 2 (Enterprise SSO, LLM Gateway, or heavy GTM spend).
> **Primary Go/No-Go Gate:** **>= 5 paying pilot customers** on a **100% refundable ₹2,999/month** pilot plan across **30 completed discovery interviews** (10 Recruitment, 10 Metro CA, 10 Boutique Legal) within 90 days.

---

## 1. Validation Discipline & Anti-Bias Rules

1. **No Pitching Before Q14:** Questions Q1–Q13 explore past behavior, real incidents, and current tools without mentioning our product, AI, DPDP buzzwords, or redaction features.
2. **Ban Hypothetical Questions:** Never ask *"Would you use a tool that..."* or *"Would you pay ₹2,999 if..."*. Ask *"When was the last time this happened?"*, *"What did you actually do?"*, and at Q18 ask for a concrete **refundable ₹2,999/month pilot commitment**.
3. **Talk to Decision-Makers & Daily Operators:** Every segment target must include the person who feels the pain weekly (Senior Recruiter / Article / Associate) AND/OR signs the ₹2,999/month card/UPI mandate (Founder / Managing Partner).
4. **Zero Real Client Files on Discovery Calls:** Never request or inspect a prospect's real client/candidate PII during demos. Use only **Phase 0 browser-only Hidden-Leak Inspector** (0-byte upload) or our **synthetic Indian CV / GST / NDA demo files**.

---

## 2. Segment Quotas & Sourcing Channels (N = 30 Interviews)

| Segment | Target Count | Ideal Interviewee Profile (India Metro: BLR, BOM, DEL/NCR, HYD, PUN, MAA) | Sourcing Channels |
| :--- | :--- | :--- | :--- |
| **1. Recruitment & Staffing** | **10** | Boutique tech/exec search founders (5–30 recruiters), RPO ops leads submitting 20+ CVs/week | LinkedIn warm outreach, recruitment founder communities, SaaS hiring ops referrals |
| **2. Metro CA & Tax Firms** | **10** | Managing Partners & Audit/GST Managers (3–25 staff) handling monthly GST, TDS, KYC, bank statements | ICAI regional study-circle intros, CA WhatsApp/LinkedIn networks, Tally/Zoho Books partner referrals |
| **3. Boutique Legal & CS** | **10** | Corporate/M&A/Litigation Partners, Senior Associates, Practicing Company Secretaries (2–20 lawyers) | Law school alumni networks, startup counsel referrals, boutique CS firm directories |

---

## 3. 90-Day Execution Cadence & Milestones

| Phase | Window | Key Activities | Exit Deliverable / Check |
| :--- | :--- | :--- | :--- |
| **Phase A: Setup & Wedge** | **Days 1–14** | Finalize interview CRM tracker, synthetic demo pack (CV/GST/Legal), and Phase 0 client-side Hidden-Leak Inspector link; book first 15 discovery calls. | 15 calendar slots booked; Phase 0 URL live with zero-upload notice. |
| **Phase B: 30 Discovery Interviews** | **Days 15–45** | Run 30 structured 30-min interviews using the 18-Q script below (10/10/10). Log verbatim quotes, leak incidents, tools, and willingness-to-commit scores within 2 hours of each call. | 30 completed interview scorecards; segment pain ranking; top-3 leak vector heatmap. |
| **Phase C: Paid Pilot Cohort** | **Days 46–75** | Onboard committed pilot firms (`>= 5` target) at **₹2,999/month (30-day unconditional refund guarantee)**. Conduct weekly 15-min check-ins tracking real sanitized docs, false-positive friction, and turnaround speed. | `>= 5` active paid pilots; weekly doc volume & completion rate telemetry. |
| **Phase D: Gate Review** | **Days 76–90** | Audit refund requests, retention into Month 2, and segment-level unit economics; decide **GO** (double down on winning 1–2 segments), **PIVOT** (adjust workflow/pricing), or **KILL**. | Signed Go/No-Go Memo + Wave 2 backlog prioritization. |

---

## 4. The 18-Question Non-Leading Interview Script (30 Minutes)

> *Script Note: Read the exact neutral opener. Do not explain what we are building until Q14.*

**Opener (1 min):**
*"Thanks for taking 25–30 minutes. We're researching how Indian [recruitment / CA / law] teams handle sensitive client or candidate documents when sharing them externally or using software tools. I'm not here to pitch anything today—I just want to understand how your team actually works day to day."*

### Part 1: Workflow & Document Reality (Q1–Q4) — *~6 mins*
- **Q1.** Walk me through the last time you or your team had to send a [candidate CV / client financial packet / draft contract] outside your firm. Where did the file come from, and what format was it in?
- **Q2.** Roughly how many documents like that leave your firm in a typical week, and who in your team touches them before they go out?
- **Q3.** Before sending a file externally (to a client, auditor, opposing counsel, or portal), what steps do you take today to clean or remove sensitive details?
- **Q4.** How long does that preparation step usually take per document, and what part of it feels most tedious or error-prone?

### Part 2: Past Pain, Near-Misses & Hidden-Leak Blind Spots (Q5–Q10) — *~9 mins*
- **Q5.** Tell me about the last time something went out in a document that shouldn't have—or a close call you caught just in time. What happened?
- **Q6.** When you receive files from clients or candidates (especially via WhatsApp, email, or scans), what kinds of sensitive identifiers show up most often?
- **Q7.** Have you ever checked what happens if someone copies text from underneath a black box in a PDF, or opens Word's tracked changes / comments / hidden Excel tabs on a file you thought was clean? How do you handle those today?
- **Q8.** How are your staff currently handling Aadhaar numbers, PANs, bank details, or client names before uploading or emailing files? (Probe: *Do people print and marker-blackout, use Adobe/iLovePDF, manual Word find-and-replace, or skip it when rushed?*)
- **Q9.** Has a client, enterprise procurement team, or regulator ever asked you *how* you protect or delete their documents after an engagement or placement? What did you have to show them?
- **Q10.** When staff paste document text or upload files into external tools (PDF converters, grammar tools, or AI assistants), what rules or restrictions do you currently enforce—if any?

### Part 3: Current Tools, Failure Modes & Trust Thresholds (Q11–Q13) — *~5 mins*
- **Q11.** What software tools are you currently paying for to edit, convert, redact, or manage these documents? What do they cost roughly per month?
- **Q12.** What has frustrated you most about those existing tools—speed, accuracy on Indian formats/scans, privacy/foreign servers, or formatting breaking after export?
- **Q13.** If a software tool flagged sensitive items automatically before export, how much manual review would you still insist on doing yourself before trusting the output?

### Part 4: Concept Reaction & Behavioral Commitment Ask (Q14–Q18) — *~9 mins*
*(Only here: briefly show the **Phase 0 Browser-Only Leak Inspector** + **3-Pane Synthetic Review Demo**, emphasizing zero external LLMs, India servers, and 24h auto-purge.)*

- **Q14.** Looking at what you just saw—specifically the hidden-layer check, Indian ID detection, and review screen—which specific step solves a real problem you ran into in the last 30 days, and which parts feel unnecessary?
- **Q15.** If your team used this on your next batch of [CVs / GST & KYC scans / redlined contracts], what would cause you to reject the output or stop using it after Day 1? *(Probe: turnaround >30s, missed handwritten/WhatsApp scans, broken DOCX layout, false positives on UTR/invoice IDs?)*
- **Q16.** Who else in your firm would have to say "yes" before your team could use a cloud tool hosted in Bangalore/Mumbai with 24-hour auto-deletion on real work files?
- **Q17.** How much time or risk per month would this need to save for a **₹2,999/month** firm subscription (covering up to 250 docs / 1,500 pages) to be an obvious "yes" vs too expensive?
- **Q18 (The Commitment Ask):** We are onboarding a small pilot cohort of firms over the next 30 days at **₹2,999/month, 100% refundable** with zero lock-in if it doesn't save your team hours or catch real leaks. Would you like to put down the refundable pilot deposit this week to run it on your next 20 real documents, or what specific gap holds you back?

---

## 5. Segment-Specific Probing Notes (Do Not Skip)

| Segment | Specific Probes to Trigger During Q3–Q12 |
| :--- | :--- |
| **Recruitment** | Ask specifically about candidate contact poaching (phone/email/LinkedIn hyperlinks surviving PDF export), header/footer leakage in DOCX CVs, candidate photo/CTC removal, and internal recruiter notes in `comments.xml`. |
| **Metro CA** | Ask specifically about WhatsApp-compressed KYC scans (Aadhaar/PAN), UIDAI `XXXX XXXX 1234` masking vs full blackout, 12-digit UTR/bank reference false positives, and hidden/veryHidden Tally/MIS worksheets or formula exports sent to clients. |
| **Boutique Legal** | Ask specifically about opposing counsel discovering `w:del` deleted text, `w:rsid*` edit attribution, internal partner comments, `/Info` author metadata, and whether they need a verifiable **SHA-256 certificate** for client/court clean-room accountability. |

---

## 6. Interview Scoring Rubric & CRM Fields

Every call is scored **0–10** immediately after completion:

| Criterion | 0 Points | 1 Point | 2 Points |
| :--- | :--- | :--- | :--- |
| **Frequency of External Sensitive Doc Sharing** | `< 5 docs/week` | `5–20 docs/week` | `> 20 docs/week` |
| **Concrete Past Leak / Near-Miss** | None recalled | Mild annoyance / manual rework | Explicit leak incident, client complaint, or compliance fear |
| **Current Workaround Pain** | Happy with current tool | Uses ad-hoc manual edits / free web tools | Actively losing >= 3 hrs/week or paying for broken tools |
| **Hidden-Layer / India-ID Gap** | Only cares about basic text | Missed Aadhaar/PAN/scan accuracy | Shocked by hidden-layer/PDF-under-box/DOCX revision risk |
| **Behavioral Commitment at Q18** | Polite compliment / "send deck" | Agreed to follow-up intro / Phase 0 test | **Paid ₹2,999 refundable pilot** (or signed LOI + invoice date) |

---

## 7. Explicit Go / No-Go Decision Matrix (Day 90 Gate)

| Metric | **GO (Proceed to Wave 2)** | **PIVOT (Iterate Positioning / UX)** | **NO-GO / KILL** |
| :--- | :--- | :--- | :--- |
| **Completed Interviews** | `>= 30` (at least 8+ per segment) | `20–29` | `< 20` due to inability to book target buyers |
| **Paid Refundable ₹2,999/mo Pilots** | **`>= 5` paid pilots** (and `>= 60%` active in Week 3+) | `2–4` paid pilots OR high signup but `< 30%` repeat usage | `<= 1` paid pilot across 30 interviews |
| **Segment Concentration** | Clear winning segment(s) with `>= 3` pilots in one vertical | Scattered 1 pilot each with conflicting feature asks | Zero segment shows repeatable weekly usage |
| **Refund Rate during 30-Day Pilot** | `<= 20%` (4+ out of 5 retain into Month 2) | `21–50%` (fixable accuracy/latency/UX issue) | `> 50%` refund requests |
| **Trust / Brand Blockers** | Zero residency or legal objections unresolved | Minor procurement/DPA requests | Buyers refuse India SaaS cloud entirely (demand on-prem only at ₹2,999/mo) |
