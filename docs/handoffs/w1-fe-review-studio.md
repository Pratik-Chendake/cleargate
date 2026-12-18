# Specialist Handoff — `w1-fe-review-studio`

1. **Files Created / Modified**
   - `apps/web/src/features/leak-inspector/types.ts` — TypeScript types for `SupportedFormat`, `FindingSeverity`, `LeakCategory`, `LeakFinding`, `InspectionStats`, and `InspectionReport`.
   - `apps/web/src/features/leak-inspector/inspectors.ts` — Client-side PDF/DOCX/XLSX/CSV inspection engine using `pdfjs-dist` (`isEvalSupported: false`) + structural byte scan + `jszip` + local WebCrypto/fallback SHA-256 digest (`computeLocalSha256`, `detectFormat`, `inspectPdfBuffer`, `inspectDocxBuffer`, `inspectXlsxBuffer`, `inspectCsvBuffer`, `inspectFile`).
   - `apps/web/src/features/leak-inspector/samples.ts` — 100% synthetic zero-PII in-memory leak fixtures (`INSPECTOR_SAMPLES`: PDF with `/Info`/XMP/`/JavaScript`/`/URI`/`3 Tr`, DOCX with `w:ins`/`w:del`/`w:vanish`/`comments.xml`/`core.xml`/`custom.xml`, XLSX with `hidden`/`veryHidden` sheets/formulas, CSV with OWASP formula prefixes).
   - `apps/web/src/features/leak-inspector/LeakInspectorPage.tsx` — Client-side Hidden-Leak Inspector UI with explicit "100% Browser-Only Zero-Upload Guarantee" banner, drag-and-drop/file picker, 1-click synthetic sample buttons, local SHA-256 card, and severity-filterable findings list.
   - `apps/web/src/features/leak-inspector/index.ts` — Barrel exporting named `LeakInspectorPage` and inspector functions/types.
   - `apps/web/src/features/leak-inspector/leakInspector.test.tsx` — Vitest unit & component tests for PDF, DOCX, XLSX, CSV, zero-network guarantee, and `LeakInspectorPage`.
   - `apps/web/src/features/review/types.ts` — Contract-aligned types matching `contracts/openapi.yaml` (`NormalizedBBox`, `EntityAction`, `EntityItem`) and `ManualBox`, `ReviewDocumentSample`, `ReviewSanitizePayload`.
   - `apps/web/src/features/review/geometry.ts` — Normalized `[0.0, 1.0]` bounding-box math (`clamp01`, `clampNormalizedBBox`, `pointerDragToNormalizedBBox`, `bboxToPercentStyle`, `getEffectiveAction`, `isActionAllowedForEntity`).
   - `apps/web/src/features/review/syntheticSamples.ts` — 100% synthetic 1-click Indian domain samples (`SYNTHETIC_SAMPLES`: `indian-cv`, `gst-invoice`, `legal-brief`) with multi-page layout specs and masked previews only.
   - `apps/web/src/features/review/PageThumbnailRail.tsx` — Left pane page thumbnails with entity count, manual box count, and human-attention indicators.
   - `apps/web/src/features/review/BoundingBoxLayer.tsx` — Normalized `[0.0, 1.0]` interactive overlay rendering detected entities and manual boxes.
   - `apps/web/src/features/review/ManualBoxTool.tsx` — Pointer-drag drawing overlay for manual redaction boxes (`R` toggle, clamped `[0.0, 1.0]` coords).
   - `apps/web/src/features/review/PdfCanvasViewer.tsx` — Center pane `<canvas>` renderer supporting real PDF bytes via `pdfjs-dist` (`isEvalSupported: false`) and offline synthetic sample canvas rendering, hosting `BoundingBoxLayer` and `ManualBoxTool`.
   - `apps/web/src/features/review/EntityInspector.tsx` — Right pane displaying masked previews only, confidence & source badges, human-attention filtering, per-entity action overrides (`REDACT`, `MASK_LAST4`, `PSEUDONYMIZE`, `IGNORE`) blocking `PSEUDONYMIZE` on `AADHAAR`, Aadhaar policy mode, and paranoid all-page rasterization toggle.
   - `apps/web/src/features/review/ReviewWorkspacePage.tsx` — 3-pane workspace wiring keyboard shortcuts (`R` toggle draw mode, `Delete`/`Backspace` remove selected manual box, `Escape` cancel), 1-click Indian CV/GST/Legal sample loader, and inline `SanitizedPreviewPage` transition when `onSanitizeSubmit` is omitted.
   - `apps/web/src/features/review/index.ts` — Barrel exporting named `ReviewWorkspacePage` and workspace subcomponents/helpers.
   - `apps/web/src/features/review/reviewWorkspace.test.tsx` — Vitest unit & interaction tests for geometry, UIDAI Aadhaar guardrail, 3-pane layout, sample switching, `R`/`Delete` keyboard shortcuts, and preview transition.
   - `apps/web/src/features/preview/types.ts` — Contract-aligned types for `VerificationReport` (`contracts/worker_schemas.json`), `SanitizationCertificate`, `PreviewDiffItem`, and `ReviewDecisionInput`.
   - `apps/web/src/features/preview/previewBuilder.ts` — Deterministic `buildPreviewFromReview` builder + synthetic `DEFAULT_PREVIEW_CERTIFICATE` and `DEFAULT_DIFF_ITEMS`.
   - `apps/web/src/features/preview/Sha256CertificateCard.tsx` — Verification seal card (`POST-EXPORT VERIFIED` vs `DOC_REDACTION_VERIFICATION_FAILED`), copyable input/output SHA-256 digests, 4 fail-closed verification gates, rasterized page list, and local JSON certificate download.
   - `apps/web/src/features/preview/RedactionDiffView.tsx` — Split before/after masked diff table filterable by action (`REDACT`, `MASK_LAST4`, `PSEUDONYMIZE`, `IGNORE`) + stripped hidden-layer summary.
   - `apps/web/src/features/preview/SanitizedPreviewPage.tsx` — Preview page combining `Sha256CertificateCard`, `RedactionDiffView`, back-to-review navigation, and sanitized download trigger.
   - `apps/web/src/features/preview/index.ts` — Barrel exporting named `SanitizedPreviewPage` and preview components/helpers.
   - `apps/web/src/features/preview/sanitizedPreview.test.tsx` — Vitest tests for `buildPreviewFromReview`, action filtering, and fail-closed `DOC_REDACTION_VERIFICATION_FAILED` rendering.
   - `docs/handoffs/w1-fe-review-studio.md` — This specialist handoff report.

2. **Features Implemented**
   - **Client-Side Hidden-Leak Inspector (`LeakInspectorPage`)**:
     - PDF: detects `/Info` metadata, XMP (`<x:xmpmeta>`, `xmpMM:History`), `/Annots` and `/URI` links, `/JavaScript` / `/JS` / `/OpenAction` / `/AA`, invisible text (`3 Tr` render mode, `<1.5pt` micro-text, `/OCProperties`), `/EmbeddedFiles`, and multiple `%%EOF` incremental update trailers using `pdfjs-dist` (`isEvalSupported: false`) + structural byte scanning.
     - DOCX: detects `w:ins`, `w:del` / `w:delText`, `w:rsid*`, `w:vanish`, `word/comments*.xml`, `docProps/core.xml` / `custom.xml` / `app.xml`, and `word/embeddings/*` / `vbaProject.bin` using `jszip` + `DOMParser`.
     - XLSX & CSV: detects `hidden` and `veryHidden` sheets, `definedNames`, `xl/comments*.xml`, `xl/threadedComments/*`, `docProps/*`, `xl/externalLinks/*`, and OWASP CSV formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
     - Enforces 100% browser-only zero-upload guarantee with zero `fetch`/XHR calls and local SHA-256 digesting.
   - **3-Pane Review Workspace (`ReviewWorkspacePage`)**:
     - Left `PageThumbnailRail`, center `PdfCanvasViewer` + normalized `[0.0, 1.0]` `BoundingBoxLayer` + `ManualBoxTool` (`R` to draw, `Delete`/`Backspace` to remove selected manual box), and right `EntityInspector` showing masked previews only, confidence scores, action overrides (`REDACT`, `MASK_LAST4`, `PSEUDONYMIZE`, `IGNORE`), UIDAI Aadhaar pseudonymization block, and 1-click synthetic Indian CV / GST Invoice / Legal Brief sample loader.
   - **Sanitized Preview (`SanitizedPreviewPage`)**:
     - Displays `Sha256CertificateCard` (input/output SHA-256 digests, `metadata_stripped`, `hidden_layers_stripped`, `ocr_recheck_passed`, `residual_matches`, `IN-BLR1` badge, and JSON certificate export) and `RedactionDiffView` (before/after masked diff + rasterized page summary).

3. **Tests Executed**
   - `npm test` (in `apps/web`)
   - `npx vite build` (in `apps/web`)
   - `npm run typecheck` (in `apps/web`) — observed 0 errors in `src/features/**`; 2 pre-existing errors in shell-owned `src/main.tsx` and `vite.config.ts`.
   - `npx tsc -p tsconfig.app.json --noEmit` (in `apps/web`) — observed 0 errors in `src/features/**`.
   - `npm run lint` (in `apps/web`) — observed missing `eslint.config.js` at `apps/web/` root (not owned by `fe-review-studio`).

4. **Actual Test Output (Verbatim)**
   ```text
   > web-studio@0.1.0 test
   > vitest run


    RUN  v2.1.9 C:/Users/prati/Downloads/cleargate/apps/web

   stdout | src/features/review/reviewWorkspace.test.tsx
   Warning: Please use the `legacy` build in Node.js environments.

   stdout | src/features/leak-inspector/leakInspector.test.tsx
   Warning: Please use the `legacy` build in Node.js environments.

    ✓ src/features/preview/sanitizedPreview.test.tsx (2 tests) 732ms
      ✓ Sanitized Preview & SHA-256 Certificate > renders SanitizedPreviewPage, filters diff rows by action, and displays fail-closed verification failure state 718ms
    ✓ src/components/__tests__/DesignSystemShell.test.tsx (9 tests) 1145ms
      ✓ QuotaMeterBar > exposes accessible progressbar attributes and critical threshold state 310ms
    ✓ src/features/leak-inspector/leakInspector.test.tsx (5 tests) 1337ms
      ✓ Client-side Hidden-Leak Inspector > renders LeakInspectorPage with zero-upload guarantee and runs 1-click synthetic sample inspection 932ms
    ✓ src/features/review/reviewWorkspace.test.tsx (5 tests) 3006ms
      ✓ 3-Pane Review Workspace > renders 3 panes, switches 1-click synthetic Indian CV/GST/Legal samples, and blocks Aadhaar pseudonymization 1810ms
      ✓ 3-Pane Review Workspace > supports R shortcut to toggle ManualBoxTool, pointer drag to create box, and Delete shortcut to remove it 365ms
      ✓ 3-Pane Review Workspace > transitions cleanly from ReviewWorkspacePage to SanitizedPreviewPage on Sanitize & Verify 801ms

    Test Files  4 passed (4)
         Tests  21 passed (21)
      Start at  18:57:03
      Duration  8.54s (transform 1.70s, setup 0ms, collect 6.87s, tests 6.22s, environment 9.87s, prepare 1.54s)

   vite v6.4.6 building for production...
   transforming...
   ✓ 1610 modules transformed.
   rendering chunks...
   computing gzip size...
   dist/index.html                              1.22 kB │ gzip:  0.61 kB
   dist/assets/pdf.worker.min-yatZIOMy.mjs  1,375.84 kB
   dist/assets/index-DajEMWEF.css              40.93 kB │ gzip:  8.13 kB
   dist/assets/react-DqoksqUc.js               12.58 kB │ gzip:  4.42 kB
   dist/assets/archive-BU_Dek8s.js             97.26 kB │ gzip: 30.16 kB
   dist/assets/index-C_zs8iJ5.js              319.22 kB │ gzip: 96.72 kB
   dist/assets/pdfjs-BnJzVA1e.js              333.04 kB │ gzip: 98.06 kB
   ✓ built in 9.97s
   ```

   ```text
   > web-studio@0.1.0 typecheck
   > tsc -b --noEmit

   src/main.tsx(4,8): error TS2307: Cannot find module './styles/index.css' or its corresponding type declarations.
   vite.config.ts(60,3): error TS2769: No overload matches this call.
     The last overload gave the following error.
       Object literal may only specify known properties, and 'test' does not exist in type 'UserConfigExport'.
   ```

5. **Known Limitations / TODOs**
   - `ReviewWorkspacePage` currently transitions into `SanitizedPreviewPage` using local deterministic simulation (`buildPreviewFromReview`) when `onSanitizeSubmit` is not wired; Wave 2 integration should pass `onSanitizeSubmit` and `onEntityActionOverride` / `onManualBoxCreate` / `onManualBoxDelete` wired to `/api/v1/documents/{doc_id}/*`.
   - `App.tsx` currently defines two top-level tabs (`leak-inspector` and `review`); `SanitizedPreviewPage` is reached inline from `ReviewWorkspacePage` ("Sanitize & Verify") and is also exported from `features/preview/index.ts` if a dedicated top-level route/tab is added later.
   - `apps/web/vite.config.ts` and `apps/web/src/main.tsx` (owned by `@fe-design-shell`) need `vite/client` type declaration (`src/vite-env.d.ts`) and `defineConfig` from `vitest/config` for `npm run typecheck` to exit 0, plus `eslint.config.js` for `npm run lint`.

6. **Security Concerns / Audit Notes**
   - All `pdfjs-dist` `getDocument(...)` calls explicitly set `isEvalSupported: false` to honor the strict `script-src 'self'` (no-eval) CSP.
   - OOXML XML parsing in `inspectors.ts` defensively strips `<!DOCTYPE` and `<!ENTITY` declarations and enforces `MAX_ZIP_ENTRIES = 2000` and `MAX_XML_CHARS = 5_000_000` before `DOMParser`.
   - Zero raw PII is stored, logged, or rendered in `ReviewWorkspacePage` or `SanitizedPreviewPage` (`masked_preview` only), and `isActionAllowedForEntity` blocks `PSEUDONYMIZE` on `AADHAAR` / `IN_AADHAAR`.
   - Verified zero occurrences of `eval(`, `new Function`, `dangerouslySetInnerHTML`, `PyMuPDF`, or `LiteLLM` across `apps/web/src/features/**`.

7. **Integration Requirements**
   - Lead Orchestrator / `@fe-design-shell`:
     1. Add `apps/web/src/vite-env.d.ts` (`/// <reference types="vite/client" />`) to resolve `src/main.tsx(4,8)` TS2307 on `./styles/index.css`.
     2. In `apps/web/vite.config.ts`, import `defineConfig` from `'vitest/config'` (instead of `'vite'`) so `tsc -b --noEmit` accepts the `test` block in `tsconfig.node.json`.
     3. Add `apps/web/eslint.config.js` for `npm run lint` in CI.
