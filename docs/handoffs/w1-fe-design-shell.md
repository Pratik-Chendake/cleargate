# Specialist Handoff — `w1-fe-design-shell`

1. **Files Created / Modified**
   - `apps/web/index.html` — SPA root HTML with strict no-eval Content-Security-Policy meta tag (`script-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`) and neutral workspace title (`Privacy Studio`).
   - `apps/web/vite.config.ts` — Vite 6 + `@vitejs/plugin-react` + `@tailwindcss/vite` + Vitest (`jsdom`) configuration with `sourcemap: false`, manual vendor chunk splitting (`react`, `pdfjs`, `archive`), `/api` localhost proxy, and strict dev/preview security headers (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`).
   - `apps/web/tsconfig.json`, `apps/web/tsconfig.app.json`, `apps/web/tsconfig.node.json` — Strict TypeScript 5.7 project-reference configuration (`strict: true`, `noUnusedLocals`, `noUnusedParameters`, `react-jsx`).
   - `apps/web/wrangler.jsonc` — Cloudflare Workers Static Assets deployment config (`web-studio`, `./dist`, SPA fallback) with documented edge CSP security headers.
   - `apps/web/src/styles/tokens.css`, `apps/web/src/styles/index.css` — Tailwind v4 `@theme` design tokens (`#F8FAFC` canvas, `#0F172A` sidebar, `#1D4ED8` security accent, WCAG AA risk/verification palette, tabular numerals, focus-visible rings).
   - `apps/web/src/lib/api-types.ts` — TypeScript contracts mirroring `contracts/openapi.yaml` and `contracts/worker_schemas.json` (`EntityItem`, `EntityListResponse`, `NormalizedBBox`, `SanitizeRequest`, `VerificationReport`, `SanitizationOperationResponse`, `DocumentSummary`, `UsageMeters`, `ErrorEnvelope`, `RegionCode`).
   - `apps/web/src/components/RiskBadge.tsx` — WCAG AA severity badge component (`critical`, `high`, `medium`, `low`, `neutral`).
   - `apps/web/src/components/TenantRegionBadge.tsx` — India data residency indicator (`IN-BLR1` default Bangalore `blr1` / `IN-BOM1` Mumbai `ap-south-1`).
   - `apps/web/src/components/QuotaMeterBar.tsx` — Accessible `role="progressbar"` quota meter with emerald/amber/critical threshold transitions.
   - `apps/web/src/components/DataTable.tsx` — Typed generic table with sortable headers (`aria-sort`), empty/loading states, and row selection.
   - `apps/web/src/components/DropzoneUploader.tsx` — Keyboard-accessible drag-and-drop file selector validating allowed extensions, non-empty size, and size limits with `local-only` ("100% Browser-Only · Zero Network Upload") and `workspace` mode badges.
   - `apps/web/src/components/VerificationSealCard.tsx` — Fail-closed post-export forensic verification card displaying SHA-256 digest with copy action, 4-point verification matrix, and `DOC_REDACTION_VERIFICATION_FAILED` alert state when `passed === false` or `residual_matches > 0`.
   - `apps/web/src/components/AppShell.tsx` — Calm cybersecurity workstation shell (`#0F172A` sidebar + mobile drawer, `#F8FAFC` main canvas, `IN-BLR1` `TenantRegionBadge`, accessible primary nav).
   - `apps/web/src/components/index.ts` — Public component barrel exports.
   - `apps/web/src/main.tsx` — React 19 `createRoot` mount inside `StrictMode`.
   - `apps/web/src/App.tsx` — Connects `LeakInspectorPage` (from `./features/leak-inspector`) and `ReviewWorkspacePage` (from `./features/review`) via `AppShell` navigation tabs and header switcher.
   - `apps/web/src/components/__tests__/DesignSystemShell.test.tsx` — Vitest + `@testing-library/react` unit tests for `TenantRegionBadge`, `QuotaMeterBar`, `DataTable`, `DropzoneUploader`, `VerificationSealCard`, and `AppShell`.

2. **Features Implemented**
   - Neutral branding decoupled from `cleargate` workspace codename (`web-studio` / `Privacy Studio`).
   - Tailwind v4 `@theme` design tokens implementing `#F8FAFC` canvas, `#0F172A` sidebar, and WCAG AA risk colors.
   - Strict CSP (`no-eval`, `script-src 'self'`, `object-src 'none'`, zero `VITE_*` secrets) across `index.html`, `vite.config.ts` dev/preview headers, and `wrangler.jsonc` header specification.
   - Complete reusable UI component library (`AppShell`, `TenantRegionBadge`, `DataTable`, `DropzoneUploader`, `QuotaMeterBar`, `VerificationSealCard`, `RiskBadge`) plus `api-types.ts` aligned with `contracts/openapi.yaml`.
   - Tabbed workstation navigation connecting `./features/leak-inspector` (`LeakInspectorPage`) and `./features/review` (`ReviewWorkspacePage`).

3. **Tests Executed**
   - `apps/web/node_modules` is absent because `npm install` is deferred to the Lead Orchestrator at Wave 1 integration (per brief constraint: do NOT run `npm install`). Therefore, `npm run typecheck`, `npm test`, and `npm run build` have not yet been executed in this container.
   - Executed JSON/JSONC syntax validation and forbidden-pattern static scan via Node + PowerShell:
     ```powershell
     node -e "const fs = require('fs'); for (const f of ['apps/web/tsconfig.json', 'apps/web/tsconfig.app.json', 'apps/web/tsconfig.node.json']) { JSON.parse(fs.readFileSync(f, 'utf8')); console.log('JSON OK:', f); } const rawWrangler = fs.readFileSync('apps/web/wrangler.jsonc', 'utf8').replace(/^\s*\/\/.*$/gm, ''); JSON.parse(rawWrangler); console.log('JSONC OK: apps/web/wrangler.jsonc');"
     Select-String -Path "apps/web/index.html","apps/web/vite.config.ts","apps/web/wrangler.jsonc","apps/web/src/main.tsx","apps/web/src/App.tsx","apps/web/src/styles/*","apps/web/src/lib/*","apps/web/src/components/*.ts","apps/web/src/components/*.tsx","apps/web/src/components/__tests__/*.tsx" -Pattern "unsafe-eval|new Function|\beval\(|cleargate|ClearGate|PyMuPDF|fitz" -CaseSensitive:$false
     ```

4. **Actual Test Output (Verbatim)**
   ```text
   JSON OK: apps/web/tsconfig.json
   JSON OK: apps/web/tsconfig.app.json
   JSON OK: apps/web/tsconfig.node.json
   JSONC OK: apps/web/wrangler.jsonc
   ```
   (`Select-String` returned 0 matches / empty output for forbidden patterns.)

5. **Known Limitations / TODOs**
   - `npm run typecheck`, `npm test`, and `npm run build` must be run by the Lead Orchestrator after running `npm install` in `apps/web/` and once `@fe-review-studio` finishes exporting `LeakInspectorPage` from `apps/web/src/features/leak-inspector/index.ts` and `ReviewWorkspacePage` from `apps/web/src/features/review/index.ts`.
   - `App.tsx` renders `<QuotaMeterBar />` in the sidebar footer with placeholder Wave 1 demo meter values (`18 / 100 docs`); wire to `/api/v1/billing/usage` in Wave 2 API integration.
   - `eslint.config.*` is not yet present in `apps/web/` (outside owned file list); Lead should add flat ESLint config before running `npm run lint`.

6. **Security Concerns / Audit Notes**
   - CSP in `apps/web/index.html` and `apps/web/vite.config.ts` forbids `'unsafe-eval'` and inline scripts (`script-src 'self'`). `style-src` permits `'unsafe-inline'` for Vite CSS/Tailwind/PDF.js rendering; tighten via nonce/hash if required later.
   - For Cloudflare Pages / Workers Static Assets deployment, ensure `public/_headers` (or Cloudflare Transform Rules) enforces the HTTP `Content-Security-Policy` (including `frame-ancestors 'none'`) and `X-Frame-Options: DENY` headers documented in `apps/web/wrangler.jsonc`, since HTML `<meta>` CSP cannot enforce `frame-ancestors`.
   - `VerificationSealCard` enforces fail-closed rendering: any report with `passed !== true`, `residual_matches > 0`, or false check flags blocks the clean download action and surfaces `DOC_REDACTION_VERIFICATION_FAILED`.

7. **Integration Requirements**
   - Requires `@fe-review-studio` to export named zero-required-prop React components `LeakInspectorPage` from `apps/web/src/features/leak-inspector/index.ts` and `ReviewWorkspacePage` from `apps/web/src/features/review/index.ts`.
   - Lead Orchestrator Wave 1 integration command sequence in `apps/web`:
     1. `npm install`
     2. `npm run typecheck`
     3. `npm test`
     4. `npm run build`
