---
trigger: glob
globs:
  - "apps/api/**"
  - "apps/web/**"
  - "services/worker/**"
  - "contracts/**"
description: Protect frozen OpenAPI and worker JSON schemas and enforce API versioning, error envelopes, normalized coordinates, and zero-PII payloads.
---

# Frozen API & Worker Contracts Rules

1. **Contract Ownership**
   - `contracts/openapi.yaml` and `contracts/worker_schemas.json` are owned exclusively by the Lead Orchestrator.
   - Specialists MUST treat both files as read-only and match their schemas exactly (`additionalProperties: false` in `worker_schemas.json`). If a contract gap is found, report it to `@coordinator` instead of editing `contracts/` directly.

2. **Control Plane HTTP Conventions (`contracts/openapi.yaml`)**
   - All endpoints live under `/api/v1` (except health paths mounted under the `/api/v1` base server).
   - Return RFC 9457-inspired `ErrorEnvelope` JSON (`error.code`, `error.message`, `error.request_id`, optional `error.details`) on all 4xx/5xx responses.
   - Require `Idempotency-Key` (UUID) on mutating dispatches (`POST /documents/uploads`, `POST /documents/{doc_id}/sanitize`).
   - Use keyset cursor pagination (`cursor`, `limit`, `next_cursor`)—never offset pagination on document, entity, or audit lists.

3. **Zero Raw PII & Coordinate Normalization**
   - API payloads (`EntityItem`, `EntityListResponse`) MUST NEVER return raw PII text; expose `masked_preview` and metadata only.
   - Worker outputs (`NormalizedDocument`, `DetectedEntityCandidate`, `RedactionDecision`) MUST conform to `contracts/worker_schemas.json` with zero raw PII persisted to DB or stdout logs.
   - All PDF/image bounding boxes (`NormalizedBBox` / `BBoxNormalized`) MUST use normalized `[0.0, 1.0]` coordinates (`x0`, `y0`, `x1`, `y1`).

4. **Frontend Security & Boundary (`apps/web`)**
   - Never expose secrets or backend credentials in `VITE_*` environment variables.
   - Maintain strict CSP (`no-eval`) and keep Phase 0 Leak Inspector operations 100% client-side with zero uploads.
