# ADR 001: Tech Stack & India Data Residency

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decision Scope:** Control Plane (`apps/api` / `privacy-core`), Worker (`services/worker` / `doc-worker`), Web Studio (`apps/web` / `web-studio`), Job Queue, and Cloud Hosting Regions.

---

## Context

Indian recruitment agencies, Metro CA firms, and boutique legal practices handling Aadhaar, PAN, GSTIN, financial statements, and privileged contracts require strict **India data residency** (DPDP Rules 2025, CERT-In 2022 Directions, sector compliance), predictable low-latency Bengaluru/Mumbai connectivity, low infrastructure overhead for lean early operations, and strict isolation between web/API control planes and untrusted document parsing.

## Decision

1. **Primary Cloud Residency:**
   - **Compute & S3-Compatible Object Storage:** DigitalOcean Bangalore (`blr1`) for managed PostgreSQL 16, container runtime, and DO Spaces (`blr1` S3-compatible bucket with `/{org_id}/...` tenant prefixing).
   - **Cryptographic Key Management & WORM Audit Archive:** AWS Mumbai (`ap-south-1`) for AWS KMS customer-managed envelope keys (AES-256-GCM DEK wrapping), S3 Object Lock WORM compliance archive, and India-resident transactional email (SES).
2. **Backend Control Plane (`privacy-core`):**
   - **Python 3.12 (`>=3.12,<3.13`) + FastAPI (`>=0.115.0,<1.0.0`) + Pydantic v2 (`>=2.9.0,<3.0.0`) + SQLAlchemy 2 (`>=2.0.35,<2.2.0`) + `psycopg[binary]` (`>=3.2.0`) + Alembic (`>=1.14.0`).**
   - Strictly forbids importing C/C++ document parsers (`pikepdf`, `pypdfium2`, `lxml`, etc.) inside `apps/api`.
3. **Background Job Queue:**
   - **Procrastinate (`procrastinate[psycopg]>=2.15.0`)** backed directly by PostgreSQL 16 instead of introducing Redis/Celery or RabbitMQ.
4. **Frontend Workstation (`web-studio`):**
   - **React 19 (`^19.0.0`) + TypeScript (`^5.7.2`) + Vite (`^6.0.3`) + Tailwind CSS v4 (`^4.0.0`)**, bundled as a static SPA with `pdfjs-dist` (`^4.8.69`) and `jszip` (`^3.10.1`) for client-side inspection and bounding-box canvas review, deployed under strict `no-eval` CSP with zero secrets in `VITE_*`.
5. **Local Development Footprint:**
   - Single `docker-compose.yml` target under 3 GB RAM (`postgres:16-alpine`, `minio`, `api`, `worker`, optional `--profile av` ClamAV) and `uv` with Python 3.12 on Windows/WSL2.

## Consequences

### Positive
- **100% India Data Residency:** Raw documents, metadata, backups, KMS keys, and audit logs never leave `blr1` (Bangalore) and `ap-south-1` (Mumbai).
- **Operational Simplicity:** Procrastinate eliminates an entire Redis/Valkey broker tier while giving ACID job enqueueing in the same PostgreSQL transaction as document status updates and `usage_meters` increments.
- **Zero-Upload Browser Triage:** React 19 + `pdfjs-dist` + `jszip` enables the free client-side Hidden-Leak Inspector without incurring server compute or storing user files.
- **Fast Type-Safe Contracts:** Shared Pydantic v2 / OpenAPI 3.1.0 / JSON Schema 2020-12 contracts keep `privacy-core`, `doc-worker`, and `web-studio` aligned.

### Negative / Mitigations
- **PostgreSQL Connection & Queue Contention:** Procrastinate shares PostgreSQL connections with API transactions. Mitigated via bounded async pools, transaction-local RLS (`set_config(..., true)`), and short job-claiming transactions.
- **Windows Asyncio Event Loop Quirk:** `psycopg` async requires `WindowsSelectorEventLoopPolicy` on Windows local environments; handled explicitly in `apps/api/app/db/`.

## Alternatives Considered

- **Redis + Celery / RQ:** Rejected for MVP due to extra stateful infrastructure, non-transactional job enqueueing relative to Postgres RLS state, and additional memory footprint on local 16 GB Windows developer machines.
- **US/EU Cloud Regions with Standard Contractual Clauses:** Rejected; Indian regulated buyers (CA/Legal/HR) require domestic `blr1`/`ap-south-1` residency by default.
- **Next.js SSR Server:** Rejected; static React 19 SPA avoids server-side secret exposure, enforces strict static CSP, and cleanly separates browser-only leak inspection from the FastAPI control plane.
