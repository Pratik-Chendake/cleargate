/**
 * k6 Load & SLA Verification Suite for Privacy Workspace Control Plane & Worker Pipeline.
 *
 * Targets (from performance SLA):
 *   - Digital document sanitize E2E: p(95) <= 15,000 ms (15s)
 *   - Scanned / OCR document sanitize E2E: p(95) <= 60,000 ms (60s)
 *   - Control-plane HTTP error rate: < 1%
 *
 * Synthetic test payloads ONLY — zero real PII.
 *
 * Example usage:
 *   k6 run -e BASE_URL=http://localhost:8000/api/v1 \
 *          -e AUTH_EMAIL=perf-synth@example.invalid \
 *          -e AUTH_PASSWORD=Synthetic-Test-Only-Password-123! \
 *          -e POLICY_ID=00000000-0000-4000-8000-000000000001 \
 *          tests/load/k6_workspace.js
 */

import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const BASE_URL = (__ENV.BASE_URL || 'http://localhost:8000/api/v1').replace(/\/+$/, '');
const AUTH_EMAIL = __ENV.AUTH_EMAIL || 'perf-synth@example.invalid';
const AUTH_PASSWORD = __ENV.AUTH_PASSWORD || 'Synthetic-Test-Only-Password-123!';
const POLICY_ID = __ENV.POLICY_ID || '00000000-0000-4000-8000-000000000001';
const HEALTH_ONLY = (__ENV.HEALTH_ONLY || 'false').toLowerCase() === 'true';

const VUS_DIGITAL = parseInt(__ENV.VUS_DIGITAL || '2', 10);
const VUS_SCANNED = parseInt(__ENV.VUS_SCANNED || '1', 10);
const DURATION = __ENV.DURATION || '1m';

const digitalE2eMs = new Trend('digital_e2e_ms', true);
const scannedE2eMs = new Trend('scanned_e2e_ms', true);
const uploadInitMs = new Trend('upload_init_ms', true);
const sanitizePollMs = new Trend('sanitize_poll_ms', true);
const pipelineFailures = new Rate('pipeline_failures');

export const options = {
  scenarios: HEALTH_ONLY
    ? {
        health_probe: {
          executor: 'constant-vus',
          vus: 2,
          duration: DURATION,
          exec: 'runHealthProbe',
        },
      }
    : {
        digital_pipeline: {
          executor: 'constant-vus',
          vus: VUS_DIGITAL,
          duration: DURATION,
          exec: 'runDigitalPipeline',
          tags: { pipeline: 'digital' },
        },
        scanned_pipeline: {
          executor: 'constant-vus',
          vus: VUS_SCANNED,
          duration: DURATION,
          exec: 'runScannedPipeline',
          tags: { pipeline: 'scanned' },
        },
      },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    pipeline_failures: ['rate<0.01'],
    digital_e2e_ms: ['p(95)<=15000'],
    scanned_e2e_ms: ['p(95)<=60000'],
  },
};

function uuidv4() {
  // Deterministic-shape RFC 4122 v4 UUID for Idempotency-Key headers
  const hex = '0123456789abcdef';
  let out = '';
  for (let i = 0; i < 36; i += 1) {
    if (i === 8 || i === 13 || i === 18 || i === 23) {
      out += '-';
    } else if (i === 14) {
      out += '4';
    } else if (i === 19) {
      out += hex[(Math.floor(Math.random() * 16) & 0x3) | 0x8];
    } else {
      out += hex[Math.floor(Math.random() * 16)];
    }
  }
  return out;
}

/**
 * Build a minimal 1-page synthetic PDF (born-digital text with synthetic non-real markers).
 */
function buildSyntheticDigitalPdf() {
  const streamText =
    'BT /F1 12 Tf 72 720 Td (Synthetic Invoice REF-2026-001 PAN AAACP1234F Mobile +919800000001) Tj ET';
  const objects = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n',
    `4 0 obj << /Length ${streamText.length} >> stream\n${streamText}\nendstream endobj\n`,
    '5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n',
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = [];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) {
    pdf += `${String(off).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return pdf;
}

/**
 * Build a minimal 1-page synthetic image-only PDF (triggers OCR / scanned pipeline).
 */
function buildSyntheticScannedPdf() {
  // Minimal 4x4 RGB raw stream embedded as Image XObject with zero native text operators
  const rgbBytes = '\xfe\xfe\xfe'.repeat(16);
  const imgObj =
    `4 0 obj << /Type /XObject /Subtype /Image /Width 4 /Height 4 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length ${rgbBytes.length} >> stream\n` +
    `${rgbBytes}\nendstream endobj\n`;
  const pageDraw = 'q 400 0 0 600 72 150 cm /Im0 Do Q';
  const objects = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 5 0 R /Resources << /XObject << /Im0 4 0 R >> >> >> endobj\n',
    imgObj,
    `5 0 obj << /Length ${pageDraw.length} >> stream\n${pageDraw}\nendstream endobj\n`,
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = [];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) {
    pdf += `${String(off).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return pdf;
}

const DIGITAL_PDF_PAYLOAD = buildSyntheticDigitalPdf();
const SCANNED_PDF_PAYLOAD = buildSyntheticScannedPdf();

export function setup() {
  const healthRes = http.get(`${BASE_URL}/healthz`);
  check(healthRes, { 'healthz 200': (r) => r.status === 200 });

  if (HEALTH_ONLY) {
    return { token: null };
  }

  const loginRes = http.post(
    `${BASE_URL}/auth/login`,
    JSON.stringify({ email: AUTH_EMAIL, password: AUTH_PASSWORD }),
    { headers: { 'Content-Type': 'application/json' } }
  );

  if (loginRes.status !== 200) {
    fail(`Setup login failed with status ${loginRes.status}`);
  }

  const body = loginRes.json();
  const token = body.access_token || body.token || '';
  if (!token) {
    fail('Setup login response missing access_token');
  }
  return { token };
}

function executeDocumentPipeline(token, payload, filename, latencyTrend, maxWaitMs) {
  const startedAt = Date.now();
  const authHeaders = {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };

  // 1. Request 5-minute single-PUT pre-signed upload URL
  const initRes = http.post(
    `${BASE_URL}/documents/uploads`,
    JSON.stringify({
      filename,
      mime_type: 'application/pdf',
      size_bytes: payload.length,
    }),
    {
      headers: {
        ...authHeaders,
        'Idempotency-Key': uuidv4(),
      },
    }
  );
  uploadInitMs.add(initRes.timings.duration);

  const initOk = check(initRes, { 'upload init 201': (r) => r.status === 201 });
  if (!initOk) {
    pipelineFailures.add(1);
    return;
  }

  const initData = initRes.json();
  const docId = initData.document_id || initData.doc_id;
  const uploadUrl = initData.upload_url;

  // 2. Upload directly to object storage (S3/Spaces/MinIO pre-signed URL)
  const putRes = http.put(uploadUrl, payload, {
    headers: { 'Content-Type': 'application/pdf' },
  });
  if (!check(putRes, { 'presigned PUT 2xx': (r) => r.status >= 200 && r.status < 300 })) {
    pipelineFailures.add(1);
    return;
  }

  // 3. Finalize & enqueue detection job
  const finRes = http.post(`${BASE_URL}/documents/${docId}/finalize`, null, {
    headers: authHeaders,
  });
  if (!check(finRes, { 'finalize 202': (r) => r.status === 202 })) {
    pipelineFailures.add(1);
    return;
  }

  // 4. Poll entities until detection completes
  let entitiesReady = false;
  while (Date.now() - startedAt < maxWaitMs) {
    const entRes = http.get(`${BASE_URL}/documents/${docId}/entities?limit=50`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (entRes.status === 200) {
      entitiesReady = true;
      break;
    }
    sleep(0.5);
  }
  if (!entitiesReady) {
    pipelineFailures.add(1);
    return;
  }

  // 5. Enqueue forensic sanitization + fail-closed verification
  const sanRes = http.post(
    `${BASE_URL}/documents/${docId}/sanitize`,
    JSON.stringify({
      policy_id: POLICY_ID,
      output_format: 'pdf',
      paranoid_rasterize_all_pages: false,
      aadhaar_mode: 'mask_last4',
      burn_labels: true,
      include_certificate: true,
    }),
    {
      headers: {
        ...authHeaders,
        'Idempotency-Key': uuidv4(),
      },
    }
  );
  if (!check(sanRes, { 'sanitize queued 202': (r) => r.status === 202 })) {
    pipelineFailures.add(1);
    return;
  }

  const sanData = sanRes.json();
  const opId = sanData.op_id || sanData.operation_id || sanData.id;

  // 6. Poll sanitization status until completed & verified
  const pollStart = Date.now();
  let completed = false;
  while (Date.now() - startedAt < maxWaitMs) {
    const statusRes = http.get(`${BASE_URL}/documents/${docId}/sanitizations/${opId}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (statusRes.status === 200) {
      const body = statusRes.json();
      const state = String(body.status || '').toUpperCase();
      if (state === 'COMPLETED' || state === 'VERIFIED' || state === 'SUCCEEDED') {
        completed = check(body, {
          'verification passed': (b) => b.verification_passed !== false,
          'sha256 present': (b) => Boolean(b.output_sha256 || (b.certificate && b.certificate.output_sha256)),
        });
        break;
      }
      if (state === 'FAILED' || state === 'DOC_REDACTION_VERIFICATION_FAILED') {
        completed = false;
        break;
      }
    }
    sleep(0.5);
  }

  sanitizePollMs.add(Date.now() - pollStart);
  const totalElapsedMs = Date.now() - startedAt;
  latencyTrend.add(totalElapsedMs);
  pipelineFailures.add(completed ? 0 : 1);
}

export function runHealthProbe() {
  const res = http.get(`${BASE_URL}/healthz`);
  const ok = check(res, { 'healthz 200': (r) => r.status === 200 });
  pipelineFailures.add(ok ? 0 : 1);
  sleep(0.2);
}

export function runDigitalPipeline(data) {
  executeDocumentPipeline(
    data.token,
    DIGITAL_PDF_PAYLOAD,
    'synthetic-digital-invoice.pdf',
    digitalE2eMs,
    15000
  );
}

export function runScannedPipeline(data) {
  executeDocumentPipeline(
    data.token,
    SCANNED_PDF_PAYLOAD,
    'synthetic-scanned-kyc.pdf',
    scannedE2eMs,
    60000
  );
}
