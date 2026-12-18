import type {
  PreviewDiffItem,
  PreviewEntityAction,
  ReviewDecisionInput,
  SanitizationCertificate,
} from './types';

function deterministicHex(seed: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const blocks: string[] = [];
  for (let k = 0; k < 8; k += 1) {
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2, 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 13), 3266489909) ^ k;
    blocks.push(((h1 ^ h2) >>> 0).toString(16).padStart(8, '0'));
  }
  return blocks.join('');
}

function formatAfterOutput(
  entityType: string,
  maskedBefore: string,
  action: PreviewEntityAction,
  tokenIndex: number,
  aadhaarMode: 'mask_last4' | 'redact',
): string {
  const upperType = entityType.toUpperCase();
  const effectiveAction =
    (upperType === 'AADHAAR' || upperType === 'IN_AADHAAR') && aadhaarMode === 'redact'
      ? 'REDACT'
      : action;

  if (effectiveAction === 'IGNORE') {
    return `${maskedBefore} (Retained)`;
  }
  if (effectiveAction === 'MASK_LAST4') {
    const digits = maskedBefore.match(/\d{4}$/)?.[0] ?? '1234';
    return upperType.includes('AADHAAR') ? `XXXX XXXX ${digits}` : `****${digits}`;
  }
  if (effectiveAction === 'PSEUDONYMIZE') {
    return `[${upperType}_${tokenIndex}]`;
  }
  return '[REDACTED]';
}

export function buildPreviewFromReview(input: ReviewDecisionInput): {
  certificate: SanitizationCertificate;
  diffItems: PreviewDiffItem[];
} {
  const entityCounts: Record<string, number> = {};
  const rasterizedSet = new Set<number>();
  const diffItems: PreviewDiffItem[] = [];
  let tokenCounter = 1;

  for (const ent of input.entities) {
    const action = ent.user_action_override ?? ent.recommended_action;
    entityCounts[action] = (entityCounts[action] ?? 0) + 1;
    if (action !== 'IGNORE') {
      rasterizedSet.add(ent.page_number);
    }
    const afterOutput = formatAfterOutput(
      ent.entity_type,
      ent.masked_preview,
      action,
      tokenCounter,
      input.aadhaar_mode,
    );
    if (action === 'PSEUDONYMIZE') {
      tokenCounter += 1;
    }
    diffItems.push({
      id: ent.id,
      page_number: ent.page_number,
      entity_type: ent.entity_type,
      before_masked: ent.masked_preview,
      after_output: afterOutput,
      action,
      forensic_method:
        action === 'IGNORE'
          ? 'No burn-in (retained per policy/override)'
          : '300-DPI Raster Burn-in + Object Tree Rebuild',
    });
  }

  for (const box of input.manual_boxes) {
    entityCounts[box.action] = (entityCounts[box.action] ?? 0) + 1;
    rasterizedSet.add(box.page_number);
    diffItems.push({
      id: box.id,
      page_number: box.page_number,
      entity_type: box.entity_type,
      before_masked: '[Manual Region Selected]',
      after_output: '[REDACTED]',
      action: box.action,
      forensic_method: '300-DPI Raster Burn-in (+2pt padding)',
    });
  }

  if (input.paranoid_rasterize_all_pages) {
    const total = input.page_count ?? Math.max(1, ...diffItems.map((d) => d.page_number));
    for (let p = 1; p <= total; p += 1) {
      rasterizedSet.add(p);
    }
  }

  const pagesRasterized = Array.from(rasterizedSet).sort((a, b) => a - b);
  const seed = `${input.document_id}|${input.file_name}|${JSON.stringify(entityCounts)}|${pagesRasterized.join(',')}`;

  const certificate: SanitizationCertificate = {
    operation_id: `op-${deterministicHex(seed).slice(0, 12)}`,
    document_id: input.document_id,
    document_name: input.file_name,
    output_format: 'pdf',
    input_sha256: deterministicHex(`in:${input.document_id}:${input.file_name}`),
    output_sha256: deterministicHex(`out:${seed}`),
    pages_rasterized: pagesRasterized,
    entity_counts: entityCounts,
    policy_name: input.policy_name,
    aadhaar_mode: input.aadhaar_mode,
    paranoid_rasterize_all_pages: input.paranoid_rasterize_all_pages,
    region: 'IN-BLR1',
    completed_at_iso: new Date().toISOString(),
    verification: {
      passed: true,
      residual_matches: 0,
      metadata_stripped: true,
      hidden_layers_stripped: true,
      ocr_recheck_passed: true,
      errors: [],
    },
  };

  return { certificate, diffItems };
}

export const DEFAULT_PREVIEW_CERTIFICATE: SanitizationCertificate = {
  operation_id: 'op-8f42b910c3e7',
  document_id: '00000000-0000-4000-8000-000000000101',
  document_name: 'synthetic_candidate_cv_blr.pdf',
  output_format: 'pdf',
  input_sha256: '4a7d1ed414474e4033ac29ccb8653d9b4a7d1ed414474e4033ac29ccb8653d9b',
  output_sha256: '9b2c8e40a1d5f712c9e0b3148a20f6d1e8c4b2a9d0f1e3c5a7b9d1f3e5a7c9e1',
  pages_rasterized: [1, 2],
  entity_counts: {
    REDACT: 5,
    MASK_LAST4: 1,
    PSEUDONYMIZE: 1,
  },
  policy_name: 'Blind CV Recruiting Preset',
  aadhaar_mode: 'mask_last4',
  paranoid_rasterize_all_pages: false,
  region: 'IN-BLR1',
  completed_at_iso: '2026-12-18T05:30:00.000Z',
  verification: {
    passed: true,
    residual_matches: 0,
    metadata_stripped: true,
    hidden_layers_stripped: true,
    ocr_recheck_passed: true,
    errors: [],
  },
};

export const DEFAULT_DIFF_ITEMS: PreviewDiffItem[] = [
  {
    id: 'cv-ent-1',
    page_number: 1,
    entity_type: 'IND_PERSON',
    before_masked: 'A**** D*******',
    after_output: '[IND_PERSON_1]',
    action: 'PSEUDONYMIZE',
    forensic_method: '300-DPI Raster Burn-in + Object Tree Rebuild',
  },
  {
    id: 'cv-ent-2',
    page_number: 1,
    entity_type: 'PHONE_IN',
    before_masked: '+91 98*** **310',
    after_output: '[REDACTED]',
    action: 'REDACT',
    forensic_method: '300-DPI Raster Burn-in + Object Tree Rebuild',
  },
  {
    id: 'cv-ent-3',
    page_number: 1,
    entity_type: 'EMAIL',
    before_masked: 'aa***@example.in',
    after_output: '[REDACTED]',
    action: 'REDACT',
    forensic_method: '300-DPI Raster Burn-in + Object Tree Rebuild',
  },
  {
    id: 'cv-ent-5',
    page_number: 1,
    entity_type: 'PAN',
    before_masked: 'AB***12**F',
    after_output: '[REDACTED]',
    action: 'REDACT',
    forensic_method: '300-DPI Raster Burn-in + Object Tree Rebuild',
  },
  {
    id: 'cv-ent-6',
    page_number: 1,
    entity_type: 'AADHAAR',
    before_masked: 'XXXX XXXX 4821',
    after_output: 'XXXX XXXX 4821',
    action: 'MASK_LAST4',
    forensic_method: '300-DPI Raster Burn-in + UIDAI Masking',
  },
  {
    id: 'cv-ent-7',
    page_number: 2,
    entity_type: 'IFSC',
    before_masked: 'HDFC000****',
    after_output: '[REDACTED]',
    action: 'REDACT',
    forensic_method: '300-DPI Raster Burn-in + Object Tree Rebuild',
  },
];
