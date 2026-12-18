import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import {
  DEFAULT_PREVIEW_CERTIFICATE,
  SanitizedPreviewPage,
  Sha256CertificateCard,
  buildPreviewFromReview,
} from './index';

afterEach(() => {
  cleanup();
});

describe('Sanitized Preview & SHA-256 Certificate', () => {
  it('builds deterministic preview certificate and diff items from review overrides and manual boxes', () => {
    const result = buildPreviewFromReview({
      document_id: 'doc-123',
      file_name: 'synthetic_gst.pdf',
      policy_name: 'India DPDP Strict',
      aadhaar_mode: 'mask_last4',
      paranoid_rasterize_all_pages: true,
      page_count: 3,
      entities: [
        {
          id: 'e1',
          page_number: 1,
          entity_type: 'AADHAAR',
          masked_preview: 'XXXX XXXX 4821',
          recommended_action: 'MASK_LAST4',
          user_action_override: null,
        },
        {
          id: 'e2',
          page_number: 2,
          entity_type: 'GSTIN',
          masked_preview: '29AB***12**F1Z5',
          recommended_action: 'PSEUDONYMIZE',
          user_action_override: 'REDACT',
        },
      ],
      manual_boxes: [
        {
          id: 'm1',
          page_number: 1,
          entity_type: 'MANUAL_REDACTION',
          action: 'REDACT',
        },
      ],
    });

    expect(result.certificate.pages_rasterized).toEqual([1, 2, 3]);
    expect(result.certificate.output_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(result.certificate.verification.passed).toBe(true);
    expect(result.diffItems).toHaveLength(3);
    expect(result.diffItems[0].after_output).toBe('XXXX XXXX 4821');
    expect(result.diffItems[1].after_output).toBe('[REDACTED]');
    expect(result.diffItems[2].before_masked).toBe('[Manual Region Selected]');
  });

  it('renders SanitizedPreviewPage, filters diff rows by action, and displays fail-closed verification failure state', () => {
    render(<SanitizedPreviewPage />);

    expect(screen.getByText('POST-EXPORT VERIFIED')).toBeTruthy();
    expect(screen.getByText(DEFAULT_PREVIEW_CERTIFICATE.output_sha256)).toBeTruthy();

    // Filter to MASK_LAST4 only
    fireEvent.click(screen.getByRole('button', { name: 'MASK_LAST4' }));
    expect(screen.getByText(/P\.1 · AADHAAR/)).toBeTruthy();
    expect(screen.queryByText(/P\.1 · PHONE_IN/)).toBeNull();

    cleanup();

    // Fail-closed error display when verification.passed is false
    render(
      <Sha256CertificateCard
        certificate={{
          ...DEFAULT_PREVIEW_CERTIFICATE,
          verification: {
            passed: false,
            residual_matches: 1,
            metadata_stripped: true,
            hidden_layers_stripped: false,
            ocr_recheck_passed: false,
            errors: ['Residual hidden layer detected during post-export verification'],
          },
        }}
      />,
    );

    expect(screen.getByText('DOC_REDACTION_VERIFICATION_FAILED')).toBeTruthy();
    expect(
      screen.getByText(/Residual hidden layer detected during post-export verification/i),
    ).toBeTruthy();
  });
});
