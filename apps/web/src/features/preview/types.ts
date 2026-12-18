export type PreviewEntityAction = 'REDACT' | 'MASK_LAST4' | 'PSEUDONYMIZE' | 'IGNORE';

export interface VerificationReport {
  passed: boolean;
  residual_matches: number;
  metadata_stripped: boolean;
  hidden_layers_stripped: boolean;
  ocr_recheck_passed: boolean;
  errors: string[];
}

export interface SanitizationCertificate {
  operation_id: string;
  document_id: string;
  document_name: string;
  output_format: 'pdf' | 'docx' | 'xlsx' | 'txt';
  input_sha256: string;
  output_sha256: string;
  pages_rasterized: number[];
  entity_counts: Record<string, number>;
  policy_name: string;
  aadhaar_mode: 'mask_last4' | 'redact';
  paranoid_rasterize_all_pages: boolean;
  region: string;
  completed_at_iso: string;
  verification: VerificationReport;
}

export interface PreviewDiffItem {
  id: string;
  page_number: number;
  entity_type: string;
  before_masked: string;
  after_output: string;
  action: PreviewEntityAction;
  forensic_method: string;
}

export interface ReviewDecisionInput {
  document_id: string;
  file_name: string;
  policy_name: string;
  aadhaar_mode: 'mask_last4' | 'redact';
  paranoid_rasterize_all_pages: boolean;
  page_count?: number;
  entities: Array<{
    id: string;
    page_number: number;
    entity_type: string;
    masked_preview: string;
    recommended_action: PreviewEntityAction;
    user_action_override: PreviewEntityAction | null;
  }>;
  manual_boxes: Array<{
    id: string;
    page_number: number;
    entity_type: string;
    action: PreviewEntityAction;
  }>;
}
