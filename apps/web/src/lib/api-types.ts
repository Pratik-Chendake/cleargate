/**
 * Frozen Phase 1 MVP / Phase 0 Dev-Bridge TypeScript contracts.
 * Mirrors contracts/openapi.yaml and contracts/worker_schemas.json.
 * Zero raw PII values are ever represented in API responses.
 */

export type RegionCode = 'IN-BLR1' | 'IN-BOM1';

export type EntityAction = 'REDACT' | 'MASK_LAST4' | 'PSEUDONYMIZE' | 'IGNORE';

export type OutputFormat = 'pdf' | 'docx' | 'xlsx' | 'txt';

export type AadhaarMode = 'mask_last4' | 'redact';

export type RiskSeverity = 'critical' | 'high' | 'medium' | 'low' | 'neutral';

export type WorkspaceTabId = 'leak-inspector' | 'review';

export interface NormalizedBBox {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

export interface EntityItem {
  id: string;
  entity_type: string;
  detector_source: string;
  confidence: number;
  page_number: number;
  bbox: NormalizedBBox;
  masked_preview: string;
  recommended_action: EntityAction;
  user_action_override?: EntityAction | null;
  requires_human_attention: boolean;
}

export interface EntityListResponse {
  document_id: string;
  version_id: string;
  doc_category: string;
  items: EntityItem[];
  next_cursor: string | null;
}

export interface ManualBoxCreateRequest {
  page_number: number;
  bbox: NormalizedBBox;
  entity_type?: string;
  action?: Exclude<EntityAction, 'IGNORE'>;
}

export interface ManualBoxItem {
  id: string;
  document_id: string;
  page_number: number;
  bbox: NormalizedBBox;
  entity_type: string;
  action: EntityAction;
  created_at: string;
}

export interface SanitizeRequest {
  policy_id: string;
  output_format: OutputFormat;
  paranoid_rasterize_all_pages?: boolean;
  aadhaar_mode?: AadhaarMode;
  burn_labels?: boolean;
  include_certificate?: boolean;
}

export interface VerificationReport {
  passed: boolean;
  residual_matches: number;
  metadata_stripped: boolean;
  hidden_layers_stripped: boolean;
  ocr_recheck_passed: boolean;
  errors: string[];
}

export type SanitizationStatus = 'queued' | 'processing' | 'verified' | 'failed';

export interface SanitizationOperationResponse {
  op_id: string;
  document_id: string;
  status: SanitizationStatus;
  output_format: OutputFormat;
  output_sha256: string | null;
  download_url: string | null;
  pages_rasterized: number[];
  entity_counts: Record<string, number>;
  verification: VerificationReport | null;
  completed_at: string | null;
  error_code?: string | null;
}

export type DocumentProcessingStatus =
  | 'uploaded'
  | 'analyzing'
  | 'ready_for_review'
  | 'sanitized'
  | 'failed'
  | 'purged';

export interface DocumentSummary {
  id: string;
  filename: string;
  mime_type: string;
  page_count: number;
  size_bytes: number;
  status: DocumentProcessingStatus;
  doc_category?: string;
  entity_count?: number;
  created_at: string;
  expires_at?: string;
}

export interface PaginatedDocumentsResponse {
  items: DocumentSummary[];
  next_cursor: string | null;
}

export interface UploadPresignResponse {
  document_id: string;
  upload_url: string;
  storage_object_key: string;
  expires_in_seconds: number;
}

export interface UsageMeters {
  docs_used: number;
  docs_limit: number;
  pages_used: number;
  pages_limit: number;
  storage_bytes_used: number;
  storage_bytes_limit: number;
  period_end?: string;
}

export interface ErrorDetail {
  code: string;
  message: string;
  request_id: string;
  details?: Record<string, unknown>;
}

export interface ErrorEnvelope {
  error: ErrorDetail;
}
