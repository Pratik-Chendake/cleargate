export type SupportedFormat = 'pdf' | 'docx' | 'xlsx' | 'csv' | 'unknown';

export type FindingSeverity = 'high' | 'medium' | 'low' | 'info';

export type LeakCategory =
  | 'metadata'
  | 'xmp'
  | 'annotations_links'
  | 'active_script'
  | 'invisible_text'
  | 'tracked_changes'
  | 'comments'
  | 'hidden_sheets'
  | 'formula_injection'
  | 'embedded_objects'
  | 'incremental_history';

export interface LeakFinding {
  id: string;
  category: LeakCategory;
  severity: FindingSeverity;
  title: string;
  location: string;
  detail: string;
  sample?: string;
  remediation: string;
}

export interface InspectionStats {
  totalFindings: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface InspectionReport {
  fileName: string;
  fileSizeBytes: number;
  format: SupportedFormat;
  sha256Hex: string;
  inspectedAtIso: string;
  processingMs: number;
  riskLevel: 'clean' | 'low' | 'medium' | 'high';
  findings: LeakFinding[];
  stats: InspectionStats;
  /** Always true: inspection runs 100% locally in browser memory with zero network calls. */
  zeroUploadVerified: true;
  inspectorEngine: string;
}
