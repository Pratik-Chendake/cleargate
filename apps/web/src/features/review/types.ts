export type EntityAction = 'REDACT' | 'MASK_LAST4' | 'PSEUDONYMIZE' | 'IGNORE';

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
  user_action_override: EntityAction | null;
  requires_human_attention: boolean;
}

export interface ManualBox {
  id: string;
  page_number: number;
  bbox: NormalizedBBox;
  entity_type: string;
  action: EntityAction;
  label?: string;
}

export interface SyntheticPageLine {
  text: string;
  y: number;
  x?: number;
  bold?: boolean;
  muted?: boolean;
  fontSize?: number;
}

export interface SyntheticPageRenderSpec {
  page_number: number;
  title: string;
  width_pt: number;
  height_pt: number;
  lines: SyntheticPageLine[];
}

export interface ReviewDocumentSample {
  id: 'indian-cv' | 'gst-invoice' | 'legal-brief';
  label: string;
  document_id: string;
  version_id: string;
  file_name: string;
  doc_category: string;
  policy_id: string;
  policy_name: string;
  page_count: number;
  hidden_layers_stripped_preview: string[];
  pages: SyntheticPageRenderSpec[];
  entities: EntityItem[];
}

export interface ReviewSanitizePayload {
  document_id: string;
  file_name: string;
  policy_id: string;
  policy_name: string;
  doc_category: string;
  entities: EntityItem[];
  manual_boxes: ManualBox[];
  aadhaar_mode: 'mask_last4' | 'redact';
  paranoid_rasterize_all_pages: boolean;
}
