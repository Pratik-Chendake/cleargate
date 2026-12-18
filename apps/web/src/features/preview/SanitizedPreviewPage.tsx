import React from 'react';
import { ArrowLeft, Download, FileCheck2 } from 'lucide-react';
import { RedactionDiffView } from './RedactionDiffView';
import { Sha256CertificateCard } from './Sha256CertificateCard';
import { DEFAULT_DIFF_ITEMS, DEFAULT_PREVIEW_CERTIFICATE } from './previewBuilder';
import type { PreviewDiffItem, SanitizationCertificate } from './types';

export interface SanitizedPreviewPageProps {
  certificate?: SanitizationCertificate;
  diffItems?: PreviewDiffItem[];
  hiddenLayersStripped?: string[];
  downloadUrl?: string | null;
  onBackToReview?: () => void;
  onDownloadSanitized?: (certificate: SanitizationCertificate) => void;
}

const DEFAULT_STRIPPED_LAYERS = [
  'PDF /Info (Author, Creator, Producer)',
  'Catalog /Metadata (XMP History)',
  '/Annots & External URI Links',
  'Incremental %%EOF Object History',
];

export const SanitizedPreviewPage: React.FC<SanitizedPreviewPageProps> = ({
  certificate = DEFAULT_PREVIEW_CERTIFICATE,
  diffItems = DEFAULT_DIFF_ITEMS,
  hiddenLayersStripped = DEFAULT_STRIPPED_LAYERS,
  downloadUrl = null,
  onBackToReview,
  onDownloadSanitized,
}) => {
  const handleDownloadOutput = () => {
    if (onDownloadSanitized) {
      onDownloadSanitized(certificate);
      return;
    }
    if (downloadUrl && typeof window !== 'undefined') {
      window.open(downloadUrl, '_blank', 'noopener,noreferrer');
    }
  };

  return (
    <div className="space-y-6 text-slate-900">
      {/* Top Action Bar */}
      <header className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white px-5 py-3.5 shadow-xs">
        <div className="flex items-center gap-3">
          <div className="rounded-lg bg-slate-900 p-2 text-white">
            <FileCheck2 className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-base font-bold text-slate-900">
              Sanitized Export Preview &amp; Verification
            </h1>
            <p className="text-xs text-slate-600">
              {certificate.document_name} &middot; Output format:{' '}
              <span className="font-semibold uppercase">{certificate.output_format}</span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onBackToReview && (
            <button
              type="button"
              onClick={onBackToReview}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-100"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Back to 3-Pane Review
            </button>
          )}
          {(downloadUrl || onDownloadSanitized) && certificate.verification.passed && (
            <button
              type="button"
              onClick={handleDownloadOutput}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-800"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download Sanitized File
            </button>
          )}
        </div>
      </header>

      {/* SHA-256 Verification Certificate Card */}
      <Sha256CertificateCard certificate={certificate} />

      {/* Split Before / After Diff */}
      <RedactionDiffView
        diffItems={diffItems}
        pagesRasterized={certificate.pages_rasterized}
        hiddenLayersStripped={hiddenLayersStripped}
      />
    </div>
  );
};
