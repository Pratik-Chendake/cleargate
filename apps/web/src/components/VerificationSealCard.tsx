import { useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCheck2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { OutputFormat, VerificationReport } from '../lib/api-types';
import { RiskBadge } from './RiskBadge';

export interface VerificationSealCardProps {
  outputSha256: string | null;
  verification: VerificationReport | null;
  outputFormat?: OutputFormat;
  completedAt?: string | null;
  pagesRasterized?: number[];
  onDownload?: () => void;
  onDownloadCertificate?: () => void;
  className?: string;
}

interface CheckItem {
  label: string;
  passed: boolean;
}

export function VerificationSealCard({
  outputSha256,
  verification,
  outputFormat,
  completedAt,
  pagesRasterized = [],
  onDownload,
  onDownloadCertificate,
  className = '',
}: VerificationSealCardProps) {
  const [copied, setCopied] = useState(false);

  const isVerified =
    Boolean(verification?.passed) &&
    verification?.residual_matches === 0 &&
    Boolean(verification?.metadata_stripped) &&
    Boolean(verification?.hidden_layers_stripped) &&
    Boolean(verification?.ocr_recheck_passed);

  const isFailed = verification !== null && !isVerified;

  const handleCopyHash = async () => {
    if (!outputSha256 || typeof navigator === 'undefined' || !navigator.clipboard) {
      return;
    }
    try {
      await navigator.clipboard.writeText(outputSha256);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  const checks: CheckItem[] = verification
    ? [
        {
          label: `Residual Leak Scan (${verification.residual_matches} matches)`,
          passed: verification.residual_matches === 0,
        },
        {
          label: 'Metadata & XMP History Stripped',
          passed: verification.metadata_stripped,
        },
        {
          label: 'Hidden Layers / Revisions Removed',
          passed: verification.hidden_layers_stripped,
        },
        {
          label: 'Fresh 300-DPI OCR Recheck Passed',
          passed: verification.ocr_recheck_passed,
        },
      ]
    : [];

  return (
    <section
      aria-label="Cryptographic sanitization verification seal"
      className={`rounded-xl border bg-surface p-5 shadow-xs ${
        isVerified
          ? 'border-risk-safe-border'
          : isFailed
            ? 'border-risk-critical-border'
            : 'border-border'
      } ${className}`.trim()}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border ${
              isVerified
                ? 'border-risk-safe-border bg-risk-safe-bg text-risk-safe-fg'
                : isFailed
                  ? 'border-risk-critical-border bg-risk-critical-bg text-risk-critical-fg'
                  : 'border-border bg-surface-muted text-ink-muted'
            }`}
          >
            {isVerified ? (
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            ) : isFailed ? (
              <ShieldAlert className="h-5 w-5" aria-hidden="true" />
            ) : (
              <FileCheck2 className="h-5 w-5" aria-hidden="true" />
            )}
          </div>

          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-ink">
                Post-Export Forensic Verification Seal
              </h3>
              {isVerified ? (
                <RiskBadge severity="low" label="VERIFIED CLEAN" />
              ) : isFailed ? (
                <RiskBadge severity="critical" label="VERIFICATION FAILED" />
              ) : (
                <RiskBadge severity="neutral" label="AWAITING EXPORT" />
              )}
            </div>

            <p className="mt-1 text-xs text-ink-muted">
              {isVerified
                ? 'Fail-closed post-export scan confirmed zero residual PII, stripped metadata, and fresh object-tree rebuild.'
                : isFailed
                  ? 'Export blocked by fail-closed verifier (DOC_REDACTION_VERIFICATION_FAILED). Review residual findings before release.'
                  : 'Run forensic sanitization to generate a SHA-256 verification seal.'}
            </p>
          </div>
        </div>

        {outputFormat ? (
          <span className="rounded-md border border-border bg-surface-muted px-2 py-1 font-mono text-xs font-medium uppercase text-ink-secondary">
            {outputFormat}
          </span>
        ) : null}
      </div>

      {outputSha256 ? (
        <div className="mt-4 rounded-lg border border-border bg-canvas p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
              Output SHA-256 Digest
            </span>
            <button
              type="button"
              onClick={handleCopyHash}
              className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[11px] font-medium text-ink-secondary hover:bg-surface-muted"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-risk-safe-fg" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>Copy SHA-256</span>
                </>
              )}
            </button>
          </div>
          <p className="mt-1 break-all font-mono text-xs text-ink">{outputSha256}</p>
        </div>
      ) : null}

      {checks.length > 0 ? (
        <ul className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
          {checks.map((item) => (
            <li
              key={item.label}
              className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium ${
                item.passed
                  ? 'border-risk-safe-border bg-risk-safe-bg/60 text-risk-safe-fg'
                  : 'border-risk-critical-border bg-risk-critical-bg text-risk-critical-fg'
              }`}
            >
              {item.passed ? (
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
              )}
              <span>{item.label}</span>
            </li>
          ))}
        </ul>
      ) : null}

      {isFailed && verification && verification.errors.length > 0 ? (
        <div
          role="alert"
          className="mt-4 rounded-lg border border-risk-critical-border bg-risk-critical-bg p-3 text-xs text-risk-critical-fg"
        >
          <p className="font-semibold">DOC_REDACTION_VERIFICATION_FAILED</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-4">
            {verification.errors.map((err, idx) => (
              <li key={`${idx}-${err}`}>{err}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3 text-xs text-ink-muted">
        <div className="flex flex-wrap items-center gap-3 tabular-nums">
          <span>
            Rasterized pages: <strong className="text-ink">{pagesRasterized.length}</strong>
          </span>
          {completedAt ? (
            <span>
              Verified at: <strong className="text-ink">{completedAt}</strong>
            </span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onDownloadCertificate ? (
            <button
              type="button"
              onClick={onDownloadCertificate}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary hover:bg-surface-muted"
            >
              <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Certificate</span>
            </button>
          ) : null}

          {onDownload && isVerified ? (
            <button
              type="button"
              onClick={onDownload}
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white hover:bg-accent-hover"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Download Clean File</span>
            </button>
          ) : null}
        </div>
      </div>
    </section>
  );
}
