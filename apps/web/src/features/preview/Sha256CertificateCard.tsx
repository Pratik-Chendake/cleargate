import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  Lock,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { SanitizationCertificate } from './types';

export interface Sha256CertificateCardProps {
  certificate: SanitizationCertificate;
  onDownloadCertificate?: (certificate: SanitizationCertificate) => void;
}

export const Sha256CertificateCard: React.FC<Sha256CertificateCardProps> = ({
  certificate,
  onDownloadCertificate,
}) => {
  const [copiedField, setCopiedField] = useState<'in' | 'out' | null>(null);
  const { verification } = certificate;

  const handleCopy = async (value: string, field: 'in' | 'out') => {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      }
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1500);
    } catch {
      setCopiedField(field);
    }
  };

  const handleDownloadJson = () => {
    if (onDownloadCertificate) {
      onDownloadCertificate(certificate);
      return;
    }
    if (typeof window === 'undefined' || typeof Blob === 'undefined') return;
    const blob = new Blob([JSON.stringify(certificate, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${certificate.operation_id}-certificate.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="SHA-256 Sanitization Certificate"
      className={`rounded-xl border p-5 shadow-xs ${
        verification.passed
          ? 'border-emerald-300 bg-white'
          : 'border-rose-300 bg-rose-50/40'
      }`}
    >
      {/* Header Seal */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div className="flex items-start gap-3">
          <div
            className={`rounded-xl p-2.5 text-white ${
              verification.passed ? 'bg-emerald-700' : 'bg-rose-700'
            }`}
          >
            {verification.passed ? (
              <ShieldCheck className="h-6 w-6" aria-hidden="true" />
            ) : (
              <ShieldAlert className="h-6 w-6" aria-hidden="true" />
            )}
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-slate-900">
                Forensic Sanitization Certificate
              </h2>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                  verification.passed
                    ? 'bg-emerald-100 text-emerald-900'
                    : 'bg-rose-100 text-rose-900'
                }`}
              >
                {verification.passed
                  ? 'POST-EXPORT VERIFIED'
                  : 'DOC_REDACTION_VERIFICATION_FAILED'}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-slate-600">
              Operation <code>{certificate.operation_id}</code> &middot; Policy:{' '}
              <strong>{certificate.policy_name}</strong> &middot; Region:{' '}
              <span className="font-semibold text-slate-800">{certificate.region}</span>
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={handleDownloadJson}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-900 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-800"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Download Certificate JSON
        </button>
      </div>

      {/* SHA-256 Digests */}
      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>Input Document SHA-256</span>
            <button
              type="button"
              onClick={() => void handleCopy(certificate.input_sha256, 'in')}
              className="inline-flex items-center gap-1 text-slate-700 hover:text-slate-950"
            >
              {copiedField === 'in' ? (
                <>
                  <Check className="h-3 w-3 text-emerald-700" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  Copy
                </>
              )}
            </button>
          </div>
          <div className="mt-1 break-all font-mono text-xs text-slate-900">
            {certificate.input_sha256}
          </div>
        </div>

        <div className="rounded-lg border border-emerald-200 bg-emerald-50/50 p-3">
          <div className="flex items-center justify-between text-[11px] font-semibold text-emerald-900">
            <span>Sanitized Output SHA-256</span>
            <button
              type="button"
              onClick={() => void handleCopy(certificate.output_sha256, 'out')}
              className="inline-flex items-center gap-1 text-emerald-900 hover:text-emerald-950"
            >
              {copiedField === 'out' ? (
                <>
                  <Check className="h-3 w-3" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  Copy
                </>
              )}
            </button>
          </div>
          <div className="mt-1 break-all font-mono text-xs text-emerald-950">
            {certificate.output_sha256}
          </div>
        </div>
      </div>

      {/* Fail-Closed Verification Gates */}
      <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {[
          {
            label: 'Residual Text / Regex Matches',
            ok: verification.residual_matches === 0,
            value: `${verification.residual_matches} matches`,
          },
          {
            label: 'Metadata & XMP Stripped',
            ok: verification.metadata_stripped,
            value: verification.metadata_stripped ? 'Stripped' : 'Failed',
          },
          {
            label: 'Hidden Layers / Scripts',
            ok: verification.hidden_layers_stripped,
            value: verification.hidden_layers_stripped ? 'Purged' : 'Residual Found',
          },
          {
            label: 'Fresh Post-Export OCR Check',
            ok: verification.ocr_recheck_passed,
            value: verification.ocr_recheck_passed ? 'Passed' : 'Failed',
          },
        ].map((gate) => (
          <div
            key={gate.label}
            className="flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2"
          >
            {gate.ok ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
            ) : (
              <XCircle className="h-4 w-4 shrink-0 text-rose-600" aria-hidden="true" />
            )}
            <div>
              <div className="text-[11px] font-medium text-slate-600">{gate.label}</div>
              <div
                className={`text-xs font-bold ${
                  gate.ok ? 'text-emerald-900' : 'text-rose-900'
                }`}
              >
                {gate.value}
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Rasterized Pages & Entity Breakdown */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-3 text-xs text-slate-600">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 font-semibold text-slate-800">
            <Lock className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
            300-DPI Rasterized Pages:
          </span>
          {certificate.pages_rasterized.length > 0 ? (
            certificate.pages_rasterized.map((p) => (
              <span
                key={p}
                className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800"
              >
                P.{p}
              </span>
            ))
          ) : (
            <span>None</span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {Object.entries(certificate.entity_counts).map(([action, count]) => (
            <span
              key={action}
              className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-semibold text-slate-800"
            >
              {action}: {count}
            </span>
          ))}
        </div>
      </div>

      {verification.errors.length > 0 && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-rose-300 bg-rose-50 p-3 text-xs text-rose-900"
        >
          <strong>Fail-Closed Verification Errors:</strong>{' '}
          {verification.errors.join(' | ')}
        </div>
      )}
    </section>
  );
};
