import React, { useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  FileSpreadsheet,
  FileText,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  inspectCsvBuffer,
  inspectDocxBuffer,
  inspectFile,
  inspectPdfBuffer,
  inspectXlsxBuffer,
} from './inspectors';
import { INSPECTOR_SAMPLES, type InspectorSampleSpec } from './samples';
import type { FindingSeverity, InspectionReport, LeakCategory } from './types';

export interface LeakInspectorPageProps {
  onReportGenerated?: (report: InspectionReport) => void;
  onProceedToSanitize?: (report: InspectionReport) => void;
}

const SEVERITY_BADGE: Record<FindingSeverity, string> = {
  high: 'bg-rose-50 text-rose-800 border-rose-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-sky-50 text-sky-800 border-sky-200',
  info: 'bg-slate-100 text-slate-700 border-slate-200',
};

const CATEGORY_LABEL: Record<LeakCategory, string> = {
  metadata: 'Metadata / Properties',
  xmp: 'XMP Stream',
  annotations_links: 'Annotations & Links',
  active_script: 'Active JavaScript / Actions',
  invisible_text: 'Invisible / Hidden Text',
  tracked_changes: 'Tracked Changes & RSIDs',
  comments: 'Reviewer Comments',
  hidden_sheets: 'Hidden Worksheets',
  formula_injection: 'Formula Injection',
  embedded_objects: 'Embedded Objects / Macros',
  incremental_history: 'Incremental %%EOF History',
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const LeakInspectorPage: React.FC<LeakInspectorPageProps> = ({
  onReportGenerated,
  onProceedToSanitize,
}) => {
  const fileInputId = useId();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [report, setReport] = useState<InspectionReport | null>(null);
  const [isInspecting, setIsInspecting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<'all' | FindingSeverity>('all');

  const handleInspectFile = async (file: File) => {
    setIsInspecting(true);
    setErrorMsg(null);
    try {
      const nextReport = await inspectFile(file);
      setReport(nextReport);
      setSeverityFilter('all');
      onReportGenerated?.(nextReport);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to inspect document locally.');
    } finally {
      setIsInspecting(false);
    }
  };

  const handleLoadSample = async (sample: InspectorSampleSpec) => {
    setIsInspecting(true);
    setErrorMsg(null);
    try {
      const bytes = await sample.buildBytes();
      let nextReport: InspectionReport;
      if (sample.id === 'pdf-js-leak') {
        nextReport = await inspectPdfBuffer(bytes, sample.fileName);
      } else if (sample.id === 'docx-tracked') {
        nextReport = await inspectDocxBuffer(bytes, sample.fileName);
      } else if (sample.id === 'xlsx-hidden') {
        nextReport = await inspectXlsxBuffer(bytes, sample.fileName);
      } else {
        nextReport = await inspectCsvBuffer(bytes, sample.fileName);
      }
      setReport(nextReport);
      setSeverityFilter('all');
      onReportGenerated?.(nextReport);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to build synthetic sample.');
    } finally {
      setIsInspecting(false);
    }
  };

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    if (severityFilter === 'all') return report.findings;
    return report.findings.filter((f) => f.severity === severityFilter);
  }, [report, severityFilter]);

  return (
    <div className="space-y-6 text-slate-900">
      {/* Zero-Upload Guarantee Banner */}
      <section
        aria-label="Zero-Upload Client-Side Verification"
        className="flex flex-col gap-3 rounded-xl border border-emerald-200 bg-emerald-50/90 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between"
      >
        <div className="flex items-start gap-3">
          <div className="mt-0.5 rounded-lg bg-emerald-600 p-2 text-white">
            <Lock className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-emerald-950">
              100% Browser-Only Zero-Upload Guarantee
            </h2>
            <p className="text-xs text-emerald-900/90">
              Files stay strictly inside local browser memory (<code>pdfjs-dist</code> +{' '}
              <code>jszip</code>). Zero network requests, zero server uploads, and zero telemetry leave
              your device during inspection.
            </p>
          </div>
        </div>
        <span className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-full border border-emerald-300 bg-white px-3 py-1 text-xs font-semibold text-emerald-800 sm:self-center">
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          Offline Memory Sandbox
        </span>
      </section>

      {/* Dropzone & Sample Toolbar */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) {
              void handleInspectFile(dropped);
            }
          }}
          className={`lg:col-span-2 flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
            isDragging
              ? 'border-sky-600 bg-sky-50'
              : 'border-slate-300 bg-white hover:border-slate-400'
          }`}
        >
          <div className="mb-3 rounded-full bg-slate-100 p-3 text-slate-700">
            <Upload className="h-6 w-6" aria-hidden="true" />
          </div>
          <h3 className="text-base font-semibold text-slate-900">
            Drop a PDF, DOCX, XLSX, or CSV to inspect hidden leaks
          </h3>
          <p className="mt-1 max-w-md text-xs text-slate-600">
            Detects PDF <code>/Info</code>, XMP, links/annotations, JavaScript, invisible{' '}
            <code>3 Tr</code> text; DOCX <code>w:ins</code>/<code>w:del</code>,{' '}
            <code>comments.xml</code>, core/custom properties; XLSX hidden/veryHidden sheets &amp;
            CSV formula prefixes.
          </p>
          <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
            <label
              htmlFor={fileInputId}
              className="cursor-pointer rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-slate-800"
            >
              Select Local File
            </label>
            <input
              ref={fileInputRef}
              id={fileInputId}
              type="file"
              accept=".pdf,.docx,.xlsx,.csv,.tsv"
              className="sr-only"
              onChange={(e) => {
                const chosen = e.target.files?.[0];
                if (chosen) {
                  void handleInspectFile(chosen);
                }
              }}
            />
            {isInspecting && (
              <span className="text-xs font-medium text-sky-700" role="status">
                Inspecting locally...
              </span>
            )}
          </div>
        </div>

        {/* 1-Click Synthetic Fixtures */}
        <aside className="rounded-xl border border-slate-200 bg-white p-4">
          <div className="mb-3 flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-sky-700" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900">Synthetic Leak Samples</h3>
          </div>
          <p className="mb-3 text-xs text-slate-600">
            Test the inspector instantly with 100% synthetic zero-PII documents generated in memory:
          </p>
          <div className="space-y-2">
            {INSPECTOR_SAMPLES.map((sample) => (
              <button
                key={sample.id}
                type="button"
                onClick={() => void handleLoadSample(sample)}
                disabled={isInspecting}
                className="flex w-full items-start justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-left transition hover:border-sky-300 hover:bg-sky-50/60 disabled:opacity-50"
              >
                <div>
                  <div className="text-xs font-semibold text-slate-900">{sample.label}</div>
                  <div className="text-[11px] leading-snug text-slate-600">
                    {sample.description}
                  </div>
                </div>
                <span className="shrink-0 rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-bold text-slate-800">
                  {sample.badge}
                </span>
              </button>
            ))}
          </div>
        </aside>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Inspection Report */}
      {report && (
        <section aria-label="Hidden Leak Inspection Report" className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
                {report.format === 'xlsx' || report.format === 'csv' ? (
                  <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <FileText className="h-4 w-4" aria-hidden="true" />
                )}
                Inspected File
              </div>
              <div className="mt-1 truncate text-sm font-semibold text-slate-900" title={report.fileName}>
                {report.fileName}
              </div>
              <div className="mt-0.5 text-xs text-slate-600">
                {report.format.toUpperCase()} &middot; {formatBytes(report.fileSizeBytes)} &middot;{' '}
                {report.processingMs} ms
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <div className="text-xs font-medium text-slate-500">Leak Risk Verdict</div>
              <div className="mt-1 flex items-center gap-2">
                {report.riskLevel === 'clean' ? (
                  <>
                    <CheckCircle2 className="h-5 w-5 text-emerald-600" aria-hidden="true" />
                    <span className="text-sm font-bold text-emerald-800">CLEAN (0 Leaks)</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert
                      className={`h-5 w-5 ${
                        report.riskLevel === 'high' ? 'text-rose-600' : 'text-amber-600'
                      }`}
                      aria-hidden="true"
                    />
                    <span
                      className={`text-sm font-bold uppercase ${
                        report.riskLevel === 'high' ? 'text-rose-800' : 'text-amber-800'
                      }`}
                    >
                      {report.riskLevel} Risk ({report.stats.totalFindings} Findings)
                    </span>
                  </>
                )}
              </div>
              <div className="mt-1 text-xs text-slate-600">
                {report.stats.high} High &middot; {report.stats.medium} Medium &middot;{' '}
                {report.stats.low} Low
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 sm:col-span-2">
              <div className="flex items-center justify-between text-xs font-medium text-slate-500">
                <span>Local SHA-256 Digest</span>
                <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700">
                  {report.inspectorEngine}
                </span>
              </div>
              <div className="mt-1.5 break-all rounded bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-800">
                {report.sha256Hex}
              </div>
              {onProceedToSanitize && report.stats.totalFindings > 0 && (
                <div className="mt-2.5 flex justify-end">
                  <button
                    type="button"
                    onClick={() => onProceedToSanitize(report)}
                    className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                  >
                    Open in Forensic Sanitizer &rarr;
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white px-4 py-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <FileSearch className="h-4 w-4 text-slate-600" aria-hidden="true" />
              <span>Detected Hidden Leaks ({filteredFindings.length})</span>
            </div>
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter findings by severity">
              {(['all', 'high', 'medium', 'low'] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setSeverityFilter(lvl)}
                  className={`rounded-md px-2.5 py-1 text-xs font-semibold capitalize transition ${
                    severityFilter === lvl
                      ? 'bg-slate-900 text-white'
                      : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
          </div>

          {/* Findings List */}
          {filteredFindings.length === 0 ? (
            <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-6 text-center text-sm text-emerald-900">
              No hidden metadata, tracked changes, invisible text, or active scripts matched this filter.
            </div>
          ) : (
            <ul className="space-y-3">
              {filteredFindings.map((finding) => (
                <li
                  key={finding.id}
                  className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] font-bold uppercase ${SEVERITY_BADGE[finding.severity]}`}
                        >
                          {finding.severity}
                        </span>
                        <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700">
                          {CATEGORY_LABEL[finding.category]}
                        </span>
                        <h4 className="text-sm font-semibold text-slate-900">{finding.title}</h4>
                      </div>
                      <p className="text-xs text-slate-600">
                        <strong className="font-medium text-slate-800">Location:</strong>{' '}
                        {finding.location}
                      </p>
                    </div>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-700">{finding.detail}</p>
                  {finding.sample && (
                    <div className="mt-2 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-800">
                      Sample: {finding.sample}
                    </div>
                  )}
                  <div className="mt-2 text-xs text-emerald-800">
                    <strong className="font-semibold">Remediation:</strong> {finding.remediation}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
};
