import React, { useMemo, useState } from 'react';
import { ArrowRight, Layers, ShieldCheck } from 'lucide-react';
import type { PreviewDiffItem, PreviewEntityAction } from './types';

export interface RedactionDiffViewProps {
  diffItems: PreviewDiffItem[];
  pagesRasterized: number[];
  hiddenLayersStripped: string[];
}

const ACTION_BADGE: Record<PreviewEntityAction, string> = {
  REDACT: 'bg-rose-50 text-rose-800 border-rose-200',
  MASK_LAST4: 'bg-blue-50 text-blue-800 border-blue-200',
  PSEUDONYMIZE: 'bg-teal-50 text-teal-800 border-teal-200',
  IGNORE: 'bg-slate-100 text-slate-700 border-slate-200',
};

export const RedactionDiffView: React.FC<RedactionDiffViewProps> = ({
  diffItems,
  pagesRasterized,
  hiddenLayersStripped,
}) => {
  const [actionFilter, setActionFilter] = useState<'ALL' | PreviewEntityAction>('ALL');

  const filtered = useMemo(() => {
    if (actionFilter === 'ALL') return diffItems;
    return diffItems.filter((item) => item.action === actionFilter);
  }, [actionFilter, diffItems]);

  return (
    <section
      aria-label="Sanitized Diff View"
      className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h3 className="text-sm font-bold text-slate-900">
            Before / After Forensic Sanitization Diff
          </h3>
          <p className="text-xs text-slate-600">
            Comparing masked detected spans against sanitized export representations (zero raw PII).
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter diff by action">
          {(['ALL', 'REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'IGNORE'] as const).map((action) => (
            <button
              key={action}
              type="button"
              onClick={() => setActionFilter(action)}
              className={`rounded-md px-2.5 py-1 text-xs font-semibold transition ${
                actionFilter === action
                  ? 'bg-slate-900 text-white'
                  : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
              }`}
            >
              {action}
            </button>
          ))}
        </div>
      </div>

      {/* Structural Layer Cleanup Summary */}
      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
            <Layers className="h-4 w-4 text-slate-600" aria-hidden="true" />
            Hidden Layers &amp; Metadata Stripped
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {hiddenLayersStripped.map((layer) => (
              <span
                key={layer}
                className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-900"
              >
                &minus; {layer}
              </span>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
            <ShieldCheck className="h-4 w-4 text-emerald-700" aria-hidden="true" />
            Bitmap Burn-In Guarantee
          </div>
          <p className="mt-1.5 text-xs text-slate-600">
            Pages{' '}
            <span className="font-mono font-semibold text-slate-900">
              {pagesRasterized.length > 0 ? pagesRasterized.join(', ') : 'None'}
            </span>{' '}
            were rasterized at 300 DPI and rebuilt via fresh <code>pikepdf.Pdf.new()</code> object
            trees with zero underlying selectable text in redacted coordinates.
          </p>
        </div>
      </div>

      {/* Split Diff Table */}
      <div className="mt-4 overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-bold uppercase tracking-wider text-slate-600">
              <th className="px-3 py-2">Page / Entity</th>
              <th className="px-3 py-2">Action</th>
              <th className="px-3 py-2">Before (Masked Preview)</th>
              <th className="px-3 py-2" aria-hidden="true" />
              <th className="px-3 py-2">After (Sanitized Export)</th>
              <th className="px-3 py-2">Forensic Method</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-3 py-6 text-center text-slate-500">
                  No diff entries match this filter.
                </td>
              </tr>
            ) : (
              filtered.map((item) => (
                <tr key={item.id} className="hover:bg-slate-50/70">
                  <td className="px-3 py-2.5 font-semibold text-slate-900">
                    P.{item.page_number} &middot; {item.entity_type}
                  </td>
                  <td className="px-3 py-2.5">
                    <span
                      className={`inline-block rounded border px-2 py-0.5 text-[10px] font-bold ${ACTION_BADGE[item.action]}`}
                    >
                      {item.action}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-700">{item.before_masked}</td>
                  <td className="px-2 py-2.5 text-slate-400">
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </td>
                  <td className="px-3 py-2.5 font-mono font-semibold text-emerald-900">
                    {item.after_output}
                  </td>
                  <td className="px-3 py-2.5 text-slate-600">{item.forensic_method}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
