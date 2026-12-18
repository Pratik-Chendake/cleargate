import React from 'react';
import { AlertTriangle, Square } from 'lucide-react';
import type { EntityItem, ManualBox, SyntheticPageRenderSpec } from './types';

export interface PageThumbnailRailProps {
  pageCount: number;
  activePage: number;
  pages?: SyntheticPageRenderSpec[];
  entities: EntityItem[];
  manualBoxes: ManualBox[];
  onSelectPage: (pageNumber: number) => void;
}

export const PageThumbnailRail: React.FC<PageThumbnailRailProps> = ({
  pageCount,
  activePage,
  pages,
  entities,
  manualBoxes,
  onSelectPage,
}) => {
  const pageNumbers = Array.from({ length: Math.max(1, pageCount) }, (_, idx) => idx + 1);

  return (
    <aside
      aria-label="Page Thumbnails"
      className="flex w-full flex-row gap-2 overflow-x-auto border-b border-slate-200 bg-white p-3 lg:w-48 lg:shrink-0 lg:flex-col lg:overflow-y-auto lg:border-b-0 lg:border-r"
    >
      <div className="hidden px-1 pb-1 text-[11px] font-bold uppercase tracking-wider text-slate-500 lg:block">
        Pages ({pageCount})
      </div>
      {pageNumbers.map((pageNum) => {
        const pageEntities = entities.filter((e) => e.page_number === pageNum);
        const pageManual = manualBoxes.filter((m) => m.page_number === pageNum);
        const attentionCount = pageEntities.filter((e) => e.requires_human_attention).length;
        const pageSpec = pages?.find((p) => p.page_number === pageNum);
        const isActive = activePage === pageNum;

        return (
          <button
            key={pageNum}
            type="button"
            aria-label={`Page ${pageNum}`}
            aria-current={isActive ? 'page' : undefined}
            onClick={() => onSelectPage(pageNum)}
            className={`group flex min-w-[120px] flex-col rounded-lg border p-2 text-left transition lg:min-w-0 ${
              isActive
                ? 'border-slate-900 bg-slate-900/5 ring-1 ring-slate-900'
                : 'border-slate-200 bg-slate-50 hover:border-slate-300 hover:bg-white'
            }`}
          >
            {/* Mini schematic page preview */}
            <div className="mb-2 flex h-20 w-full flex-col justify-between rounded border border-slate-200 bg-white p-1.5">
              <div className="space-y-1">
                <div className="h-1.5 w-3/4 rounded bg-slate-300" />
                <div className="h-1 w-full rounded bg-slate-200" />
                <div className="h-1 w-5/6 rounded bg-slate-200" />
                {pageEntities.length > 0 && (
                  <div className="mt-1 h-1.5 w-2/3 rounded bg-rose-200" />
                )}
              </div>
              <div className="flex items-center justify-between text-[10px] font-semibold text-slate-500">
                <span>P.{pageNum}</span>
                {attentionCount > 0 && (
                  <span
                    className="inline-flex items-center gap-0.5 text-amber-700"
                    title={`${attentionCount} item(s) require human attention`}
                  >
                    <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                    {attentionCount}
                  </span>
                )}
              </div>
            </div>

            <div className="flex items-center justify-between gap-1 text-[11px]">
              <span className="truncate font-semibold text-slate-800">
                {pageSpec ? `Page ${pageNum}` : `Page ${pageNum}`}
              </span>
              <div className="flex items-center gap-1">
                <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-bold text-slate-800">
                  {pageEntities.length}
                </span>
                {pageManual.length > 0 && (
                  <span
                    className="inline-flex items-center gap-0.5 rounded bg-violet-100 px-1 py-0.5 text-[10px] font-bold text-violet-800"
                    title={`${pageManual.length} manual box(es)`}
                  >
                    <Square className="h-2.5 w-2.5" aria-hidden="true" />
                    {pageManual.length}
                  </span>
                )}
              </div>
            </div>
          </button>
        );
      })}
    </aside>
  );
};
