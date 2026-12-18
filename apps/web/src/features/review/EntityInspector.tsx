import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  EyeOff,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import { getEffectiveAction, isActionAllowedForEntity } from './geometry';
import type { EntityAction, EntityItem, ManualBox } from './types';

export interface EntityInspectorProps {
  docCategory: string;
  policyName: string;
  activePage: number;
  entities: EntityItem[];
  manualBoxes: ManualBox[];
  selectedId: string | null;
  aadhaarMode: 'mask_last4' | 'redact';
  paranoidRasterizeAll: boolean;
  onChangeAadhaarMode: (mode: 'mask_last4' | 'redact') => void;
  onToggleParanoidRasterize: (enabled: boolean) => void;
  onSelectItem: (id: string, kind: 'entity' | 'manual', pageNumber: number) => void;
  onOverrideAction: (entityId: string, action: EntityAction) => void;
  onDeleteManualBox: (boxId: string) => void;
  onAcceptAllRecommended: () => void;
  onRunSanitization: () => void;
}

const ALL_ACTIONS: EntityAction[] = ['REDACT', 'MASK_LAST4', 'PSEUDONYMIZE', 'IGNORE'];

const ACTION_BUTTON_STYLE: Record<EntityAction, string> = {
  REDACT: 'border-rose-600 bg-rose-600 text-white',
  MASK_LAST4: 'border-blue-600 bg-blue-600 text-white',
  PSEUDONYMIZE: 'border-teal-600 bg-teal-600 text-white',
  IGNORE: 'border-slate-600 bg-slate-700 text-white',
};

export const EntityInspector: React.FC<EntityInspectorProps> = ({
  docCategory,
  policyName,
  activePage,
  entities,
  manualBoxes,
  selectedId,
  aadhaarMode,
  paranoidRasterizeAll,
  onChangeAadhaarMode,
  onToggleParanoidRasterize,
  onSelectItem,
  onOverrideAction,
  onDeleteManualBox,
  onAcceptAllRecommended,
  onRunSanitization,
}) => {
  const [scopeFilter, setScopeFilter] = useState<'all' | 'page' | 'attention'>('all');

  const attentionCount = useMemo(
    () => entities.filter((e) => e.requires_human_attention).length,
    [entities],
  );

  const visibleEntities = useMemo(() => {
    if (scopeFilter === 'page') {
      return entities.filter((e) => e.page_number === activePage);
    }
    if (scopeFilter === 'attention') {
      return entities.filter((e) => e.requires_human_attention);
    }
    return entities;
  }, [entities, scopeFilter, activePage]);

  return (
    <aside
      aria-label="Entity Inspector"
      className="flex w-full flex-col border-t border-slate-200 bg-white lg:w-96 lg:shrink-0 lg:border-l lg:border-t-0"
    >
      {/* Header & Policy Summary */}
      <div className="border-b border-slate-200 p-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Entity Inspector</h2>
            <p className="text-[11px] text-slate-600">
              {docCategory} &middot; {policyName}
            </p>
          </div>
          <span className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-700">
            <EyeOff className="h-3 w-3" aria-hidden="true" />
            Zero Raw PII
          </span>
        </div>

        {/* Scope Filters */}
        <div className="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Filter entities">
          <button
            type="button"
            onClick={() => setScopeFilter('all')}
            className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
              scopeFilter === 'all'
                ? 'bg-slate-900 text-white'
                : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
            }`}
          >
            All ({entities.length})
          </button>
          <button
            type="button"
            onClick={() => setScopeFilter('page')}
            className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
              scopeFilter === 'page'
                ? 'bg-slate-900 text-white'
                : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
            }`}
          >
            Page {activePage}
          </button>
          <button
            type="button"
            onClick={() => setScopeFilter('attention')}
            className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-semibold ${
              scopeFilter === 'attention'
                ? 'bg-amber-600 text-white'
                : 'bg-amber-50 text-amber-900 hover:bg-amber-100'
            }`}
          >
            <AlertTriangle className="h-3 w-3" aria-hidden="true" />
            Review ({attentionCount})
          </button>
        </div>
      </div>

      {/* Scrollable Entity + Manual Box List */}
      <div className="flex-1 space-y-3 overflow-y-auto p-4">
        {manualBoxes.length > 0 && (
          <div className="space-y-2">
            <div className="text-[11px] font-bold uppercase tracking-wider text-violet-800">
              Manual Redaction Boxes ({manualBoxes.length})
            </div>
            {manualBoxes.map((box) => {
              const isSelected = selectedId === box.id;
              return (
                <div
                  key={box.id}
                  onClick={() => onSelectItem(box.id, 'manual', box.page_number)}
                  className={`cursor-pointer rounded-lg border p-2.5 transition ${
                    isSelected
                      ? 'border-violet-700 bg-violet-50 ring-1 ring-violet-700'
                      : 'border-violet-200 bg-violet-50/40 hover:border-violet-300'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-violet-950">
                      <Square className="h-3.5 w-3.5 text-violet-700" aria-hidden="true" />
                      <span>Manual Box &middot; P.{box.page_number}</span>
                    </div>
                    <button
                      type="button"
                      aria-label={`Delete manual box ${box.id}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onDeleteManualBox(box.id);
                      }}
                      className="rounded p-1 text-slate-500 hover:bg-rose-50 hover:text-rose-700"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-violet-900">
                    norm({box.bbox.x0.toFixed(2)}, {box.bbox.y0.toFixed(2)}, {box.bbox.x1.toFixed(2)},{' '}
                    {box.bbox.y1.toFixed(2)}) &middot; {box.action}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        <div className="space-y-2.5">
          {visibleEntities.length === 0 ? (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-center text-xs text-slate-600">
              No detected entities match this filter.
            </div>
          ) : (
            visibleEntities.map((entity) => {
              const effectiveAction = getEffectiveAction(entity);
              const isSelected = selectedId === entity.id;
              const isAadhaar =
                entity.entity_type.toUpperCase() === 'AADHAAR' ||
                entity.entity_type.toUpperCase() === 'IN_AADHAAR';

              return (
                <div
                  key={entity.id}
                  data-testid={`inspector-entity-${entity.id}`}
                  onClick={() => onSelectItem(entity.id, 'entity', entity.page_number)}
                  className={`cursor-pointer rounded-lg border p-3 transition ${
                    isSelected
                      ? 'border-slate-900 bg-slate-50 ring-1 ring-slate-900'
                      : 'border-slate-200 bg-white hover:border-slate-300'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded bg-slate-900 px-1.5 py-0.5 text-[10px] font-bold text-white">
                        {entity.entity_type}
                      </span>
                      <span className="text-[11px] font-medium text-slate-500">
                        P.{entity.page_number} &middot; {Math.round(entity.confidence * 100)}%
                      </span>
                    </div>
                    {entity.requires_human_attention ? (
                      <span className="inline-flex items-center gap-1 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-900">
                        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                        Verify
                      </span>
                    ) : (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
                    )}
                  </div>

                  {/* Masked Preview Only */}
                  <div className="mt-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900">
                    {entity.masked_preview}
                  </div>

                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-slate-500">
                    <span>Source: {entity.detector_source}</span>
                    <span>Rec: {entity.recommended_action}</span>
                  </div>

                  {/* Action Override Selector */}
                  <div
                    className="mt-2.5 grid grid-cols-2 gap-1.5"
                    role="group"
                    aria-label={`Action override for ${entity.entity_type} ${entity.masked_preview}`}
                  >
                    {ALL_ACTIONS.map((action) => {
                      const allowed = isActionAllowedForEntity(entity.entity_type, action);
                      const isActive = effectiveAction === action;
                      return (
                        <button
                          key={action}
                          type="button"
                          disabled={!allowed}
                          title={
                            !allowed
                              ? 'UIDAI compliance forbids pseudonymizing Aadhaar numbers'
                              : `Set action to ${action}`
                          }
                          onClick={(e) => {
                            e.stopPropagation();
                            onOverrideAction(entity.id, action);
                          }}
                          className={`rounded border px-2 py-1 text-[10px] font-bold transition ${
                            !allowed
                              ? 'cursor-not-allowed border-slate-200 bg-slate-100 text-slate-400 line-through'
                              : isActive
                                ? ACTION_BUTTON_STYLE[action]
                                : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                          }`}
                        >
                          {action}
                        </button>
                      );
                    })}
                  </div>

                  {isAadhaar && (
                    <p className="mt-1.5 text-[10px] text-slate-500">
                      UIDAI guardrail: Aadhaar supports <code>MASK_LAST4</code> (XXXX XXXX 1234) or{' '}
                      <code>REDACT</code>; pseudonymization blocked.
                    </p>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Footer Sanitization Options & CTA */}
      <div className="space-y-3 border-t border-slate-200 bg-slate-50 p-4">
        <div className="flex items-center justify-between text-xs">
          <label htmlFor="aadhaar-mode-select" className="font-medium text-slate-700">
            Aadhaar Policy
          </label>
          <select
            id="aadhaar-mode-select"
            value={aadhaarMode}
            onChange={(e) =>
              onChangeAadhaarMode(e.target.value === 'redact' ? 'redact' : 'mask_last4')
            }
            className="rounded border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-800"
          >
            <option value="mask_last4">Mask Last 4 (XXXX XXXX 1234)</option>
            <option value="redact">Full Blackout Redact</option>
          </select>
        </div>

        <label className="flex cursor-pointer items-center justify-between gap-2 text-xs text-slate-700">
          <span>Paranoid 300-DPI rasterize all pages</span>
          <input
            type="checkbox"
            checked={paranoidRasterizeAll}
            onChange={(e) => onToggleParanoidRasterize(e.target.checked)}
            className="h-4 w-4 rounded border-slate-300 text-slate-900"
          />
        </label>

        <div className="flex gap-2">
          <button
            type="button"
            onClick={onAcceptAllRecommended}
            className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-100"
          >
            Reset Overrides
          </button>
          <button
            type="button"
            onClick={onRunSanitization}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white shadow-sm hover:bg-slate-800"
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            Sanitize &amp; Verify
          </button>
        </div>
      </div>
    </aside>
  );
};
