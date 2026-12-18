import React from 'react';
import { bboxToPercentStyle, getEffectiveAction } from './geometry';
import type { EntityAction, EntityItem, ManualBox } from './types';

export interface BoundingBoxLayerProps {
  entities: EntityItem[];
  manualBoxes: ManualBox[];
  activePage: number;
  selectedId: string | null;
  onSelectItem: (id: string, kind: 'entity' | 'manual') => void;
}

const ACTION_BOX_STYLE: Record<EntityAction, string> = {
  REDACT: 'border-rose-600 bg-rose-500/20 text-rose-950',
  MASK_LAST4: 'border-blue-600 bg-blue-500/20 text-blue-950',
  PSEUDONYMIZE: 'border-teal-600 bg-teal-500/20 text-teal-950',
  IGNORE: 'border-slate-500 border-dashed bg-slate-400/10 text-slate-800',
};

export const BoundingBoxLayer: React.FC<BoundingBoxLayerProps> = ({
  entities,
  manualBoxes,
  activePage,
  selectedId,
  onSelectItem,
}) => {
  const pageEntities = entities.filter((e) => e.page_number === activePage);
  const pageManualBoxes = manualBoxes.filter((m) => m.page_number === activePage);

  return (
    <div
      data-testid="bounding-box-layer"
      className="pointer-events-none absolute inset-0 overflow-hidden"
    >
      {pageEntities.map((entity) => {
        const action = getEffectiveAction(entity);
        const isSelected = selectedId === entity.id;
        const pos = bboxToPercentStyle(entity.bbox);

        return (
          <button
            key={entity.id}
            type="button"
            data-entity-id={entity.id}
            aria-label={`${entity.entity_type} (${action})`}
            onClick={(e) => {
              e.stopPropagation();
              onSelectItem(entity.id, 'entity');
            }}
            style={pos}
            className={`pointer-events-auto absolute border-2 transition-shadow focus:outline-none ${
              ACTION_BOX_STYLE[action]
            } ${
              entity.requires_human_attention ? 'ring-2 ring-amber-500 ring-offset-1' : ''
            } ${isSelected ? 'z-20 ring-2 ring-slate-950 ring-offset-1 shadow-md' : 'z-10'}`}
          >
            <span className="pointer-events-none absolute -top-4 left-0 flex items-center gap-1 whitespace-nowrap rounded bg-slate-900 px-1 py-0.5 text-[9px] font-bold leading-none text-white shadow-xs">
              <span>{entity.entity_type}</span>
              <span className="opacity-75">&middot; {action}</span>
            </span>
          </button>
        );
      })}

      {pageManualBoxes.map((box) => {
        const isSelected = selectedId === box.id;
        const pos = bboxToPercentStyle(box.bbox);
        return (
          <button
            key={box.id}
            type="button"
            data-manual-box-id={box.id}
            aria-label={`Manual Redaction Box (${box.action})`}
            onClick={(e) => {
              e.stopPropagation();
              onSelectItem(box.id, 'manual');
            }}
            style={pos}
            className={`pointer-events-auto absolute border-2 border-violet-700 bg-violet-600/25 transition-shadow focus:outline-none ${
              isSelected ? 'z-20 ring-2 ring-slate-950 ring-offset-1 shadow-md' : 'z-10'
            }`}
          >
            <span className="pointer-events-none absolute -top-4 left-0 whitespace-nowrap rounded bg-violet-800 px-1 py-0.5 text-[9px] font-bold leading-none text-white shadow-xs">
              MANUAL &middot; {box.action}
            </span>
          </button>
        );
      })}
    </div>
  );
};
