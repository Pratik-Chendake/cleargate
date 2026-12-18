import React, { useRef, useState } from 'react';
import { bboxToPercentStyle, pointerDragToNormalizedBBox } from './geometry';
import type { NormalizedBBox } from './types';

export interface ManualBoxToolProps {
  active: boolean;
  onCreateBox: (bbox: NormalizedBBox) => void;
}

interface DragState {
  startX: number;
  startY: number;
  currentX: number;
  currentY: number;
  width: number;
  height: number;
}

export const ManualBoxTool: React.FC<ManualBoxToolProps> = ({ active, onCreateBox }) => {
  const overlayRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<DragState | null>(null);
  const [drag, setDrag] = useState<DragState | null>(null);

  if (!active) {
    return null;
  }

  const getLocalCoords = (clientX: number, clientY: number) => {
    const el = overlayRef.current;
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    const safeX = Number.isFinite(clientX) ? clientX : rect.left;
    const safeY = Number.isFinite(clientY) ? clientY : rect.top;
    return {
      x: Math.min(rect.width, Math.max(0, safeX - rect.left)),
      y: Math.min(rect.height, Math.max(0, safeY - rect.top)),
      width: rect.width,
      height: rect.height,
    };
  };

  const previewBBox =
    drag && drag.width > 0 && drag.height > 0
      ? {
          x0: Math.min(drag.startX, drag.currentX) / drag.width,
          y0: Math.min(drag.startY, drag.currentY) / drag.height,
          x1: Math.max(drag.startX, drag.currentX) / drag.width,
          y1: Math.max(drag.startY, drag.currentY) / drag.height,
        }
      : null;

  return (
    <div
      ref={overlayRef}
      data-testid="manual-box-tool"
      role="region"
      aria-label="Manual redaction drawing surface"
      onPointerDown={(e) => {
        const coords = getLocalCoords(e.clientX, e.clientY);
        if (!coords) return;
        if (typeof e.currentTarget.setPointerCapture === 'function') {
          try {
            e.currentTarget.setPointerCapture(e.pointerId);
          } catch {
            // Pointer capture optional in JSDOM tests.
          }
        }
        const nextState: DragState = {
          startX: coords.x,
          startY: coords.y,
          currentX: coords.x,
          currentY: coords.y,
          width: coords.width,
          height: coords.height,
        };
        dragRef.current = nextState;
        setDrag(nextState);
      }}
      onPointerMove={(e) => {
        const current = dragRef.current;
        if (!current) return;
        const coords = getLocalCoords(e.clientX, e.clientY);
        if (!coords) return;
        const nextState: DragState = {
          ...current,
          currentX: coords.x,
          currentY: coords.y,
          width: coords.width,
          height: coords.height,
        };
        dragRef.current = nextState;
        setDrag(nextState);
      }}
      onPointerUp={(e) => {
        const current = dragRef.current;
        if (!current) return;
        const coords = getLocalCoords(e.clientX, e.clientY);
        const endX = coords ? coords.x : current.currentX;
        const endY = coords ? coords.y : current.currentY;
        const width = coords && coords.width > 0 ? coords.width : current.width;
        const height = coords && coords.height > 0 ? coords.height : current.height;

        const normalized = pointerDragToNormalizedBBox(
          current.startX,
          current.startY,
          endX,
          endY,
          width,
          height,
        );
        dragRef.current = null;
        setDrag(null);
        if (normalized) {
          onCreateBox(normalized);
        }
      }}
      className="absolute inset-0 z-30 cursor-crosshair bg-violet-500/5"
    >
      <div className="pointer-events-none absolute right-2 top-2 rounded bg-violet-900/90 px-2 py-1 text-[10px] font-semibold text-white">
        Draw Mode Active — Drag to add redaction box (R to exit)
      </div>
      {previewBBox && (
        <div
          style={bboxToPercentStyle(previewBBox)}
          className="pointer-events-none absolute border-2 border-dashed border-violet-700 bg-violet-500/20"
        />
      )}
    </div>
  );
};
