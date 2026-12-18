import React, { useEffect, useRef, useState } from 'react';
import * as pdfjsLib from 'pdfjs-dist';
import { BoundingBoxLayer } from './BoundingBoxLayer';
import { ManualBoxTool } from './ManualBoxTool';
import type {
  EntityItem,
  ManualBox,
  NormalizedBBox,
  SyntheticPageRenderSpec,
} from './types';

export interface PdfCanvasViewerProps {
  activePage: number;
  zoom: number;
  pdfBytes?: Uint8Array | null;
  syntheticPage?: SyntheticPageRenderSpec | null;
  entities: EntityItem[];
  manualBoxes: ManualBox[];
  selectedId: string | null;
  drawMode: boolean;
  onSelectItem: (id: string, kind: 'entity' | 'manual') => void;
  onCreateManualBox: (bbox: NormalizedBBox) => void;
}

export const PdfCanvasViewer: React.FC<PdfCanvasViewerProps> = ({
  activePage,
  zoom,
  pdfBytes,
  syntheticPage,
  entities,
  manualBoxes,
  selectedId,
  drawMode,
  onSelectItem,
  onCreateManualBox,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [dimensions, setDimensions] = useState<{ width: number; height: number }>({
    width: Math.round((syntheticPage?.width_pt ?? 595) * zoom),
    height: Math.round((syntheticPage?.height_pt ?? 842) * zoom),
  });
  const [renderError, setRenderError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    let activeRenderTask: { cancel?: () => void } | null = null;

    const renderPdfBytes = async () => {
      const canvas = canvasRef.current;
      if (!canvas || !pdfBytes) return;
      try {
        setRenderError(null);
        if (typeof window !== 'undefined' && !pdfjsLib.GlobalWorkerOptions.workerSrc) {
          try {
            pdfjsLib.GlobalWorkerOptions.workerSrc = new URL(
              'pdfjs-dist/build/pdf.worker.min.mjs',
              import.meta.url,
            ).toString();
          } catch {
            // Optional in test environments.
          }
        }
        const doc = await pdfjsLib.getDocument({
          data: new Uint8Array(pdfBytes),
          isEvalSupported: false,
          useSystemFonts: false,
          verbosity: 0,
        }).promise;
        if (cancelled) {
          await doc.destroy();
          return;
        }
        const page = await doc.getPage(Math.min(Math.max(1, activePage), doc.numPages));
        const viewport = page.getViewport({ scale: zoom });
        if (cancelled) {
          await doc.destroy();
          return;
        }
        setDimensions({
          width: Math.round(viewport.width),
          height: Math.round(viewport.height),
        });
        canvas.width = Math.round(viewport.width);
        canvas.height = Math.round(viewport.height);
        const ctx = canvas.getContext('2d');
        if (ctx) {
          const task = page.render({ canvasContext: ctx, viewport });
          activeRenderTask = task;
          await task.promise;
        }
        await doc.destroy();
      } catch (err) {
        if (!cancelled) {
          setRenderError(err instanceof Error ? err.message : 'PDF canvas render failed');
        }
      }
    };

    const renderSyntheticCanvas = () => {
      const canvas = canvasRef.current;
      const widthPt = syntheticPage?.width_pt ?? 595;
      const heightPt = syntheticPage?.height_pt ?? 842;
      const widthPx = Math.round(widthPt * zoom);
      const heightPx = Math.round(heightPt * zoom);
      setDimensions({ width: widthPx, height: heightPx });
      setRenderError(null);

      if (!canvas) return;
      canvas.width = widthPx;
      canvas.height = heightPx;

      let ctx: CanvasRenderingContext2D | null = null;
      try {
        ctx = canvas.getContext('2d');
      } catch {
        ctx = null;
      }
      if (!ctx) return;

      ctx.fillStyle = '#FFFFFF';
      ctx.fillRect(0, 0, widthPx, heightPx);

      // Subtle page margin frame
      ctx.strokeStyle = '#E2E8F0';
      ctx.lineWidth = 1;
      ctx.strokeRect(12 * zoom, 12 * zoom, widthPx - 24 * zoom, heightPx - 24 * zoom);

      if (syntheticPage) {
        for (const line of syntheticPage.lines) {
          const fontPx = Math.round((line.fontSize ?? 11) * zoom);
          ctx.font = `${line.bold ? '600' : '400'} ${fontPx}px ui-sans-serif, system-ui, sans-serif`;
          ctx.fillStyle = line.muted ? '#64748B' : '#0F172A';
          const xPos = (line.x ?? 0.08) * widthPx;
          const yPos = line.y * heightPx;
          ctx.fillText(line.text, xPos, yPos, widthPx - xPos - 24 * zoom);
        }
      }
    };

    if (pdfBytes) {
      void renderPdfBytes();
    } else {
      renderSyntheticCanvas();
    }

    return () => {
      cancelled = true;
      if (activeRenderTask?.cancel) {
        activeRenderTask.cancel();
      }
    };
  }, [activePage, zoom, pdfBytes, syntheticPage]);

  return (
    <div
      data-testid="pdf-canvas-viewer"
      className="flex flex-1 flex-col items-center overflow-auto bg-slate-100 p-4 sm:p-6"
    >
      {renderError && (
        <div
          role="alert"
          className="mb-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900"
        >
          Canvas preview notice: {renderError}
        </div>
      )}

      <div
        className="relative shrink-0 rounded-md border border-slate-300 bg-white shadow-sm"
        style={{
          width: `${dimensions.width}px`,
          height: `${dimensions.height}px`,
        }}
      >
        <canvas
          ref={canvasRef}
          aria-label={`Document Page ${activePage} Canvas`}
          className="block h-full w-full rounded-md"
        />

        <BoundingBoxLayer
          entities={entities}
          manualBoxes={manualBoxes}
          activePage={activePage}
          selectedId={selectedId}
          onSelectItem={onSelectItem}
        />

        <ManualBoxTool active={drawMode} onCreateBox={onCreateManualBox} />
      </div>
    </div>
  );
};
