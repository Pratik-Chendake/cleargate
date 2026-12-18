import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  FileText,
  Sparkles,
  Square,
  Trash2,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { SanitizedPreviewPage, buildPreviewFromReview } from '../preview';
import { EntityInspector } from './EntityInspector';
import { PageThumbnailRail } from './PageThumbnailRail';
import { PdfCanvasViewer } from './PdfCanvasViewer';
import { isActionAllowedForEntity } from './geometry';
import { SYNTHETIC_SAMPLES } from './syntheticSamples';
import type {
  EntityAction,
  EntityItem,
  ManualBox,
  NormalizedBBox,
  ReviewDocumentSample,
  ReviewSanitizePayload,
} from './types';

export interface ReviewWorkspacePageProps {
  initialSampleId?: ReviewDocumentSample['id'];
  externalDocument?: ReviewDocumentSample | null;
  pdfBytes?: Uint8Array | null;
  onEntityActionOverride?: (entityId: string, action: EntityAction) => void;
  onManualBoxCreate?: (box: ManualBox) => void;
  onManualBoxDelete?: (boxId: string) => void;
  onSanitizeSubmit?: (payload: ReviewSanitizePayload) => void;
}

export const ReviewWorkspacePage: React.FC<ReviewWorkspacePageProps> = ({
  initialSampleId = 'indian-cv',
  externalDocument = null,
  pdfBytes = null,
  onEntityActionOverride,
  onManualBoxCreate,
  onManualBoxDelete,
  onSanitizeSubmit,
}) => {
  const initialDoc = useMemo(() => {
    if (externalDocument) return externalDocument;
    return (
      SYNTHETIC_SAMPLES.find((s) => s.id === initialSampleId) ?? SYNTHETIC_SAMPLES[0]
    );
  }, [externalDocument, initialSampleId]);

  const [activeDoc, setActiveDoc] = useState<ReviewDocumentSample>(initialDoc);
  const [entities, setEntities] = useState<EntityItem[]>(initialDoc.entities);
  const [manualBoxes, setManualBoxes] = useState<ManualBox[]>([]);
  const [activePage, setActivePage] = useState<number>(1);
  const [zoom, setZoom] = useState<number>(1);
  const [drawMode, setDrawMode] = useState<boolean>(false);
  const [selectedId, setSelectedId] = useState<string | null>(
    initialDoc.entities[0]?.id ?? null,
  );
  const [selectedKind, setSelectedKind] = useState<'entity' | 'manual' | null>(
    initialDoc.entities[0] ? 'entity' : null,
  );
  const [aadhaarMode, setAadhaarMode] = useState<'mask_last4' | 'redact'>('mask_last4');
  const [paranoidRasterizeAll, setParanoidRasterizeAll] = useState<boolean>(false);
  const [inlinePreviewOpen, setInlinePreviewOpen] = useState<boolean>(false);

  useEffect(() => {
    if (externalDocument) {
      setActiveDoc(externalDocument);
      setEntities(externalDocument.entities);
      setManualBoxes([]);
      setActivePage(1);
      setSelectedId(externalDocument.entities[0]?.id ?? null);
      setSelectedKind(externalDocument.entities[0] ? 'entity' : null);
      setInlinePreviewOpen(false);
    }
  }, [externalDocument]);

  const handleLoadSample = useCallback((sample: ReviewDocumentSample) => {
    setActiveDoc(sample);
    setEntities(sample.entities.map((e) => ({ ...e, user_action_override: null })));
    setManualBoxes([]);
    setActivePage(1);
    setDrawMode(false);
    setSelectedId(sample.entities[0]?.id ?? null);
    setSelectedKind(sample.entities[0] ? 'entity' : null);
    setInlinePreviewOpen(false);
  }, []);

  const handleCreateManualBox = useCallback(
    (bbox: NormalizedBBox) => {
      const nextBox: ManualBox = {
        id: `manual-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        page_number: activePage,
        bbox,
        entity_type: 'MANUAL_REDACTION',
        action: 'REDACT',
      };
      setManualBoxes((prev) => [...prev, nextBox]);
      setSelectedId(nextBox.id);
      setSelectedKind('manual');
      setDrawMode(false);
      onManualBoxCreate?.(nextBox);
    },
    [activePage, onManualBoxCreate],
  );

  const handleDeleteManualBox = useCallback(
    (boxId: string) => {
      setManualBoxes((prev) => prev.filter((b) => b.id !== boxId));
      if (selectedId === boxId) {
        setSelectedId(null);
        setSelectedKind(null);
      }
      onManualBoxDelete?.(boxId);
    },
    [onManualBoxDelete, selectedId],
  );

  const handleOverrideAction = useCallback(
    (entityId: string, action: EntityAction) => {
      setEntities((prev) =>
        prev.map((ent) => {
          if (ent.id !== entityId) return ent;
          if (!isActionAllowedForEntity(ent.entity_type, action)) {
            return ent;
          }
          return { ...ent, user_action_override: action };
        }),
      );
      onEntityActionOverride?.(entityId, action);
    },
    [onEntityActionOverride],
  );

  const handleAcceptAllRecommended = useCallback(() => {
    setEntities((prev) => prev.map((ent) => ({ ...ent, user_action_override: null })));
  }, []);

  const handleRunSanitization = useCallback(() => {
    const payload: ReviewSanitizePayload = {
      document_id: activeDoc.document_id,
      file_name: activeDoc.file_name,
      policy_id: activeDoc.policy_id,
      policy_name: activeDoc.policy_name,
      doc_category: activeDoc.doc_category,
      entities,
      manual_boxes: manualBoxes,
      aadhaar_mode: aadhaarMode,
      paranoid_rasterize_all_pages: paranoidRasterizeAll,
    };
    if (onSanitizeSubmit) {
      onSanitizeSubmit(payload);
    } else {
      setInlinePreviewOpen(true);
    }
  }, [
    aadhaarMode,
    activeDoc,
    entities,
    manualBoxes,
    onSanitizeSubmit,
    paranoidRasterizeAll,
  ]);

  // Keyboard shortcuts: R = toggle manual draw mode, Del/Backspace = delete selected manual box
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const tagName = target?.tagName?.toUpperCase() ?? '';
      if (tagName === 'INPUT' || tagName === 'TEXTAREA' || tagName === 'SELECT') {
        return;
      }

      if (event.key === 'r' || event.key === 'R') {
        event.preventDefault();
        setDrawMode((prev) => !prev);
        return;
      }

      if (event.key === 'Escape' && drawMode) {
        event.preventDefault();
        setDrawMode(false);
        return;
      }

      if (
        (event.key === 'Delete' || event.key === 'Backspace') &&
        selectedKind === 'manual' &&
        selectedId
      ) {
        event.preventDefault();
        handleDeleteManualBox(selectedId);
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawMode, handleDeleteManualBox, selectedId, selectedKind]);

  const activeSyntheticPage = useMemo(
    () => activeDoc.pages.find((p) => p.page_number === activePage) ?? null,
    [activeDoc.pages, activePage],
  );

  const inlinePreviewData = useMemo(() => {
    if (!inlinePreviewOpen) return null;
    return buildPreviewFromReview({
      document_id: activeDoc.document_id,
      file_name: activeDoc.file_name,
      policy_name: activeDoc.policy_name,
      aadhaar_mode: aadhaarMode,
      paranoid_rasterize_all_pages: paranoidRasterizeAll,
      page_count: activeDoc.page_count,
      entities,
      manual_boxes: manualBoxes,
    });
  }, [
    aadhaarMode,
    activeDoc.document_id,
    activeDoc.file_name,
    activeDoc.page_count,
    activeDoc.policy_name,
    entities,
    inlinePreviewOpen,
    manualBoxes,
    paranoidRasterizeAll,
  ]);

  if (inlinePreviewOpen && inlinePreviewData) {
    return (
      <SanitizedPreviewPage
        certificate={inlinePreviewData.certificate}
        diffItems={inlinePreviewData.diffItems}
        hiddenLayersStripped={activeDoc.hidden_layers_stripped_preview}
        onBackToReview={() => setInlinePreviewOpen(false)}
      />
    );
  }

  return (
    <div className="flex flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
      {/* Top Workspace Toolbar */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 text-sm font-bold text-slate-900">
            <FileText className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <span>{activeDoc.file_name}</span>
          </div>
          <span className="rounded bg-slate-200 px-2 py-0.5 text-[11px] font-semibold text-slate-800">
            Page {activePage} / {activeDoc.page_count}
          </span>
        </div>

        {/* 1-Click Synthetic Indian Sample Loader */}
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Synthetic Indian sample loader">
          <span className="mr-1 inline-flex items-center gap-1 text-[11px] font-semibold text-slate-600">
            <Sparkles className="h-3.5 w-3.5 text-sky-700" aria-hidden="true" />
            Samples:
          </span>
          {SYNTHETIC_SAMPLES.map((sample) => (
            <button
              key={sample.id}
              type="button"
              onClick={() => handleLoadSample(sample)}
              className={`rounded-md border px-2.5 py-1 text-xs font-semibold transition ${
                activeDoc.id === sample.id
                  ? 'border-slate-900 bg-slate-900 text-white'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100'
              }`}
            >
              {sample.id === 'indian-cv'
                ? 'Indian CV'
                : sample.id === 'gst-invoice'
                  ? 'GST Invoice'
                  : 'Legal Brief'}
            </button>
          ))}
        </div>

        {/* Canvas Tools & Shortcuts */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center rounded-md border border-slate-300 bg-white">
            <button
              type="button"
              aria-label="Zoom out"
              onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
              className="p-1.5 text-slate-700 hover:bg-slate-100"
            >
              <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <span className="min-w-[44px] text-center text-xs font-semibold text-slate-800">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              aria-label="Zoom in"
              onClick={() => setZoom((z) => Math.min(2, Number((z + 0.15).toFixed(2))))}
              className="p-1.5 text-slate-700 hover:bg-slate-100"
            >
              <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>

          <button
            type="button"
            aria-pressed={drawMode}
            onClick={() => setDrawMode((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-semibold transition ${
              drawMode
                ? 'border-violet-700 bg-violet-700 text-white'
                : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
            }`}
          >
            <Square className="h-3.5 w-3.5" aria-hidden="true" />
            Draw Box (R)
          </button>

          {selectedKind === 'manual' && selectedId && (
            <button
              type="button"
              onClick={() => handleDeleteManualBox(selectedId)}
              className="inline-flex items-center gap-1 rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-semibold text-rose-800 hover:bg-rose-100"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              Delete Box (Del)
            </button>
          )}
        </div>
      </header>

      {/* 3-Pane Workspace Body */}
      <div className="flex min-h-[620px] flex-col lg:flex-row">
        {/* Left Pane: Page Thumbnails */}
        <PageThumbnailRail
          pageCount={activeDoc.page_count}
          activePage={activePage}
          pages={activeDoc.pages}
          entities={entities}
          manualBoxes={manualBoxes}
          onSelectPage={(pageNum) => setActivePage(pageNum)}
        />

        {/* Center Pane: PdfCanvasViewer + BoundingBoxLayer + ManualBoxTool */}
        <PdfCanvasViewer
          activePage={activePage}
          zoom={zoom}
          pdfBytes={pdfBytes}
          syntheticPage={activeSyntheticPage}
          entities={entities}
          manualBoxes={manualBoxes}
          selectedId={selectedId}
          drawMode={drawMode}
          onSelectItem={(id, kind) => {
            setSelectedId(id);
            setSelectedKind(kind);
          }}
          onCreateManualBox={handleCreateManualBox}
        />

        {/* Right Pane: Entity Inspector */}
        <EntityInspector
          docCategory={activeDoc.doc_category}
          policyName={activeDoc.policy_name}
          activePage={activePage}
          entities={entities}
          manualBoxes={manualBoxes}
          selectedId={selectedId}
          aadhaarMode={aadhaarMode}
          paranoidRasterizeAll={paranoidRasterizeAll}
          onChangeAadhaarMode={setAadhaarMode}
          onToggleParanoidRasterize={setParanoidRasterizeAll}
          onSelectItem={(id, kind, pageNumber) => {
            setSelectedId(id);
            setSelectedKind(kind);
            setActivePage(pageNumber);
          }}
          onOverrideAction={handleOverrideAction}
          onDeleteManualBox={handleDeleteManualBox}
          onAcceptAllRecommended={handleAcceptAllRecommended}
          onRunSanitization={handleRunSanitization}
        />
      </div>
    </div>
  );
};
