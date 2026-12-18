import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import {
  ReviewWorkspacePage,
  SYNTHETIC_SAMPLES,
  bboxToPercentStyle,
  clampNormalizedBBox,
  isActionAllowedForEntity,
  pointerDragToNormalizedBBox,
} from './index';

beforeEach(() => {
  // Stub 2D canvas context in JSDOM to avoid unimplemented-method stderr noise.
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('3-Pane Review Workspace', () => {
  it('clamps normalized [0.0-1.0] bounding boxes and converts pointer drag coordinates accurately', () => {
    const clamped = clampNormalizedBBox({ x0: -0.2, y0: 0.9, x1: 1.4, y1: 0.2 });
    expect(clamped).toEqual({ x0: 0, y0: 0.2, x1: 1, y1: 0.9 });

    const dragged = pointerDragToNormalizedBBox(50, 100, 250, 300, 500, 1000);
    expect(dragged).toEqual({ x0: 0.1, y0: 0.1, x1: 0.5, y1: 0.3 });

    // Micro-clicks under threshold return null
    expect(pointerDragToNormalizedBBox(10, 10, 11, 11, 500, 1000)).toBeNull();

    expect(bboxToPercentStyle({ x0: 0.1, y0: 0.2, x1: 0.5, y1: 0.4 })).toEqual({
      left: '10.000%',
      top: '20.000%',
      width: '40.000%',
      height: '20.000%',
    });
  });

  it('enforces UIDAI invariant blocking PSEUDONYMIZE on AADHAAR entities', () => {
    expect(isActionAllowedForEntity('AADHAAR', 'PSEUDONYMIZE')).toBe(false);
    expect(isActionAllowedForEntity('IN_AADHAAR', 'PSEUDONYMIZE')).toBe(false);
    expect(isActionAllowedForEntity('AADHAAR', 'MASK_LAST4')).toBe(true);
    expect(isActionAllowedForEntity('AADHAAR', 'REDACT')).toBe(true);
    expect(isActionAllowedForEntity('IND_PERSON', 'PSEUDONYMIZE')).toBe(true);
  });

  it('renders 3 panes, switches 1-click synthetic Indian CV/GST/Legal samples, and blocks Aadhaar pseudonymization', () => {
    render(<ReviewWorkspacePage />);

    // Page thumbnails, canvas viewer, entity inspector all present
    expect(screen.getByLabelText('Page Thumbnails')).toBeTruthy();
    expect(screen.getByTestId('pdf-canvas-viewer')).toBeTruthy();
    expect(screen.getByLabelText('Entity Inspector')).toBeTruthy();

    // Default Indian CV masked Aadhaar preview is visible and PSEUDONYMIZE is disabled for it
    expect(screen.getByText('XXXX XXXX 4821')).toBeTruthy();
    const aadhaarGroup = screen.getByRole('group', {
      name: /Action override for AADHAAR XXXX XXXX 4821/i,
    });
    const pseudoBtn = aadhaarGroup.querySelector('button:nth-child(3)') as HTMLButtonElement;
    expect(pseudoBtn.disabled).toBe(true);

    // Switch to GST Invoice sample
    fireEvent.click(screen.getByRole('button', { name: 'GST Invoice' }));
    expect(screen.getByText('synthetic_gst_tax_invoice_q4.pdf')).toBeTruthy();
    expect(screen.getByText('29AB***12**F1Z5')).toBeTruthy();

    // Switch to Legal Brief sample
    fireEvent.click(screen.getByRole('button', { name: 'Legal Brief' }));
    expect(screen.getByText('synthetic_arbitration_brief_privileged.pdf')).toBeTruthy();
    expect(screen.getByText('M**** V****')).toBeTruthy();
  });

  it('supports R shortcut to toggle ManualBoxTool, pointer drag to create box, and Delete shortcut to remove it', () => {
    const onCreate = vi.fn();
    const onDelete = vi.fn();
    render(
      <ReviewWorkspacePage
        onManualBoxCreate={onCreate}
        onManualBoxDelete={onDelete}
      />,
    );

    // Press R to activate ManualBoxTool
    fireEvent.keyDown(window, { key: 'r' });
    const tool = screen.getByTestId('manual-box-tool');
    expect(tool).toBeTruthy();

    // Mock bounding rect on drawing surface and drag a box
    vi.spyOn(tool, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 500,
      height: 800,
      right: 500,
      bottom: 800,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    // Mock bounding rect on drawing surface and drag a box.
    // JSDOM lacks native PointerEvent, so dispatch MouseEvent-compatible pointer events
    // with explicit clientX/clientY if PointerEvent is unavailable.
    const dispatchPointer = (type: string, x: number, y: number) => {
      const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y });
      Object.defineProperty(ev, 'pointerId', { value: 1 });
      tool.dispatchEvent(ev);
    };

    act(() => {
      dispatchPointer('pointerdown', 50, 80);
      dispatchPointer('pointermove', 250, 240);
      dispatchPointer('pointerup', 250, 240);
    });

    expect(onCreate).toHaveBeenCalledTimes(1);
    const createdBox = onCreate.mock.calls[0][0];
    expect(createdBox.bbox).toEqual({ x0: 0.1, y0: 0.1, x1: 0.5, y1: 0.3 });

    // Created box appears in inspector and can be removed via Delete key
    expect(screen.getByText(/Manual Redaction Boxes \(1\)/i)).toBeTruthy();
    fireEvent.keyDown(window, { key: 'Delete' });
    expect(onDelete).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/Manual Redaction Boxes/i)).toBeNull();
  });

  it('transitions cleanly from ReviewWorkspacePage to SanitizedPreviewPage on Sanitize & Verify', () => {
    expect(SYNTHETIC_SAMPLES).toHaveLength(3);
    render(<ReviewWorkspacePage />);

    // Override IND_PERSON from PSEUDONYMIZE to REDACT
    const personGroup = screen.getByRole('group', {
      name: /Action override for IND_PERSON A\*\*\*\* D\*\*\*\*\*\*\*/i,
    });
    const redactBtn = personGroup.querySelector('button:nth-child(1)') as HTMLButtonElement;
    fireEvent.click(redactBtn);

    fireEvent.click(screen.getByRole('button', { name: /Sanitize & Verify/i }));
    expect(screen.getByText('POST-EXPORT VERIFIED')).toBeTruthy();
    expect(screen.getByLabelText('SHA-256 Sanitization Certificate')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Back to 3-Pane Review/i }));
    expect(screen.getByLabelText('Entity Inspector')).toBeTruthy();
  });
});
