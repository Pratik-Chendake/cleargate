import type { EntityAction, EntityItem, NormalizedBBox } from './types';

export function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(1, Math.max(0, value));
}

export function clampNormalizedBBox(bbox: NormalizedBBox): NormalizedBBox {
  const x0 = clamp01(Math.min(bbox.x0, bbox.x1));
  const x1 = clamp01(Math.max(bbox.x0, bbox.x1));
  const y0 = clamp01(Math.min(bbox.y0, bbox.y1));
  const y1 = clamp01(Math.max(bbox.y0, bbox.y1));
  return {
    x0: Number(x0.toFixed(4)),
    y0: Number(y0.toFixed(4)),
    x1: Number(x1.toFixed(4)),
    y1: Number(y1.toFixed(4)),
  };
}

export function pointerDragToNormalizedBBox(
  startX: number,
  startY: number,
  endX: number,
  endY: number,
  containerWidth: number,
  containerHeight: number,
): NormalizedBBox | null {
  if (containerWidth <= 0 || containerHeight <= 0) {
    return null;
  }
  const bbox = clampNormalizedBBox({
    x0: startX / containerWidth,
    y0: startY / containerHeight,
    x1: endX / containerWidth,
    y1: endY / containerHeight,
  });
  const width = bbox.x1 - bbox.x0;
  const height = bbox.y1 - bbox.y0;
  if (width < 0.012 || height < 0.01) {
    return null;
  }
  return bbox;
}

export function bboxToPercentStyle(bbox: NormalizedBBox): {
  left: string;
  top: string;
  width: string;
  height: string;
} {
  const safe = clampNormalizedBBox(bbox);
  return {
    left: `${(safe.x0 * 100).toFixed(3)}%`,
    top: `${(safe.y0 * 100).toFixed(3)}%`,
    width: `${((safe.x1 - safe.x0) * 100).toFixed(3)}%`,
    height: `${((safe.y1 - safe.y0) * 100).toFixed(3)}%`,
  };
}

export function getEffectiveAction(entity: EntityItem): EntityAction {
  return entity.user_action_override ?? entity.recommended_action;
}

/**
 * UIDAI compliance invariant: Aadhaar numbers MUST NEVER be pseudonymized.
 */
export function isActionAllowedForEntity(entityType: string, action: EntityAction): boolean {
  const normalized = entityType.trim().toUpperCase();
  if ((normalized === 'AADHAAR' || normalized === 'IN_AADHAAR') && action === 'PSEUDONYMIZE') {
    return false;
  }
  return true;
}
