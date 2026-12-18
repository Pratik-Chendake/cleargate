import { Lock, MapPin } from 'lucide-react';
import type { RegionCode } from '../lib/api-types';

export interface TenantRegionBadgeProps {
  region?: RegionCode;
  organizationName?: string;
  variant?: 'light' | 'dark';
  className?: string;
}

const REGION_DESCRIPTIONS: Record<RegionCode, string> = {
  'IN-BLR1': 'India Residency · Bangalore (blr1)',
  'IN-BOM1': 'India Residency · Mumbai (ap-south-1)',
};

export function TenantRegionBadge({
  region = 'IN-BLR1',
  organizationName,
  variant = 'light',
  className = '',
}: TenantRegionBadgeProps) {
  const description = REGION_DESCRIPTIONS[region];
  const containerStyles =
    variant === 'dark'
      ? 'border-slate-700 bg-slate-800/90 text-slate-100'
      : 'border-risk-safe-border bg-risk-safe-bg text-risk-safe-fg';
  const dotStyles = variant === 'dark' ? 'bg-emerald-400' : 'bg-risk-safe-solid';
  const subtextStyles = variant === 'dark' ? 'text-slate-300' : 'text-risk-safe-fg/85';

  return (
    <div
      className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs ${containerStyles} ${className}`.trim()}
      title={description}
      aria-label={`Data residency ${region}: ${description}`}
    >
      <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
        <span className={`inline-flex h-2 w-2 rounded-full ${dotStyles}`} />
      </span>
      <MapPin className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span className="font-mono font-semibold tracking-wide">{region}</span>
      <span className={`hidden sm:inline ${subtextStyles}`}>
        {organizationName ? `· ${organizationName}` : '· India Residency'}
      </span>
      <Lock className="h-3 w-3 shrink-0 opacity-80" aria-hidden="true" />
    </div>
  );
}
