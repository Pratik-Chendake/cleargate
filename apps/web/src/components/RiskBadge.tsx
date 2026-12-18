import type { RiskSeverity } from '../lib/api-types';

export interface RiskBadgeProps {
  severity: RiskSeverity;
  label: string;
  size?: 'sm' | 'md';
  className?: string;
}

const SEVERITY_STYLES: Record<RiskSeverity, string> = {
  critical: 'bg-risk-critical-bg text-risk-critical-fg border-risk-critical-border',
  high: 'bg-risk-high-bg text-risk-high-fg border-risk-high-border',
  medium: 'bg-risk-medium-bg text-risk-medium-fg border-risk-medium-border',
  low: 'bg-risk-safe-bg text-risk-safe-fg border-risk-safe-border',
  neutral: 'bg-risk-neutral-bg text-risk-neutral-fg border-risk-neutral-border',
};

const SIZE_STYLES: Record<'sm' | 'md', string> = {
  sm: 'px-2 py-0.5 text-xs',
  md: 'px-2.5 py-1 text-xs',
};

export function RiskBadge({
  severity,
  label,
  size = 'sm',
  className = '',
}: RiskBadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border font-medium tracking-tight ${SEVERITY_STYLES[severity]} ${SIZE_STYLES[size]} ${className}`.trim()}
    >
      {label}
    </span>
  );
}
