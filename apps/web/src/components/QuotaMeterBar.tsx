export interface QuotaMeterBarProps {
  label: string;
  used: number;
  limit: number;
  unit?: string;
  periodHint?: string;
  variant?: 'light' | 'dark';
  className?: string;
}

export function QuotaMeterBar({
  label,
  used,
  limit,
  unit = '',
  periodHint,
  variant = 'light',
  className = '',
}: QuotaMeterBarProps) {
  const safeLimit = limit > 0 ? limit : 1;
  const rawPct = Math.round((Math.max(0, used) / safeLimit) * 100);
  const clampedPct = Math.min(100, Math.max(0, rawPct));

  const statusTone =
    clampedPct >= 90
      ? {
          bar: 'bg-risk-critical-solid',
          badge:
            variant === 'dark'
              ? 'text-red-300'
              : 'text-risk-critical-fg',
        }
      : clampedPct >= 75
        ? {
            bar: 'bg-risk-high-solid',
            badge:
              variant === 'dark'
                ? 'text-amber-300'
                : 'text-risk-high-fg',
          }
        : {
            bar: 'bg-risk-safe-solid',
            badge:
              variant === 'dark'
                ? 'text-emerald-300'
                : 'text-risk-safe-fg',
          };

  const labelColor = variant === 'dark' ? 'text-slate-200' : 'text-ink';
  const mutedColor = variant === 'dark' ? 'text-slate-400' : 'text-ink-muted';
  const trackColor = variant === 'dark' ? 'bg-slate-800' : 'bg-surface-muted';

  const unitSuffix = unit ? ` ${unit}` : '';

  return (
    <div className={`space-y-1.5 ${className}`.trim()}>
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className={`font-medium ${labelColor}`}>{label}</span>
        <span className={`font-mono tabular-nums font-semibold ${statusTone.badge}`}>
          {used.toLocaleString()} / {limit.toLocaleString()}
          {unitSuffix} ({clampedPct}%)
        </span>
      </div>

      <div
        role="progressbar"
        aria-label={label}
        aria-valuenow={used}
        aria-valuemin={0}
        aria-valuemax={limit}
        className={`h-2 w-full overflow-hidden rounded-full ${trackColor}`}
      >
        <div
          className={`h-full rounded-full transition-[width] duration-300 ${statusTone.bar}`}
          style={{ width: `${clampedPct}%` }}
        />
      </div>

      {periodHint ? (
        <p className={`text-[11px] ${mutedColor}`}>{periodHint}</p>
      ) : null}
    </div>
  );
}
