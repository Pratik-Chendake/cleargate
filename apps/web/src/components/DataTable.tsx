import { useMemo, useState, type ReactNode } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';

export interface ColumnDef<T> {
  key: string;
  header: string;
  align?: 'left' | 'center' | 'right';
  widthClass?: string;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number;
}

export interface DataTableProps<T> {
  data: readonly T[];
  columns: readonly ColumnDef<T>[];
  getRowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedRowKey?: string | null;
  emptyTitle?: string;
  emptyDescription?: string;
  isLoading?: boolean;
  caption?: string;
  className?: string;
}

type SortDirection = 'asc' | 'desc';

const ALIGN_CLASSES: Record<'left' | 'center' | 'right', string> = {
  left: 'text-left',
  center: 'text-center',
  right: 'text-right',
};

export function DataTable<T>({
  data,
  columns,
  getRowKey,
  onRowClick,
  selectedRowKey = null,
  emptyTitle = 'No records available',
  emptyDescription = 'Items matching the current view will appear here.',
  isLoading = false,
  caption,
  className = '',
}: DataTableProps<T>) {
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<SortDirection>('asc');

  const sortedData = useMemo(() => {
    if (!sortKey) {
      return data;
    }
    const col = columns.find((c) => c.key === sortKey);
    if (!col?.sortValue) {
      return data;
    }
    const getSortVal = col.sortValue;
    return [...data].sort((a, b) => {
      const av = getSortVal(a);
      const bv = getSortVal(b);
      if (av === bv) return 0;
      const cmp = av < bv ? -1 : 1;
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [columns, data, sortDir, sortKey]);

  const handleSort = (key: string) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('asc');
    }
  };

  return (
    <div
      className={`overflow-hidden rounded-xl border border-border bg-surface shadow-xs ${className}`.trim()}
    >
      <div className="overflow-x-auto">
        <table className="min-w-full border-collapse text-sm">
          {caption ? <caption className="sr-only">{caption}</caption> : null}
          <thead>
            <tr className="border-b border-border bg-surface-muted/80">
              {columns.map((col) => {
                const alignClass = ALIGN_CLASSES[col.align ?? 'left'];
                const isSorted = sortKey === col.key;
                const ariaSort = col.sortValue
                  ? isSorted
                    ? sortDir === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                  : undefined;

                return (
                  <th
                    key={col.key}
                    scope="col"
                    aria-sort={ariaSort}
                    className={`px-4 py-3 text-xs font-semibold uppercase tracking-wider text-ink-muted ${alignClass} ${col.widthClass ?? ''}`.trim()}
                  >
                    {col.sortValue ? (
                      <button
                        type="button"
                        onClick={() => handleSort(col.key)}
                        className="inline-flex items-center gap-1 rounded px-1 py-0.5 hover:bg-border/60 hover:text-ink"
                      >
                        <span>{col.header}</span>
                        {isSorted ? (
                          sortDir === 'asc' ? (
                            <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                          ) : (
                            <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                          )
                        ) : (
                          <ArrowUpDown className="h-3.5 w-3.5 opacity-60" aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      col.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>

          <tbody className="divide-y divide-border bg-surface">
            {isLoading ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="px-4 py-8 text-center text-sm text-ink-muted"
                >
                  Loading records...
                </td>
              </tr>
            ) : sortedData.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="px-4 py-10 text-center">
                  <p className="text-sm font-medium text-ink">{emptyTitle}</p>
                  <p className="mt-1 text-xs text-ink-muted">{emptyDescription}</p>
                </td>
              </tr>
            ) : (
              sortedData.map((row) => {
                const rowKey = getRowKey(row);
                const isSelected = selectedRowKey === rowKey;
                const clickable = Boolean(onRowClick);

                return (
                  <tr
                    key={rowKey}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    className={`transition-colors ${
                      isSelected
                        ? 'bg-accent-soft/70'
                        : clickable
                          ? 'cursor-pointer hover:bg-surface-muted/60'
                          : 'hover:bg-surface-muted/40'
                    }`}
                  >
                    {columns.map((col) => (
                      <td
                        key={col.key}
                        className={`px-4 py-3 text-ink-secondary ${ALIGN_CLASSES[col.align ?? 'left']}`}
                      >
                        {col.render(row)}
                      </td>
                    ))}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
