import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import {
  AppShell,
  DataTable,
  DropzoneUploader,
  QuotaMeterBar,
  TenantRegionBadge,
  VerificationSealCard,
  type ColumnDef,
} from '../index';

afterEach(() => {
  cleanup();
});

describe('TenantRegionBadge', () => {
  it('renders IN-BLR1 residency badge by default', () => {
    render(<TenantRegionBadge />);
    const badge = screen.getByLabelText(/Data residency IN-BLR1/i);
    expect(badge.textContent).toContain('IN-BLR1');
  });

  it('supports IN-BOM1 region override', () => {
    render(<TenantRegionBadge region="IN-BOM1" organizationName="Acme Legal" />);
    const badge = screen.getByLabelText(/Data residency IN-BOM1/i);
    expect(badge.textContent).toContain('IN-BOM1');
    expect(badge.textContent).toContain('Acme Legal');
  });
});

describe('QuotaMeterBar', () => {
  it('exposes accessible progressbar attributes and critical threshold state', () => {
    render(<QuotaMeterBar label="Monthly Pages" used={95} limit={100} unit="pages" />);
    const bar = screen.getByRole('progressbar', { name: 'Monthly Pages' });
    expect(bar.getAttribute('aria-valuenow')).toBe('95');
    expect(bar.getAttribute('aria-valuemin')).toBe('0');
    expect(bar.getAttribute('aria-valuemax')).toBe('100');
    expect(screen.getByText(/95 \/ 100 pages \(95%\)/)).not.toBeNull();
  });
});

describe('DataTable', () => {
  interface RowItem {
    id: string;
    name: string;
    count: number;
  }

  const columns: readonly ColumnDef<RowItem>[] = [
    {
      key: 'name',
      header: 'Document',
      render: (r) => r.name,
      sortValue: (r) => r.name,
    },
    {
      key: 'count',
      header: 'Findings',
      align: 'right',
      render: (r) => r.count,
      sortValue: (r) => r.count,
    },
  ];

  it('renders empty state when data is empty', () => {
    render(
      <DataTable
        data={[]}
        columns={columns}
        getRowKey={(r) => r.id}
        emptyTitle="No documents queued"
      />,
    );
    expect(screen.getByText('No documents queued')).not.toBeNull();
  });

  it('sorts rows when sortable header button is clicked', () => {
    const rows: RowItem[] = [
      { id: '1', name: 'zeta.pdf', count: 2 },
      { id: '2', name: 'alpha.pdf', count: 9 },
    ];
    render(<DataTable data={rows} columns={columns} getRowKey={(r) => r.id} />);

    const sortBtn = screen.getByRole('button', { name: /Document/i });
    fireEvent.click(sortBtn);

    const cells = screen.getAllByRole('cell');
    expect(cells[0]?.textContent).toBe('alpha.pdf');

    fireEvent.click(sortBtn);
    const cellsDesc = screen.getAllByRole('cell');
    expect(cellsDesc[0]?.textContent).toBe('zeta.pdf');
  });
});

describe('DropzoneUploader', () => {
  it('rejects unsupported extensions and accepts valid PDF files', () => {
    const onFilesSelected = vi.fn();
    const { container } = render(<DropzoneUploader onFilesSelected={onFilesSelected} />);

    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(input).not.toBeNull();

    const badFile = new File(['hello'], 'payload.exe', { type: 'application/octet-stream' });
    fireEvent.change(input, { target: { files: [badFile] } });
    expect(screen.getByRole('alert').textContent).toContain('Unsupported file type');
    expect(onFilesSelected).not.toHaveBeenCalled();

    const goodFile = new File(['%PDF-1.7'], 'synthetic-invoice.pdf', {
      type: 'application/pdf',
    });
    fireEvent.change(input, { target: { files: [goodFile] } });
    expect(onFilesSelected).toHaveBeenCalledTimes(1);
    expect(onFilesSelected.mock.calls[0]?.[0]?.[0]?.name).toBe('synthetic-invoice.pdf');
  });
});

describe('VerificationSealCard', () => {
  it('renders fail-closed error state when verification fails or residual matches > 0', () => {
    render(
      <VerificationSealCard
        outputSha256={'a'.repeat(64)}
        verification={{
          passed: false,
          residual_matches: 1,
          metadata_stripped: true,
          hidden_layers_stripped: true,
          ocr_recheck_passed: false,
          errors: ['Residual PAN pattern detected on page 2'],
        }}
        onDownload={vi.fn()}
      />,
    );

    expect(screen.getByText('VERIFICATION FAILED')).not.toBeNull();
    expect(screen.getByRole('alert').textContent).toContain(
      'DOC_REDACTION_VERIFICATION_FAILED',
    );
    expect(screen.queryByRole('button', { name: /Download Clean File/i })).toBeNull();
  });

  it('renders verified seal and download action when all checks pass', () => {
    const onDownload = vi.fn();
    render(
      <VerificationSealCard
        outputSha256={'b'.repeat(64)}
        outputFormat="pdf"
        pagesRasterized={[1, 2]}
        verification={{
          passed: true,
          residual_matches: 0,
          metadata_stripped: true,
          hidden_layers_stripped: true,
          ocr_recheck_passed: true,
          errors: [],
        }}
        onDownload={onDownload}
      />,
    );

    expect(screen.getByText('VERIFIED CLEAN')).not.toBeNull();
    const downloadBtn = screen.getByRole('button', { name: /Download Clean File/i });
    fireEvent.click(downloadBtn);
    expect(onDownload).toHaveBeenCalledTimes(1);
  });
});

describe('AppShell', () => {
  it('renders IN-BLR1 badge and switches navigation tabs', () => {
    const onTabChange = vi.fn();
    const tabs = [
      { id: 'leak-inspector', label: 'Hidden-Leak Inspector' },
      { id: 'review', label: '3-Pane Review Studio' },
    ];

    render(
      <AppShell tabs={tabs} activeTab="leak-inspector" onTabChange={onTabChange}>
        <div>Workspace Content</div>
      </AppShell>,
    );

    const activeBtn = screen.getByRole('button', { name: /Hidden-Leak Inspector/i });
    expect(activeBtn.getAttribute('aria-current')).toBe('page');

    const reviewBtn = screen.getByRole('button', { name: /3-Pane Review Studio/i });
    fireEvent.click(reviewBtn);
    expect(onTabChange).toHaveBeenCalledWith('review');
    expect(screen.getAllByText('IN-BLR1').length).toBeGreaterThanOrEqual(1);
  });
});
