import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import JSZip from 'jszip';
import {
  LeakInspectorPage,
  inspectCsvBuffer,
  inspectDocxBuffer,
  inspectPdfBuffer,
  inspectXlsxBuffer,
} from './index';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('Client-side Hidden-Leak Inspector', () => {
  it('detects PDF /Info, XMP, annotations/links, JavaScript, invisible 3 Tr text, and %%EOF history with zero network calls', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const syntheticPdf = `%PDF-1.4
1 0 obj
<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert('test')) >> >>
endobj
2 0 obj
<< /Type /Annot /Subtype /Link /A << /S /URI /URI (https://example.invalid/leak) >> >>
endobj
3 0 obj
stream
BT /F1 12 Tf 3 Tr (Invisible hidden text) Tj 0 Tr ET
<x:xmpmeta><rdf:Description xmpMM:History="edited"/></x:xmpmeta>
endstream
endobj
trailer
<< /Info << /Author (Synthetic Tester) /Producer (TestGen) >> >>
%%EOF
%%EOF`;

    const bytes = new TextEncoder().encode(syntheticPdf);
    const report = await inspectPdfBuffer(bytes, 'leaky.pdf');

    expect(report.zeroUploadVerified).toBe(true);
    expect(report.format).toBe('pdf');
    expect(report.sha256Hex).toMatch(/^[a-f0-9]{64}$/);
    expect(fetchSpy).not.toHaveBeenCalled();

    const categories = new Set(report.findings.map((f) => f.category));
    expect(categories.has('metadata')).toBe(true);
    expect(categories.has('xmp')).toBe(true);
    expect(categories.has('annotations_links')).toBe(true);
    expect(categories.has('active_script')).toBe(true);
    expect(categories.has('invisible_text')).toBe(true);
    expect(categories.has('incremental_history')).toBe(true);
  });

  it('detects DOCX w:ins, w:del/w:delText, w:rsid*, w:vanish, comments.xml, core/custom props, and OLE embeddings', async () => {
    const zip = new JSZip();
    zip.file(
      'word/document.xml',
      `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
        <w:body>
          <w:p w:rsidR="00112233">
            <w:ins w:author="Auditor"><w:r><w:t>Inserted</w:t></w:r></w:ins>
            <w:del w:author="Auditor"><w:r><w:delText>Deleted secret</w:delText></w:r></w:del>
            <w:r><w:rPr><w:vanish/></w:rPr><w:t>Vanished text</w:t></w:r>
          </w:p>
        </w:body>
      </w:document>`,
    );
    zip.file(
      'word/comments.xml',
      `<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
        <w:comment w:author="Reviewer"><w:p><w:r><w:t>Internal comment</w:t></w:r></w:p></w:comment>
      </w:comments>`,
    );
    zip.file(
      'docProps/core.xml',
      `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
        <dc:creator>Synthetic Author</dc:creator>
      </cp:coreProperties>`,
    );
    zip.file(
      'docProps/custom.xml',
      `<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties">
        <property name="ClientId"><vt:lpwstr xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">C-99</vt:lpwstr></property>
      </Properties>`,
    );
    zip.file('word/embeddings/Microsoft_Excel_Worksheet1.xlsx', new Uint8Array([1, 2, 3]));

    const bytes = await zip.generateAsync({ type: 'uint8array' });
    const report = await inspectDocxBuffer(bytes, 'sample.docx');

    expect(report.format).toBe('docx');
    expect(report.riskLevel).toBe('high');
    const titles = report.findings.map((f) => f.title).join(' | ');
    expect(titles).toContain('w:del');
    expect(titles).toContain('w:ins');
    expect(titles).toContain('w:rsid');
    expect(titles).toContain('w:vanish');
    expect(titles).toContain('comments.xml');
    expect(titles).toContain('docProps/core.xml');
    expect(titles).toContain('docProps/custom.xml');
    expect(titles).toContain('Embedded OLE');
  });

  it('detects XLSX hidden & veryHidden sheets, definedNames, comments, and formula prefixes', async () => {
    const zip = new JSZip();
    zip.file(
      'xl/workbook.xml',
      `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
        <sheets>
          <sheet name="Visible" sheetId="1"/>
          <sheet name="SecretRates" sheetId="2" state="hidden"/>
          <sheet name="RawKYC" sheetId="3" state="veryHidden"/>
        </sheets>
        <definedNames><definedName name="KycRange">RawKYC!$A$1</definedName></definedNames>
      </workbook>`,
    );
    zip.file(
      'xl/sharedStrings.xml',
      `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
        <si><t>=HYPERLINK("https://example.invalid","Run")</t></si>
      </sst>`,
    );
    zip.file('xl/comments1.xml', `<comments/>`);

    const bytes = await zip.generateAsync({ type: 'uint8array' });
    const report = await inspectXlsxBuffer(bytes, 'audit.xlsx');

    expect(report.format).toBe('xlsx');
    expect(report.riskLevel).toBe('high');
    const categories = new Set(report.findings.map((f) => f.category));
    expect(categories.has('hidden_sheets')).toBe(true);
    expect(categories.has('comments')).toBe(true);
    expect(categories.has('formula_injection')).toBe(true);
    expect(categories.has('metadata')).toBe(true);
  });

  it('detects OWASP CSV formula injection prefixes (=, +, -, @, tab, CR) and ignores safe cells', async () => {
    const csv = [
      'ColA,ColB',
      'Safe Text,=1+1',
      '+cmd|calc,-2+3',
      '@SUM(A1:A2),\tHYPERLINK',
      '"\rpayload",CleanValue',
    ].join('\n');

    const report = await inspectCsvBuffer(csv, 'export.csv');
    expect(report.format).toBe('csv');
    expect(report.stats.totalFindings).toBe(6);
    expect(report.findings.every((f) => f.category === 'formula_injection')).toBe(true);
  });

  it('renders LeakInspectorPage with zero-upload guarantee and runs 1-click synthetic sample inspection', async () => {
    render(<LeakInspectorPage />);

    expect(screen.getByText(/100% Browser-Only Zero-Upload Guarantee/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Tracked DOCX/i }));

    await waitFor(() => {
      expect(screen.getByText('synthetic-msa-revisions.docx')).toBeTruthy();
    });
    expect(screen.getByText(/Detected Hidden Leaks/i)).toBeTruthy();
    expect(screen.getByText(/Deleted Tracked Changes/i)).toBeTruthy();
  });
});
