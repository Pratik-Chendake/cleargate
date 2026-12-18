import JSZip from 'jszip';

export interface InspectorSampleSpec {
  id: 'pdf-js-leak' | 'docx-tracked' | 'xlsx-hidden' | 'csv-formula';
  label: string;
  badge: string;
  fileName: string;
  description: string;
  buildBytes: () => Promise<Uint8Array>;
}

/**
 * Builds a minimal, valid synthetic PDF containing /Info metadata, XMP packet,
 * /URI annotation link, /JavaScript OpenAction, and invisible 3 Tr text.
 */
function buildSyntheticLeakyPdfBytes(): Uint8Array {
  const pdfText = `%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R /OpenAction << /S /JavaScript /JS (app.alert('Synthetic audit probe')) >> >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [6 0 R] /Resources << /Font << /F1 7 0 R >> >> >>
endobj
4 0 obj
<< /Length 135 >>
stream
BT
/F1 12 Tf
72 720 Td
(Synthetic Candidate Summary - Public View) Tj
3 Tr
72 690 Td
(HIDDEN_INTERNAL_NOTE: Do not share salary band) Tj
0 Tr
ET
endstream
endobj
5 0 obj
<< /Type /Metadata /Subtype /XML /Length 164 >>
stream
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmpMM:History="Edited locally"/></rdf:RDF></x:xmpmeta>
endstream
endobj
6 0 obj
<< /Type /Annot /Subtype /Link /Rect [72 700 220 715] /A << /S /URI /URI (https://example.invalid/internal-tracker) >> >>
endobj
7 0 obj
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>
endobj
trailer
<< /Root 1 0 R /Info << /Author (Synthetic HR Analyst) /Creator (LibreOffice Writer 7.6) /Producer (Synthetic PDF Builder) >> >>
%%EOF
%%EOF
`;
  return new TextEncoder().encode(pdfText);
}

async function buildSyntheticLeakyDocxBytes(): Promise<Uint8Array> {
  const zip = new JSZip();
  zip.file(
    '[Content_Types].xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>`,
  );
  zip.file(
    'word/document.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p w:rsidR="00A12B3C">
      <w:r><w:t>Master Services Agreement (Synthetic Sample)</w:t></w:r>
      <w:ins w:id="1" w:author="K. Nair (Legal)" w:date="2026-01-10T09:30:00Z">
        <w:r><w:t> - Revised liability cap inserted.</w:t></w:r>
      </w:ins>
      <w:del w:id="2" w:author="K. Nair (Legal)" w:date="2026-01-10T09:32:00Z">
        <w:r><w:delText>Previous confidential settlement amount INR 45,00,000.</w:delText></w:r>
      </w:del>
    </w:p>
    <w:p>
      <w:r>
        <w:rPr><w:vanish/></w:rPr>
        <w:t>Hidden internal escalation note.</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:document>`,
  );
  zip.file(
    'word/comments.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="0" w:author="Partner Review" w:initials="PR">
    <w:p><w:r><w:t>Ensure client bank account and PAN are scrubbed before filing.</w:t></w:r></w:p>
  </w:comment>
</w:comments>`,
  );
  zip.file(
    'docProps/core.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>R. Deshmukh (Synthetic)</dc:creator>
  <cp:lastModifiedBy>K. Nair (Legal)</cp:lastModifiedBy>
  <cp:revision>14</cp:revision>
</cp:coreProperties>`,
  );
  zip.file(
    'docProps/custom.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties">
  <property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="MatterCode"><vt:lpwstr xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">SYNTH-2026-089</vt:lpwstr></property>
</Properties>`,
  );

  return zip.generateAsync({ type: 'uint8array' });
}

async function buildSyntheticLeakyXlsxBytes(): Promise<Uint8Array> {
  const zip = new JSZip();
  zip.file(
    'xl/workbook.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheets>
    <sheet name="InvoiceSummary" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>
    <sheet name="RawPayrollDump" sheetId="2" state="veryHidden" r:id="rId2" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>
    <sheet name="VendorNotes" sheetId="3" state="hidden" r:id="rId3" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>
  </sheets>
  <definedNames>
    <definedName name="InternalVendorKey">VendorNotes!$A$1</definedName>
  </definedNames>
</workbook>`,
  );
  zip.file(
    'xl/sharedStrings.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>GST Invoice Export (Synthetic)</t></si>
  <si><t>=HYPERLINK("https://example.invalid/exfil","Click")</t></si>
</sst>`,
  );
  zip.file(
    'xl/comments1.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <authors><author>CA Audit Desk</author></authors>
  <commentList><comment ref="B4"><text><t>Verify GSTIN 29ABCDE1234F1Z5 before release</t></text></comment></commentList>
</comments>`,
  );
  zip.file(
    'docProps/core.xml',
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:creator>Synthetic CA Desk</dc:creator>
</cp:coreProperties>`,
  );

  return zip.generateAsync({ type: 'uint8array' });
}

function buildSyntheticLeakyCsvBytes(): Uint8Array {
  const csv = [
    'VendorName,GSTIN,Notes',
    'Synthetic Tech Pvt Ltd,29ABCDE1234F1Z5,"=HYPERLINK(""https://example.invalid/collect"",""Verify"")"',
    'Acme Logistics LLP,27PQRSX9876K1Z2,+cmd|"/C calc"!A0',
    'Clean Row Corp,29AAAAA0000A1Z5,Approved invoice total INR 12500',
    'Audit Desk,@SUM(1+1)*cmd|"/C notepad"!A0,Flagged formula prefix',
  ].join('\n');
  return new TextEncoder().encode(csv);
}

export const INSPECTOR_SAMPLES: InspectorSampleSpec[] = [
  {
    id: 'pdf-js-leak',
    label: 'Leaky PDF',
    badge: 'PDF',
    fileName: 'synthetic-candidate-leak.pdf',
    description: 'Contains /Info author, XMP history, /JavaScript OpenAction, /URI link, and 3 Tr invisible text.',
    buildBytes: async () => buildSyntheticLeakyPdfBytes(),
  },
  {
    id: 'docx-tracked',
    label: 'Tracked DOCX',
    badge: 'DOCX',
    fileName: 'synthetic-msa-revisions.docx',
    description: 'Contains w:ins, w:del/w:delText, w:vanish hidden run, comments.xml, and core/custom props.',
    buildBytes: buildSyntheticLeakyDocxBytes,
  },
  {
    id: 'xlsx-hidden',
    label: 'Hidden-Sheet XLSX',
    badge: 'XLSX',
    fileName: 'synthetic-gst-workbook.xlsx',
    description: 'Contains veryHidden & hidden worksheets, definedNames, comments1.xml, and formula strings.',
    buildBytes: buildSyntheticLeakyXlsxBytes,
  },
  {
    id: 'csv-formula',
    label: 'Formula CSV',
    badge: 'CSV',
    fileName: 'synthetic-vendor-export.csv',
    description: 'Contains OWASP CSV formula injection prefixes (=, +, @) alongside clean rows.',
    buildBytes: async () => buildSyntheticLeakyCsvBytes(),
  },
];
