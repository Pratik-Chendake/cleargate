import JSZip from 'jszip';
import * as pdfjsLib from 'pdfjs-dist';
import type {
  FindingSeverity,
  InspectionReport,
  InspectionStats,
  LeakCategory,
  LeakFinding,
  SupportedFormat,
} from './types';

const MAX_ZIP_ENTRIES = 2000;
const MAX_XML_CHARS = 5_000_000;
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;
const PDF_JS_OPERATORS_RE = /\/(?:JavaScript|JS|OpenAction|AA)\b/g;
const PDF_EMBEDDED_RE = /\/(?:EmbeddedFiles|RichMedia|Filespec)\b/g;
const PDF_OC_RE = /\/OCProperties\b/g;
const PDF_INVISIBLE_TR_RE = /(?:^|[\s\r\n])3\s+Tr(?:$|[\s\r\n])/g;

let pdfWorkerConfigured = false;

function ensurePdfWorkerConfigured(): void {
  if (pdfWorkerConfigured || typeof window === 'undefined') {
    return;
  }
  try {
    if (!pdfjsLib.GlobalWorkerOptions.workerSrc) {
      pdfjsLib.GlobalWorkerOptions.workerSrc = new URL(
        'pdfjs-dist/build/pdf.worker.min.mjs',
        import.meta.url,
      ).toString();
    }
    pdfWorkerConfigured = true;
  } catch {
    // Fallback gracefully when import.meta.url cannot resolve worker in non-browser tests.
  }
}

function createFindingId(prefix: string, index: number): string {
  return `${prefix}-${index}`;
}

function sanitizePreview(raw: string, maxLen = 96): string {
  const compact = raw.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (compact.length <= maxLen) {
    return compact;
  }
  return `${compact.slice(0, maxLen - 3)}...`;
}

function computeStats(findings: LeakFinding[]): InspectionStats {
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;
  for (const f of findings) {
    if (f.severity === 'high') high += 1;
    else if (f.severity === 'medium') medium += 1;
    else if (f.severity === 'low') low += 1;
    else info += 1;
  }
  return {
    totalFindings: findings.length,
    high,
    medium,
    low,
    info,
  };
}

function computeRiskLevel(stats: InspectionStats): InspectionReport['riskLevel'] {
  if (stats.high > 0) return 'high';
  if (stats.medium > 0) return 'medium';
  if (stats.low > 0) return 'low';
  return 'clean';
}

function sha256Fallback(data: Uint8Array): string {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = data.length * 8;
  const padLen = ((data.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  const W = new Uint32Array(64);
  const rotr = (n: number, x: number): number => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      W[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(7, W[i - 15]) ^ rotr(18, W[i - 15]) ^ (W[i - 15] >>> 3);
      const s1 = rotr(17, W[i - 2]) ^ rotr(19, W[i - 2]) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0;
    H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0;
    H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0;
    H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0;
    H[7] = (H[7] + h) >>> 0;
  }

  return Array.from(H)
    .map((word) => word.toString(16).padStart(8, '0'))
    .join('');
}

export async function computeLocalSha256(bytes: Uint8Array): Promise<string> {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    try {
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    } catch {
      return sha256Fallback(bytes);
    }
  }
  return sha256Fallback(bytes);
}

function parseSafeXml(xmlText: string): Document | null {
  if (!xmlText || xmlText.length > MAX_XML_CHARS) {
    return null;
  }
  // Defensively strip DOCTYPE / ENTITY declarations before DOMParser.
  const stripped = xmlText.replace(/<!DOCTYPE[\s\S]*?>/gi, '').replace(/<!ENTITY[\s\S]*?>/gi, '');
  if (typeof DOMParser === 'undefined') {
    return null;
  }
  const parser = new DOMParser();
  const doc = parser.parseFromString(stripped, 'application/xml');
  if (doc.getElementsByTagName('parsererror').length > 0) {
    return null;
  }
  return doc;
}

function getElementsByLocalName(root: Document | Element, localName: string): Element[] {
  const all = root.getElementsByTagName('*');
  const matches: Element[] = [];
  for (let i = 0; i < all.length; i += 1) {
    const el = all.item(i);
    if (el && (el.localName === localName || el.tagName.endsWith(`:${localName}`) || el.tagName === localName)) {
      matches.push(el);
    }
  }
  return matches;
}

function getAttrByLocalName(el: Element, localName: string): string | null {
  for (let i = 0; i < el.attributes.length; i += 1) {
    const attr = el.attributes.item(i);
    if (attr && (attr.localName === localName || attr.name.endsWith(`:${localName}`) || attr.name === localName)) {
      return attr.value;
    }
  }
  return null;
}

export async function detectFormat(bytes: Uint8Array, fileName: string): Promise<SupportedFormat> {
  if (
    bytes.length >= 5 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46 &&
    bytes[4] === 0x2d
  ) {
    return 'pdf';
  }
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    try {
      const zip = await JSZip.loadAsync(bytes);
      if (zip.file('word/document.xml')) return 'docx';
      if (zip.file('xl/workbook.xml')) return 'xlsx';
    } catch {
      // Fall through to extension check.
    }
  }
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.pdf')) return 'pdf';
  if (lower.endsWith('.docx')) return 'docx';
  if (lower.endsWith('.xlsx')) return 'xlsx';
  if (lower.endsWith('.csv') || lower.endsWith('.tsv')) return 'csv';
  return 'unknown';
}

function decodeLatin1(bytes: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('latin1').decode(bytes);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function decodeUtf8(bytes: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }
  return decodeLatin1(bytes);
}

export async function inspectPdfBuffer(
  buffer: ArrayBuffer | Uint8Array,
  fileName = 'document.pdf',
): Promise<InspectionReport> {
  const startedAt = performance.now();
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const sha256Hex = await computeLocalSha256(bytes);
  const findings: LeakFinding[] = [];
  let seq = 1;

  const pushFinding = (
    category: LeakCategory,
    severity: FindingSeverity,
    title: string,
    location: string,
    detail: string,
    remediation: string,
    sample?: string,
  ) => {
    findings.push({
      id: createFindingId('pdf', seq++),
      category,
      severity,
      title,
      location,
      detail,
      sample: sample ? sanitizePreview(sample) : undefined,
      remediation,
    });
  };

  // 1. Structural PDF byte scan (detects scripts, XMP, incremental EOFs, 3 Tr invisible text)
  const rawLatin1 = decodeLatin1(bytes);

  const eofMatches = rawLatin1.match(/%%EOF/g);
  if (eofMatches && eofMatches.length > 1) {
    pushFinding(
      'incremental_history',
      'medium',
      'Incremental PDF Update History Detected',
      `File structure (${eofMatches.length} %%EOF markers)`,
      `Contains ${eofMatches.length} %%EOF trailers, meaning prior unredacted object revisions may remain appended inside the PDF.`,
      'Rebuild the PDF via fresh object-tree serialization (pikepdf.Pdf.new()) to eliminate incremental history.',
    );
  }

  const jsMatches = rawLatin1.match(PDF_JS_OPERATORS_RE);
  if (jsMatches && jsMatches.length > 0) {
    const uniqueTokens = Array.from(new Set(jsMatches)).join(', ');
    pushFinding(
      'active_script',
      'high',
      'Active PDF JavaScript / Auto-Trigger Action Detected',
      'PDF catalog / action dictionary',
      `Found active script or auto-execution operators (${uniqueTokens}) that can phone home or execute code on open.`,
      'Strip /JavaScript, /JS, /OpenAction, and /AA entries during forensic sanitization.',
      uniqueTokens,
    );
  }

  if (PDF_EMBEDDED_RE.test(rawLatin1)) {
    pushFinding(
      'embedded_objects',
      'high',
      'Embedded Files or RichMedia Payloads Detected',
      'PDF /Names /EmbeddedFiles',
      'Document references embedded file streams or attachment specifications that bypass casual visual review.',
      'Strip /EmbeddedFiles, /RichMedia, and /Filespec attachments.',
    );
  }

  if (PDF_OC_RE.test(rawLatin1)) {
    pushFinding(
      'invisible_text',
      'medium',
      'Optional Content Layers (/OCProperties) Detected',
      'PDF Catalog /OCProperties',
      'PDF defines Optional Content Groups (layers) that may hold hidden annotations, watermarks, or off-layer PII.',
      'Flatten touched pages via 300-DPI raster burn-in and strip /OCProperties.',
    );
  }

  const hasRawXmp = rawLatin1.includes('<x:xmpmeta') || rawLatin1.includes('xmpMM:History');
  const hasRawTr3 = PDF_INVISIBLE_TR_RE.test(rawLatin1);

  // 2. Deep inspection using pdfjs-dist (isEvalSupported: false for strict CSP compliance)
  ensurePdfWorkerConfigured();
  let pdfJsSucceeded = false;
  let sawMetadataFromPdfJs = false;
  let sawXmpFromPdfJs = false;
  let sawInvisibleFromPdfJs = false;

  try {
    const loadingTask = pdfjsLib.getDocument({
      data: new Uint8Array(bytes),
      isEvalSupported: false,
      useSystemFonts: false,
      verbosity: 0,
    });
    const pdfDoc = await loadingTask.promise;
    pdfJsSucceeded = true;

    try {
      const meta = await pdfDoc.getMetadata();
      const infoRecord = (meta.info ?? {}) as Record<string, unknown>;
      const populatedKeys = Object.entries(infoRecord)
        .filter(([key, val]) => key !== 'PDFFormatVersion' && key !== 'IsLinearized' && key !== 'IsAcroFormPresent' && val !== null && val !== undefined && String(val).trim() !== '')
        .map(([key, val]) => `${key}: ${String(val)}`);

      if (populatedKeys.length > 0) {
        sawMetadataFromPdfJs = true;
        pushFinding(
          'metadata',
          'medium',
          'PDF /Info Metadata Dictionary Exposed',
          'Document /Info trailer',
          `Found ${populatedKeys.length} metadata fields (e.g., Author, Creator, Producer, timestamps) that can leak employee/tooling identity.`,
          'Strip /Info dictionary completely before sharing externally.',
          populatedKeys.slice(0, 4).join(' | '),
        );
      }

      if (meta.metadata) {
        sawXmpFromPdfJs = true;
        const xmpRaw = typeof meta.metadata.getRaw === 'function' ? meta.metadata.getRaw() : '';
        pushFinding(
          'xmp',
          'medium',
          'Embedded XMP Metadata Stream Present',
          'Catalog /Metadata (XMP XML)',
          'Document contains an XMP XML packet that often retains edit history (xmpMM:History), software versions, and creator IDs.',
          'Strip Catalog /Metadata XMP packet during sanitization.',
          xmpRaw ? xmpRaw.slice(0, 120) : 'XMP packet present',
        );
      }
    } catch {
      // Metadata extraction optional if malformed.
    }

    const totalPages = Math.min(pdfDoc.numPages, 100);
    for (let pageNum = 1; pageNum <= totalPages; pageNum += 1) {
      const page = await pdfDoc.getPage(pageNum);

      // Check annotations & hyperlinks
      const annotations = (await page.getAnnotations()) as Array<Record<string, unknown>>;
      if (annotations.length > 0) {
        const urls: string[] = [];
        const subtypes = new Set<string>();
        for (const ann of annotations) {
          const subtype = typeof ann.subtype === 'string' ? ann.subtype : 'Annotation';
          subtypes.add(subtype);
          if (typeof ann.url === 'string' && ann.url.trim()) {
            urls.push(ann.url);
          } else if (typeof ann.unsafeUrl === 'string' && ann.unsafeUrl.trim()) {
            urls.push(ann.unsafeUrl);
          }
        }
        pushFinding(
          'annotations_links',
          urls.length > 0 ? 'medium' : 'low',
          `Page ${pageNum} Contains ${annotations.length} Annotation(s) / Link(s)`,
          `Page ${pageNum} /Annots`,
          `Detected subtypes: ${Array.from(subtypes).join(', ')}.${urls.length > 0 ? ` External URIs found (${urls.length}).` : ''}`,
          'Strip /Annots and hyperlink URI actions; rasterize touched pages.',
          urls.slice(0, 2).join(', ') || Array.from(subtypes).join(', '),
        );
      }

      // Check operator list for text rendering mode 3 (invisible text)
      try {
        const opList = await page.getOperatorList();
        const setTrOp = pdfjsLib.OPS.setTextRenderingMode;
        let invisibleOpCount = 0;
        for (let i = 0; i < opList.fnArray.length; i += 1) {
          if (opList.fnArray[i] === setTrOp) {
            const args = opList.argsArray[i];
            if (Array.isArray(args) && args[0] === 3) {
              invisibleOpCount += 1;
            }
          }
        }
        if (invisibleOpCount > 0) {
          sawInvisibleFromPdfJs = true;
          pushFinding(
            'invisible_text',
            'high',
            `Invisible Text Layer (Render Mode 3) on Page ${pageNum}`,
            `Page ${pageNum} content stream`,
            `Detected ${invisibleOpCount} invisible text rendering directive(s) (3 Tr). Hidden OCR or overlay text survives visual blackout boxes.`,
            'Apply 300-DPI bitmap raster burn-in rather than overlay rectangles.',
          );
        }
      } catch {
        // Operator list inspection best-effort.
      }

      // Check text items for micro-font (<1.5pt) or off-page coordinates
      try {
        const textContent = await page.getTextContent();
        let microTextSamples: string[] = [];
        for (const item of textContent.items) {
          if ('str' in item && item.str.trim().length > 0 && Array.isArray(item.transform)) {
            const fontScale = Math.hypot(item.transform[2] ?? 0, item.transform[3] ?? 0);
            if (fontScale > 0 && fontScale < 1.5) {
              microTextSamples.push(item.str.trim());
            }
          }
        }
        if (microTextSamples.length > 0) {
          sawInvisibleFromPdfJs = true;
          pushFinding(
            'invisible_text',
            'high',
            `Micro-Font Hidden Text (<1.5pt) on Page ${pageNum}`,
            `Page ${pageNum} text layer`,
            `Found ${microTextSamples.length} text run(s) rendered below 1.5pt (often used for white-text prompt injection or hidden keywords).`,
            'Inspect extracted spans and burn in sanitized page bitmaps.',
            microTextSamples.slice(0, 3).join(' '),
          );
        }
      } catch {
        // Text extraction best-effort.
      }
    }

    await pdfDoc.destroy();
  } catch {
    // Structural fallback continues below when pdfjs worker cannot run in current environment.
  }

  // Structural fallbacks if pdfjs-dist didn't surface /Info, XMP, /Annots, or 3 Tr
  if (!sawMetadataFromPdfJs) {
    const infoMatches = rawLatin1.match(/\/(?:Author|Creator|Producer|Title|Subject|Keywords)\s*\(([^)]{1,120})\)/g);
    if (infoMatches && infoMatches.length > 0) {
      pushFinding(
        'metadata',
        'medium',
        'PDF /Info Metadata Strings Detected (Structural Scan)',
        'PDF /Info dictionary',
        `Detected ${infoMatches.length} metadata entry/entries in raw PDF trailer.`,
        'Strip /Info dictionary before distribution.',
        infoMatches.slice(0, 3).join(' | '),
      );
    }
  }

  if (!sawXmpFromPdfJs && hasRawXmp) {
    pushFinding(
      'xmp',
      'medium',
      'XMP Metadata Stream Detected (Structural Scan)',
      'PDF XMP packet',
      'Found <x:xmpmeta> / xmpMM:History XML metadata stream inside PDF bytes.',
      'Strip Catalog /Metadata XMP packet.',
    );
  }

  if (!pdfJsSucceeded) {
    const rawAnnots = rawLatin1.match(/\/(?:Annots|URI)\b/g);
    if (rawAnnots && rawAnnots.length > 0) {
      pushFinding(
        'annotations_links',
        'medium',
        'PDF Annotations or External URI Links Detected',
        'PDF /Annots /URI',
        'Raw PDF stream references /Annots or /URI link targets.',
        'Strip /Annots and external URI actions.',
      );
    }
  }

  if (!sawInvisibleFromPdfJs && hasRawTr3) {
    pushFinding(
      'invisible_text',
      'high',
      'Invisible Text Rendering Mode (3 Tr) Detected',
      'PDF content stream',
      'Raw content stream contains `3 Tr` (invisible text rendering mode) which hides selectable text behind visuals.',
      'Rasterize affected pages at 300 DPI during forensic sanitization.',
    );
  }

  const stats = computeStats(findings);
  return {
    fileName,
    fileSizeBytes: bytes.byteLength,
    format: 'pdf',
    sha256Hex,
    inspectedAtIso: new Date().toISOString(),
    processingMs: Math.max(1, Math.round(performance.now() - startedAt)),
    riskLevel: computeRiskLevel(stats),
    findings,
    stats,
    zeroUploadVerified: true,
    inspectorEngine: pdfJsSucceeded ? 'pdfjs-dist + structural-scan' : 'structural-pdf-scan',
  };
}

export async function inspectDocxBuffer(
  buffer: ArrayBuffer | Uint8Array,
  fileName = 'document.docx',
): Promise<InspectionReport> {
  const startedAt = performance.now();
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const sha256Hex = await computeLocalSha256(bytes);
  const findings: LeakFinding[] = [];
  let seq = 1;

  const pushFinding = (
    category: LeakCategory,
    severity: FindingSeverity,
    title: string,
    location: string,
    detail: string,
    remediation: string,
    sample?: string,
  ) => {
    findings.push({
      id: createFindingId('docx', seq++),
      category,
      severity,
      title,
      location,
      detail,
      sample: sample ? sanitizePreview(sample) : undefined,
      remediation,
    });
  };

  const zip = await JSZip.loadAsync(bytes);
  const entryNames = Object.keys(zip.files);
  if (entryNames.length > MAX_ZIP_ENTRIES) {
    throw new Error(`Archive exceeds safe entry limit (${MAX_ZIP_ENTRIES}).`);
  }

  // 1. Inspect XML parts for tracked changes (w:ins, w:del, w:delText, w:rsid*, w:vanish)
  const xmlParts = entryNames.filter(
    (name) =>
      name === 'word/document.xml' ||
      /^word\/header\d*\.xml$/i.test(name) ||
      /^word\/footer\d*\.xml$/i.test(name) ||
      name === 'word/footnotes.xml' ||
      name === 'word/endnotes.xml',
  );

  let insCount = 0;
  let delCount = 0;
  let rsidCount = 0;
  let vanishCount = 0;
  const delSamples: string[] = [];
  const insAuthors = new Set<string>();

  for (const partName of xmlParts) {
    const fileObj = zip.file(partName);
    if (!fileObj) continue;
    const xmlStr = await fileObj.async('string');
    const doc = parseSafeXml(xmlStr);
    if (!doc) continue;

    const insEls = getElementsByLocalName(doc, 'ins');
    insCount += insEls.length;
    for (const el of insEls) {
      const author = getAttrByLocalName(el, 'author');
      if (author) insAuthors.add(author);
    }

    const delEls = getElementsByLocalName(doc, 'del');
    delCount += delEls.length;
    const delTextEls = getElementsByLocalName(doc, 'delText');
    for (const el of delTextEls) {
      const txt = el.textContent?.trim();
      if (txt) delSamples.push(txt);
    }

    const vanishEls = getElementsByLocalName(doc, 'vanish');
    vanishCount += vanishEls.length;

    const rsidMatches = xmlStr.match(/\bw:rsid[A-Za-z]*="[^"]+"/g);
    if (rsidMatches) {
      rsidCount += rsidMatches.length;
    }
  }

  if (delCount > 0 || delSamples.length > 0) {
    pushFinding(
      'tracked_changes',
      'high',
      `Deleted Tracked Changes (w:del / w:delText) Still Present (${delCount})`,
      'word/document.xml (w:del)',
      'Word retains deleted text inside w:del/w:delText elements until revisions are accepted and physically purged.',
      'Excise w:del and w:delText nodes via defusedxml/lxml forensic OOXML sanitization.',
      delSamples.slice(0, 3).join(' | '),
    );
  }

  if (insCount > 0) {
    pushFinding(
      'tracked_changes',
      'medium',
      `Tracked Insertions (w:ins) Present (${insCount})`,
      'word/document.xml (w:ins)',
      `Found ${insCount} tracked insertion wrapper(s)${insAuthors.size > 0 ? ` attributed to: ${Array.from(insAuthors).join(', ')}` : ''}.`,
      'Unwrap accepted w:ins elements and strip w:author/w:date attributes.',
      insAuthors.size > 0 ? Array.from(insAuthors).join(', ') : undefined,
    );
  }

  if (rsidCount > 0) {
    pushFinding(
      'tracked_changes',
      'low',
      `Revision Session IDs (w:rsid*) Embedded (${rsidCount})`,
      'word/*.xml',
      'OOXML revision IDs fingerprint editing sessions and tie sections together across document versions.',
      'Strip all w:rsid* attributes during forensic DOCX rebuild.',
    );
  }

  if (vanishCount > 0) {
    pushFinding(
      'invisible_text',
      'high',
      `Hidden Run Text (w:vanish) Detected (${vanishCount})`,
      'word/*.xml (w:vanish)',
      'Document contains hidden runs styled with w:vanish that do not appear in default print/read view.',
      'Remove hidden w:vanish runs prior to external release.',
    );
  }

  // 2. Comments
  const commentParts = ['word/comments.xml', 'word/commentsExtended.xml', 'word/commentsIds.xml'];
  for (const commentPart of commentParts) {
    const fileObj = zip.file(commentPart);
    if (!fileObj) continue;
    const xmlStr = await fileObj.async('string');
    const doc = parseSafeXml(xmlStr);
    const commentEls = doc ? getElementsByLocalName(doc, 'comment') : [];
    const authors = new Set<string>();
    const snippets: string[] = [];
    for (const c of commentEls) {
      const a = getAttrByLocalName(c, 'author');
      if (a) authors.add(a);
      const t = c.textContent?.trim();
      if (t) snippets.push(t);
    }
    pushFinding(
      'comments',
      'high',
      `Reviewer Comments XML Present (${commentPart})`,
      commentPart,
      `Found ${commentEls.length || 1} comment entry/entries${authors.size > 0 ? ` from ${Array.from(authors).join(', ')}` : ''}.`,
      'Delete word/comments*.xml and strip commentRangeStart/End/Reference tags.',
      snippets.slice(0, 2).join(' | '),
    );
  }

  // 3. Core / Custom / App Properties
  for (const propPath of ['docProps/core.xml', 'docProps/custom.xml', 'docProps/app.xml']) {
    const propFile = zip.file(propPath);
    if (!propFile) continue;
    const xmlStr = await propFile.async('string');
    const doc = parseSafeXml(xmlStr);
    const fields: string[] = [];
    if (doc && doc.documentElement) {
      for (let i = 0; i < doc.documentElement.children.length; i += 1) {
        const child = doc.documentElement.children.item(i);
        const val = child?.textContent?.trim();
        if (child && val) {
          fields.push(`${child.localName}: ${val}`);
        }
      }
    }
    if (fields.length > 0 || propPath === 'docProps/custom.xml') {
      pushFinding(
        'metadata',
        propPath === 'docProps/custom.xml' ? 'medium' : 'low',
        `OOXML Document Properties (${propPath})`,
        propPath,
        `Exposes ${fields.length} metadata property/properties (creator, lastModifiedBy, company, timestamps).`,
        `Strip or blank ${propPath} before external distribution.`,
        fields.slice(0, 4).join(' | '),
      );
    }
  }

  // 4. Embedded OLE objects / macros
  const embeddedEntries = entryNames.filter((n) => n.startsWith('word/embeddings/') || n.endsWith('vbaProject.bin'));
  if (embeddedEntries.length > 0) {
    pushFinding(
      'embedded_objects',
      'high',
      `Embedded OLE Objects or VBA Macros (${embeddedEntries.length})`,
      embeddedEntries.join(', '),
      'Embedded OLE spreadsheets/files or VBA macro binaries can conceal unredacted source data or executable payloads.',
      'Strip word/embeddings/* and vbaProject.bin entries.',
      embeddedEntries.slice(0, 3).join(', '),
    );
  }

  const stats = computeStats(findings);
  return {
    fileName,
    fileSizeBytes: bytes.byteLength,
    format: 'docx',
    sha256Hex,
    inspectedAtIso: new Date().toISOString(),
    processingMs: Math.max(1, Math.round(performance.now() - startedAt)),
    riskLevel: computeRiskLevel(stats),
    findings,
    stats,
    zeroUploadVerified: true,
    inspectorEngine: 'jszip + xml-dom-inspector',
  };
}

export async function inspectXlsxBuffer(
  buffer: ArrayBuffer | Uint8Array,
  fileName = 'workbook.xlsx',
): Promise<InspectionReport> {
  const startedAt = performance.now();
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  const sha256Hex = await computeLocalSha256(bytes);
  const findings: LeakFinding[] = [];
  let seq = 1;

  const pushFinding = (
    category: LeakCategory,
    severity: FindingSeverity,
    title: string,
    location: string,
    detail: string,
    remediation: string,
    sample?: string,
  ) => {
    findings.push({
      id: createFindingId('xlsx', seq++),
      category,
      severity,
      title,
      location,
      detail,
      sample: sample ? sanitizePreview(sample) : undefined,
      remediation,
    });
  };

  const zip = await JSZip.loadAsync(bytes);
  const entryNames = Object.keys(zip.files);
  if (entryNames.length > MAX_ZIP_ENTRIES) {
    throw new Error(`Archive exceeds safe entry limit (${MAX_ZIP_ENTRIES}).`);
  }

  // 1. Workbook sheets (hidden / veryHidden) & definedNames
  const workbookFile = zip.file('xl/workbook.xml');
  if (workbookFile) {
    const wbXml = await workbookFile.async('string');
    const wbDoc = parseSafeXml(wbXml);
    if (wbDoc) {
      const sheets = getElementsByLocalName(wbDoc, 'sheet');
      const hiddenSheets: string[] = [];
      const veryHiddenSheets: string[] = [];
      for (const sheet of sheets) {
        const name = sheet.getAttribute('name') ?? 'UnnamedSheet';
        const state = sheet.getAttribute('state');
        if (state === 'veryHidden') veryHiddenSheets.push(name);
        else if (state === 'hidden') hiddenSheets.push(name);
      }

      if (veryHiddenSheets.length > 0) {
        pushFinding(
          'hidden_sheets',
          'high',
          `VeryHidden Worksheet(s) Detected (${veryHiddenSheets.length})`,
          'xl/workbook.xml',
          `Sheets marked state="veryHidden" cannot be unhidden from the Excel UI and frequently contain raw source tables or PII.`,
          'Drop hidden/veryHidden worksheets completely during forensic XLSX sanitization.',
          veryHiddenSheets.join(', '),
        );
      }

      if (hiddenSheets.length > 0) {
        pushFinding(
          'hidden_sheets',
          'high',
          `Hidden Worksheet(s) Detected (${hiddenSheets.length})`,
          'xl/workbook.xml',
          `Found ${hiddenSheets.length} worksheet(s) marked state="hidden".`,
          'Drop or explicitly inspect and redact hidden worksheets.',
          hiddenSheets.join(', '),
        );
      }

      const definedNames = getElementsByLocalName(wbDoc, 'definedName');
      if (definedNames.length > 0) {
        const names = definedNames.map((dn) => dn.getAttribute('name') ?? 'definedName');
        pushFinding(
          'metadata',
          'medium',
          `Workbook Defined Names Present (${definedNames.length})`,
          'xl/workbook.xml (definedNames)',
          'Named ranges may reference hidden sheets, external paths, or sensitive identifiers.',
          'Scrub unused or hidden-sheet defined names.',
          names.slice(0, 4).join(', '),
        );
      }
    }
  }

  // 2. Comments & Threaded Comments
  const commentFiles = entryNames.filter(
    (name) => /^xl\/comments\d*\.xml$/i.test(name) || name.startsWith('xl/threadedComments/'),
  );
  if (commentFiles.length > 0) {
    pushFinding(
      'comments',
      'high',
      `Spreadsheet Cell Comments Present (${commentFiles.length} file(s))`,
      commentFiles.join(', '),
      'Worksheet comments and threaded review notes remain stored outside cell grid values.',
      'Strip xl/comments*.xml and xl/threadedComments/*.xml.',
    );
  }

  // 3. Formula prefixes in sharedStrings and worksheet inline strings/formulas
  const formulaSamples: string[] = [];
  let formulaCount = 0;

  const sharedStringsFile = zip.file('xl/sharedStrings.xml');
  if (sharedStringsFile) {
    const ssXml = await sharedStringsFile.async('string');
    const ssDoc = parseSafeXml(ssXml);
    if (ssDoc) {
      const tEls = getElementsByLocalName(ssDoc, 't');
      for (const tEl of tEls) {
        const val = tEl.textContent ?? '';
        if (FORMULA_PREFIX_RE.test(val)) {
          formulaCount += 1;
          if (formulaSamples.length < 4) formulaSamples.push(val);
        }
      }
    }
  }

  const sheetFiles = entryNames.filter((n) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(n));
  for (const sheetPath of sheetFiles) {
    const sheetObj = zip.file(sheetPath);
    if (!sheetObj) continue;
    const sheetXml = await sheetObj.async('string');
    const sheetDoc = parseSafeXml(sheetXml);
    if (!sheetDoc) continue;
    const fEls = getElementsByLocalName(sheetDoc, 'f');
    for (const fEl of fEls) {
      const expr = fEl.textContent?.trim();
      if (expr) {
        formulaCount += 1;
        if (formulaSamples.length < 4) formulaSamples.push(`=${expr}`);
      }
    }
  }

  if (formulaCount > 0) {
    pushFinding(
      'formula_injection',
      'medium',
      `Spreadsheet Formulas / Formula-Prefix Strings Detected (${formulaCount})`,
      'xl/sharedStrings.xml & xl/worksheets/*',
      'Cells starting with =, +, -, @, tab, or CR (or active <f> expressions) can trigger CSV/Excel formula injection on export.',
      'Evaluate or escape formula prefixes with a leading apostrophe per OWASP CSV Injection guidance.',
      formulaSamples.join(' | '),
    );
  }

  // 4. Metadata & external links / macros
  for (const propPath of ['docProps/core.xml', 'docProps/custom.xml', 'docProps/app.xml']) {
    if (zip.file(propPath)) {
      pushFinding(
        'metadata',
        'low',
        `Workbook Properties Present (${propPath})`,
        propPath,
        'Workbook metadata XML can expose author identity, company name, and edit timestamps.',
        `Strip ${propPath} on export.`,
      );
    }
  }

  const riskyExtras = entryNames.filter(
    (n) => n.startsWith('xl/externalLinks/') || n.startsWith('xl/embeddings/') || n.endsWith('vbaProject.bin'),
  );
  if (riskyExtras.length > 0) {
    pushFinding(
      'embedded_objects',
      'high',
      `External Links, Embedded OLE, or VBA Macros (${riskyExtras.length})`,
      riskyExtras.join(', '),
      'Workbook contains external link targets, embedded files, or macro binaries.',
      'Remove xl/externalLinks, xl/embeddings, and vbaProject.bin.',
    );
  }

  const stats = computeStats(findings);
  return {
    fileName,
    fileSizeBytes: bytes.byteLength,
    format: 'xlsx',
    sha256Hex,
    inspectedAtIso: new Date().toISOString(),
    processingMs: Math.max(1, Math.round(performance.now() - startedAt)),
    riskLevel: computeRiskLevel(stats),
    findings,
    stats,
    zeroUploadVerified: true,
    inspectorEngine: 'jszip + ooxml-spreadsheet-inspector',
  };
}

function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else if (ch === '\r') {
      // Handle CRLF or standalone CR prefix carefully: if next is \n, treat as line break;
      // otherwise preserve \r inside cell or start new row if unquoted.
      if (text[i + 1] === '\n') {
        row.push(cell);
        rows.push(row);
        row = [];
        cell = '';
        i += 1;
      } else {
        cell += ch;
      }
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

export async function inspectCsvBuffer(
  buffer: ArrayBuffer | Uint8Array | string,
  fileName = 'export.csv',
): Promise<InspectionReport> {
  const startedAt = performance.now();
  const bytes =
    typeof buffer === 'string'
      ? new TextEncoder().encode(buffer)
      : buffer instanceof Uint8Array
        ? buffer
        : new Uint8Array(buffer);
  const sha256Hex = await computeLocalSha256(bytes);
  const text = typeof buffer === 'string' ? buffer : decodeUtf8(bytes);
  const rows = parseCsvRows(text);
  const findings: LeakFinding[] = [];
  let seq = 1;

  for (let r = 0; r < rows.length; r += 1) {
    for (let c = 0; c < rows[r].length; c += 1) {
      const value = rows[r][c];
      if (value.length > 0 && FORMULA_PREFIX_RE.test(value)) {
        const prefixChar = value[0];
        const printablePrefix =
          prefixChar === '\t' ? '\\t (tab)' : prefixChar === '\r' ? '\\r (CR)' : prefixChar;
        findings.push({
          id: createFindingId('csv', seq++),
          category: 'formula_injection',
          severity: 'high',
          title: `CSV Formula Injection Prefix (${printablePrefix})`,
          location: `Row ${r + 1}, Column ${c + 1}`,
          detail: `Cell begins with dangerous formula prefix '${printablePrefix}' per OWASP CSV Injection rules.`,
          sample: sanitizePreview(value),
          remediation: `Prefix cell with leading single quote ('${sanitizePreview(value, 24)}) before opening in Excel/Sheets.`,
        });
      }
    }
  }

  const stats = computeStats(findings);
  return {
    fileName,
    fileSizeBytes: bytes.byteLength,
    format: 'csv',
    sha256Hex,
    inspectedAtIso: new Date().toISOString(),
    processingMs: Math.max(1, Math.round(performance.now() - startedAt)),
    riskLevel: computeRiskLevel(stats),
    findings,
    stats,
    zeroUploadVerified: true,
    inspectorEngine: 'owasp-csv-formula-scanner',
  };
}

export async function inspectFile(file: File): Promise<InspectionReport> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const format = await detectFormat(bytes, file.name);

  if (format === 'pdf') return inspectPdfBuffer(bytes, file.name);
  if (format === 'docx') return inspectDocxBuffer(bytes, file.name);
  if (format === 'xlsx') return inspectXlsxBuffer(bytes, file.name);
  if (format === 'csv') return inspectCsvBuffer(bytes, file.name);

  const sha256Hex = await computeLocalSha256(bytes);
  const unknownFindings: LeakFinding[] = [
    {
      id: 'unknown-1',
      category: 'metadata',
      severity: 'info',
      title: 'Unsupported File Signature',
      location: file.name,
      detail: 'Only PDF, DOCX, XLSX, and CSV files are inspected by the client-side Hidden-Leak Inspector.',
      remediation: 'Upload a PDF, DOCX, XLSX, or CSV document.',
    },
  ];
  const stats = computeStats(unknownFindings);
  return {
    fileName: file.name,
    fileSizeBytes: bytes.byteLength,
    format: 'unknown',
    sha256Hex,
    inspectedAtIso: new Date().toISOString(),
    processingMs: 1,
    riskLevel: 'clean',
    findings: unknownFindings,
    stats,
    zeroUploadVerified: true,
    inspectorEngine: 'magic-byte-router',
  };
}
