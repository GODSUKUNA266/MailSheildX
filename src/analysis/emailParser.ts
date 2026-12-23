import type { AnchorMismatch, EmailAttachmentMeta, ParsedEmail, RiskLevel } from '../types/analysis.ts';
import { normalizeUnicodeText } from './language.ts';
import { extractDomainFromAddress } from './authAnalyzer.ts';
import { extractUrlsFromText, getRegisteredDomain } from './urlScanner.ts';

const DANGEROUS_EXTENSIONS = new Set([
  'exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'vbs', 'vbe', 'js', 'jse', 'wsf',
  'ps1', 'hta', 'msi', 'jar', 'iso', 'img', 'vhd', 'lnk', 'docm', 'xlsm', 'pptm',
  'html', 'htm', 'svg',
]);

const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'cab']);

function simpleHashHex(input: string): string {
  // Deterministic 64-bit FNV-1a hex fingerprint for browser & Node compatibility (zero secrets)
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch ^ (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
}

export function sanitizeFilename(raw: string): string {
  const base = raw.replace(/^.*[/\\]/, '').replace(/[^a-zA-Z0-9._-]/g, '_');
  return base.slice(0, 80) || 'attachment.bin';
}

function decodeQuotedPrintable(str: string): string {
  const joined = str.replace(/=\r?\n/g, '');
  return joined.replace(/=([0-9A-Fa-f]{2})/g, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

function decodeBase64Safe(str: string): string {
  try {
    const cleaned = str.replace(/\s+/g, '');
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(cleaned, 'base64').toString('utf8');
    }
    return atob(cleaned);
  } catch {
    return str;
  }
}

function decodeMimeWords(value: string): string {
  return value.replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (_, _charset: string, enc: string, data: string) => {
    if (enc.toUpperCase() === 'B') return decodeBase64Safe(data);
    return decodeQuotedPrintable(data.replace(/_/g, ' '));
  });
}

function parseHeadersBlock(block: string): Record<string, string[]> {
  const headers: Record<string, string[]> = {};
  const lines = block.replace(/\r\n/g, '\n').split('\n');
  let currentKey = '';
  let currentVal = '';

  const flush = () => {
    if (!currentKey) return;
    const key = currentKey.toLowerCase();
    headers[key] = headers[key] ?? [];
    headers[key].push(decodeMimeWords(currentVal.trim()));
  };

  for (const line of lines) {
    if (/^[ \t]+/.test(line) && currentKey) {
      currentVal += ` ${line.trim()}`;
    } else {
      flush();
      const idx = line.indexOf(':');
      if (idx > 0) {
        currentKey = line.slice(0, idx).trim();
        currentVal = line.slice(idx + 1).trim();
      } else {
        currentKey = '';
        currentVal = '';
      }
    }
  }
  flush();
  return headers;
}

function stripHtmlAndExtractLinks(html: string): {
  text: string;
  hrefs: string[];
  mismatches: AnchorMismatch[];
} {
  const hrefs: string[] = [];
  const mismatches: AnchorMismatch[] = [];

  // Extract anchor tags safely via regex without ever rendering HTML
  const anchorRegex = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = anchorRegex.exec(html)) !== null) {
    const href = match[1].trim();
    const innerText = match[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    if (/^https?:\/\//i.test(href)) {
      hrefs.push(href);
      // Detect when visible link text looks like a URL or domain that differs from href destination
      const textUrlMatch = innerText.match(/\b((?:https?:\/\/)?[a-z0-9-]+(?:\.[a-z0-9-]+)+\b)/i);
      if (textUrlMatch) {
        try {
          const hrefHost = new URL(href).hostname.toLowerCase();
          const hrefDomain = getRegisteredDomain(hrefHost);
          const displayCandidate = textUrlMatch[1].replace(/^https?:\/\//i, '').toLowerCase();
          const displayDomain = getRegisteredDomain(displayCandidate);
          if (displayDomain && hrefDomain && displayDomain !== hrefDomain && displayDomain.includes('.')) {
            mismatches.push({
              displayText: innerText.slice(0, 80),
              href,
              displayDomain,
              hrefDomain,
              reason: `Link text displays "${displayDomain}" but points to "${hrefDomain}".`,
            });
          }
        } catch {
          // ignore unparseable URL
        }
      }
    }
  }

  const text = html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ ]{2,}/g, ' ')
    .trim();

  return { text, hrefs, mismatches };
}

function inspectAttachment(rawName: string, contentType: string, approxBytes: number): EmailAttachmentMeta {
  const filename = decodeMimeWords(rawName.trim());
  const safeFilename = sanitizeFilename(filename);
  const lower = filename.toLowerCase();
  const parts = lower.split('.').filter(Boolean);
  const ext = parts.length > 1 ? parts[parts.length - 1] : '';
  const riskFlags: string[] = [];

  if (DANGEROUS_EXTENSIONS.has(ext)) {
    riskFlags.push(`Potentially executable or active-content extension (.${ext}).`);
  }
  if (ARCHIVE_EXTENSIONS.has(ext)) {
    riskFlags.push(`Compressed archive (.${ext}) can conceal malicious payloads from scanners.`);
  }
  if (parts.length >= 3) {
    const prevExt = parts[parts.length - 2];
    if (['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png', 'txt'].includes(prevExt) && DANGEROUS_EXTENSIONS.has(ext)) {
      riskFlags.push(`Double extension trick detected (.${prevExt}.${ext}).`);
    }
  }
  if (/(invoice|urgent|payment|remittance|receipt|scan|secure|tax|payroll)/.test(lower) && (DANGEROUS_EXTENSIONS.has(ext) || ARCHIVE_EXTENSIONS.has(ext))) {
    riskFlags.push('Lure-themed filename paired with risky file format.');
  }

  const riskLevel: RiskLevel =
    riskFlags.length >= 2 || DANGEROUS_EXTENSIONS.has(ext)
      ? 'high'
      : ARCHIVE_EXTENSIONS.has(ext)
        ? 'medium'
        : 'low';

  return {
    filename,
    safeFilename,
    contentType: contentType || 'application/octet-stream',
    sizeBytes: approxBytes,
    riskFlags,
    riskLevel,
  };
}

function splitNameAndEmail(fromHeader: string): { name: string; email: string } {
  const match = fromHeader.match(/^\s*"?([^"<]*)"?\s*<([^>]+)>/);
  if (match) {
    return { name: match[1].trim(), email: match[2].trim() };
  }
  const emailOnly = fromHeader.match(/[^\s<>]+@[^\s<>]+/);
  return { name: '', email: emailOnly ? emailOnly[0] : fromHeader.trim() };
}

export function parseEmailInput(input: {
  rawContent: string;
  sourceFilename?: string;
  subjectOverride?: string;
  senderOverride?: string;
}): ParsedEmail {
  const sourceFilename = sanitizeFilename(input.sourceFilename ?? 'pasted-email');
  const raw = input.rawContent.replace(/\r\n/g, '\n');

  // Detect whether input contains RFC 5322 headers at the top
  const splitIdx = raw.indexOf('\n\n');
  const firstBlock = splitIdx > 0 ? raw.slice(0, splitIdx) : '';
  const hasHeaderLines =
    /^(from|to|subject|date|return-path|reply-to|message-id|received|authentication-results|mime-version|content-type):/im.test(
      firstBlock,
    ) && splitIdx > 0;

  let headers: Record<string, string[]> = {};
  let bodyPart = raw;
  let inputType: ParsedEmail['inputType'] = 'text';

  if (hasHeaderLines) {
    headers = parseHeadersBlock(firstBlock);
    bodyPart = raw.slice(splitIdx + 2);
    inputType = 'eml';
  }

  const contentType = headers['content-type']?.[0] ?? 'text/plain';
  const transferEncoding = (headers['content-transfer-encoding']?.[0] ?? '').toLowerCase();

  let rawTextBody = '';
  let htmlBody = '';
  const attachments: EmailAttachmentMeta[] = [];

  const boundaryMatch = contentType.match(/boundary\s*=\s*"?([^";]+)"?/i);
  if (boundaryMatch) {
    const boundary = boundaryMatch[1];
    const parts = bodyPart.split(`--${boundary}`);
    for (const part of parts) {
      const trimmed = part.trim();
      if (!trimmed || trimmed === '--') continue;
      const pSplit = trimmed.indexOf('\n\n');
      if (pSplit < 0) continue;
      const pHeaders = parseHeadersBlock(trimmed.slice(0, pSplit));
      const pBody = trimmed.slice(pSplit + 2);
      const pType = (pHeaders['content-type']?.[0] ?? 'text/plain').toLowerCase();
      const pDisp = pHeaders['content-disposition']?.[0] ?? '';
      const pEnc = (pHeaders['content-transfer-encoding']?.[0] ?? '').toLowerCase();

      const fileMatch =
        pDisp.match(/filename\s*=\s*"?([^";\n]+)"?/i) ??
        pType.match(/name\s*=\s*"?([^";\n]+)"?/i);

      if (fileMatch || /attachment/i.test(pDisp)) {
        const fname = fileMatch ? fileMatch[1].trim() : 'unnamed_attachment.bin';
        const approxSize = Math.max(0, Math.floor(pBody.replace(/\s+/g, '').length * (pEnc === 'base64' ? 0.75 : 1)));
        attachments.push(inspectAttachment(fname, pType.split(';')[0].trim(), approxSize));
        continue;
      }

      const decoded = pEnc.includes('base64')
        ? decodeBase64Safe(pBody)
        : pEnc.includes('quoted-printable')
          ? decodeQuotedPrintable(pBody)
          : pBody;

      if (pType.includes('text/html')) {
        htmlBody += `\n${decoded}`;
      } else if (pType.includes('text/plain')) {
        rawTextBody += `\n${decoded}`;
      }
    }
  } else {
    const decoded = transferEncoding.includes('base64')
      ? decodeBase64Safe(bodyPart)
      : transferEncoding.includes('quoted-printable')
        ? decodeQuotedPrintable(bodyPart)
        : bodyPart;

    if (contentType.toLowerCase().includes('text/html') || /<html[\s>]|<a\s+href=/i.test(decoded)) {
      htmlBody = decoded;
      if (!hasHeaderLines) inputType = 'html';
    } else {
      rawTextBody = decoded;
    }
  }

  let anchorMismatches: AnchorMismatch[] = [];
  const extractedUrlsSet = new Set<string>();
  let cleanTextBody = rawTextBody.trim();

  if (htmlBody.trim()) {
    const stripped = stripHtmlAndExtractLinks(htmlBody);
    anchorMismatches = stripped.mismatches;
    for (const h of stripped.hrefs) extractedUrlsSet.add(h);
    if (!cleanTextBody) {
      cleanTextBody = stripped.text;
    } else if (stripped.text.length > cleanTextBody.length * 1.15) {
      cleanTextBody = `${cleanTextBody}\n${stripped.text}`;
    }
  }

  for (const u of extractUrlsFromText(cleanTextBody)) {
    extractedUrlsSet.add(u);
  }
  for (const u of extractUrlsFromText(rawTextBody)) {
    extractedUrlsSet.add(u);
  }

  const { normalized, anomalies } = normalizeUnicodeText(
    `${input.subjectOverride ?? headers['subject']?.[0] ?? ''}\n${cleanTextBody}`,
  );

  const fromHeader = input.senderOverride?.trim() || headers['from']?.[0] || '';
  const { name: fromName, email: fromEmail } = splitNameAndEmail(fromHeader);
  const fromDomain = extractDomainFromAddress(fromHeader);
  const replyTo = headers['reply-to']?.[0] ?? '';
  const replyToDomain = extractDomainFromAddress(replyTo);
  const returnPath = headers['return-path']?.[0] ?? '';
  const returnPathDomain = extractDomainFromAddress(returnPath);

  const subject = input.subjectOverride?.trim() || headers['subject']?.[0] || '(No Subject)';
  const to = headers['to']?.[0] ?? '';
  const cc = headers['cc']?.[0] ?? '';
  const date = headers['date']?.[0] ?? '';
  const messageId = headers['message-id']?.[0] ?? '';

  return {
    inputType,
    sourceFilename,
    headers,
    from: fromHeader || 'Unknown',
    fromName,
    fromEmail,
    fromDomain,
    to,
    cc,
    replyTo,
    replyToDomain,
    returnPath,
    returnPathDomain,
    subject,
    date,
    messageId,
    contentType: contentType.split(';')[0].trim(),
    rawAuthenticationResults: headers['authentication-results'] ?? [],
    receivedHops: headers['received'] ?? [],
    rawTextBody: (rawTextBody || htmlBody).trim(),
    rawHtmlPresent: Boolean(htmlBody.trim()),
    cleanTextBody: cleanTextBody || raw.trim(),
    normalizedText: normalized,
    extractedUrls: Array.from(extractedUrlsSet),
    anchorMismatches,
    attachments,
    unicodeAnomalies: anomalies,
    evidenceHash: simpleHashHex(raw),
    hasHeaders: hasHeaderLines,
  };
}
