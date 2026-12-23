import type { AuthAnalysisResult, ParsedEmail, UrlScanResult } from '../types/analysis.ts';
import { countLexiconHits, MULTILINGUAL_LEXICONS } from '../analysis/language.ts';

export interface StructuredFeatureSpec {
  key: string;
  label: string;
  category: 'url' | 'auth' | 'content' | 'header' | 'unicode' | 'attachment';
}

export const STRUCTURED_FEATURE_SPECS: StructuredFeatureSpec[] = [
  { key: 'maxUrlRisk', label: 'Highest URL Risk Score', category: 'url' },
  { key: 'urlCountNorm', label: 'URL Density', category: 'url' },
  { key: 'hasBrandImpersonation', label: 'Brand Typosquat / Spoof URL', category: 'url' },
  { key: 'hasIpOrPunycodeUrl', label: 'IP or Punycode Hostname', category: 'url' },
  { key: 'hasShortenerUrl', label: 'URL Shortener Used', category: 'url' },
  { key: 'hasAnchorMismatch', label: 'HTML Link Text-Href Mismatch', category: 'url' },
  { key: 'httpOnlyRatio', label: 'Unencrypted HTTP Link Ratio', category: 'url' },
  { key: 'urgencyHitsNorm', label: 'Urgency Cue Density', category: 'content' },
  { key: 'threatHitsNorm', label: 'Threat / Suspension Cues', category: 'content' },
  { key: 'credentialHitsNorm', label: 'Credential / OTP Request Cues', category: 'content' },
  { key: 'financialHitsNorm', label: 'Financial / Wire / Prize Cues', category: 'content' },
  { key: 'authorityHitsNorm', label: 'Authority Impersonation Cues', category: 'content' },
  { key: 'secrecyHitsNorm', label: 'Secrecy / Isolation Cues', category: 'content' },
  { key: 'authFailScore', label: 'SPF/DKIM/DMARC Failure Score', category: 'auth' },
  { key: 'replyToMismatch', label: 'Reply-To Domain Mismatch', category: 'header' },
  { key: 'returnPathMismatch', label: 'Return-Path Domain Mismatch', category: 'header' },
  { key: 'unicodeAnomalyCount', label: 'Homoglyph / Zero-Width Anomalies', category: 'unicode' },
  { key: 'riskyAttachmentScore', label: 'Suspicious Attachment Risk', category: 'attachment' },
  { key: 'excessiveCapsOrExcl', label: 'Aggressive Punctuation / Caps', category: 'content' },
  { key: 'genericGreeting', label: 'Generic Impersonal Greeting', category: 'content' },
];

export const FEATURE_COUNT = STRUCTURED_FEATURE_SPECS.length;

const GENERIC_GREETINGS = [
  'dear customer', 'dear user', 'dear client', 'dear account holder', 'dear valued',
  'dear member', 'dear sir/madam', 'प्रिय ग्राहक', 'प्रिय उपयोगकर्ता', 'ప్రియమైన కస్టమర్',
];

export function extractStructuredFeatureVector(params: {
  parsed: ParsedEmail;
  urls: UrlScanResult[];
  auth: AuthAnalysisResult;
}): number[] {
  const { parsed, urls, auth } = params;
  const text = `${parsed.subject}\n${parsed.normalizedText}`;
  const lower = text.toLowerCase();

  const maxUrlRisk = urls.length > 0 ? Math.max(...urls.map((u) => u.riskScore)) : 0;
  const urlCountNorm = Math.min(1, urls.length / 4);
  const hasBrandImpersonation = urls.some((u) => Boolean(u.brandImpersonation)) ? 1 : 0;
  const hasIpOrPunycodeUrl = urls.some((u) => u.isIpAddress || u.isPunycode || u.hasHomoglyphs) ? 1 : 0;
  const hasShortenerUrl = urls.some((u) => u.isShortener) ? 1 : 0;
  const hasAnchorMismatch = parsed.anchorMismatches.length > 0 ? 1 : 0;
  const httpOnlyRatio = urls.length > 0 ? urls.filter((u) => u.scheme === 'http').length / urls.length : 0;

  const urgencyHitsNorm = Math.min(1, countLexiconHits(text, MULTILINGUAL_LEXICONS.urgency).length / 3);
  const threatHitsNorm = Math.min(1, countLexiconHits(text, MULTILINGUAL_LEXICONS.threat).length / 3);
  const credentialHitsNorm = Math.min(1, countLexiconHits(text, MULTILINGUAL_LEXICONS.credentials).length / 3);
  const financialHitsNorm = Math.min(1, countLexiconHits(text, MULTILINGUAL_LEXICONS.financial).length / 3);
  const authorityHitsNorm = Math.min(1, countLexiconHits(text, MULTILINGUAL_LEXICONS.authority).length / 2);
  const secrecyHitsNorm = Math.min(1, countLexiconHits(text, MULTILINGUAL_LEXICONS.secrecy).length / 2);

  let authFailScore = 0;
  if (auth.headersPresent) {
    if (auth.spfStatus === 'fail') authFailScore += 0.4;
    else if (auth.spfStatus === 'softfail') authFailScore += 0.2;
    if (auth.dkimStatus === 'fail') authFailScore += 0.4;
    if (auth.dmarcStatus === 'fail') authFailScore += 0.4;
    authFailScore = Math.min(1, authFailScore);
  }

  const replyToMismatch = auth.replyToMismatch ? 1 : 0;
  const returnPathMismatch = auth.returnPathMismatch ? 1 : 0;
  const unicodeAnomalyCount = Math.min(1, parsed.unicodeAnomalies.length / 2);

  let riskyAttachmentScore = 0;
  if (parsed.attachments.length > 0) {
    const highCount = parsed.attachments.filter((a) => a.riskLevel === 'high' || a.riskLevel === 'critical').length;
    const medCount = parsed.attachments.filter((a) => a.riskLevel === 'medium').length;
    riskyAttachmentScore = Math.min(1, highCount * 0.7 + medCount * 0.35);
  }

  const exclamations = (parsed.cleanTextBody.match(/!/g) ?? []).length;
  const upperWords = (parsed.subject.match(/\b[A-Z]{4,}\b/g) ?? []).length;
  const excessiveCapsOrExcl = Math.min(1, (exclamations + upperWords) / 5);

  const genericGreeting = GENERIC_GREETINGS.some((g) => lower.includes(g)) ? 1 : 0;

  return [
    maxUrlRisk,
    urlCountNorm,
    hasBrandImpersonation,
    hasIpOrPunycodeUrl,
    hasShortenerUrl,
    hasAnchorMismatch,
    httpOnlyRatio,
    urgencyHitsNorm,
    threatHitsNorm,
    credentialHitsNorm,
    financialHitsNorm,
    authorityHitsNorm,
    secrecyHitsNorm,
    authFailScore,
    replyToMismatch,
    returnPathMismatch,
    unicodeAnomalyCount,
    riskyAttachmentScore,
    excessiveCapsOrExcl,
    genericGreeting,
  ];
}

const STOPWORDS = new Set([
  'the', 'and', 'for', 'that', 'this', 'with', 'are', 'you', 'your', 'from', 'have', 'has',
  'was', 'were', 'will', 'would', 'been', 'being', 'about', 'into', 'our', 'can', 'not',
  'all', 'but', 'one', 'out', 'use', 'their', 'they', 'them', 'there', 'here', 'just',
  'more', 'also', 'please', 'dear', 'hi', 'hello', 'thanks', 'thank', 'regards',
]);

export function tokenizeForTfidf(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/https?:\/\/\S+/gi, ' urltoken ')
    .split(/[^\p{L}\p{N}_-]+/u)
    .filter((t) => t.length >= 2 && !STOPWORDS.has(t));
}
