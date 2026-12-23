import type { RiskLevel, UrlScanResult } from '../types/analysis.ts';

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 's.id',
]);

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'zip', 'mov', 'click', 'tk', 'ml', 'ga', 'cf', 'gq',
  'work', 'support', 'review', 'country', 'stream', 'rest', 'cam', 'icu',
  'buzz', 'vip', 'shop', 'live', 'online', 'site', 'monster', 'loan',
]);

const PROTECTED_BRANDS: Array<{ brand: string; domains: string[] }> = [
  { brand: 'Microsoft', domains: ['microsoft.com', 'office.com', 'live.com', 'outlook.com', 'microsoftonline.com'] },
  { brand: 'Google', domains: ['google.com', 'gmail.com', 'youtube.com', 'googleapis.com'] },
  { brand: 'Apple', domains: ['apple.com', 'icloud.com'] },
  { brand: 'PayPal', domains: ['paypal.com'] },
  { brand: 'Amazon', domains: ['amazon.com', 'amazon.in', 'aws.amazon.com'] },
  { brand: 'Meta', domains: ['facebook.com', 'instagram.com', 'whatsapp.com'] },
  { brand: 'Netflix', domains: ['netflix.com'] },
  { brand: 'LinkedIn', domains: ['linkedin.com'] },
  { brand: 'Dropbox', domains: ['dropbox.com'] },
  { brand: 'DocuSign', domains: ['docusign.com', 'docusign.net'] },
  { brand: 'Chase', domains: ['chase.com'] },
  { brand: 'Bank of America', domains: ['bankofamerica.com'] },
  { brand: 'SBI', domains: ['onlinesbi.sbi', 'sbi.co.in'] },
  { brand: 'HDFC Bank', domains: ['hdfcbank.com'] },
  { brand: 'ICICI Bank', domains: ['icicibank.com'] },
  { brand: 'Stripe', domains: ['stripe.com'] },
  { brand: 'GitHub', domains: ['github.com'] },
];

const LURE_PATH_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'account', 'update',
  'password', 'reset', 'unlock', 'confirm', 'wallet', 'kyc', 'banking', 'invoice',
  'payroll', 'auth', 'otp', 'suspended', 'billing',
];

const MULTI_PART_TLDS = new Set(['co.in', 'co.uk', 'org.uk', 'com.au', 'co.jp', 'ac.in', 'gov.in', 'org.in']);

export function getRegisteredDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '').split(':')[0];
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.startsWith('[')) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function defangUrl(rawUrl: string): string {
  return rawUrl
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq: Record<string, number> = {};
  for (const ch of input) {
    freq[ch] = (freq[ch] ?? 0) + 1;
  }
  let entropy = 0;
  const len = input.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeLookalikeChars(s: string): string {
  return s
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's');
}

export function extractUrlsFromText(text: string): string[] {
  const regex = /\b(?:https?:\/\/|www\.)[^\s<>"')\]}]+/gi;
  const matches = text.match(regex) ?? [];
  const seen = new Set<string>();
  const results: string[] = [];
  for (const m of matches) {
    let cleaned = m.replace(/[.,;:!?]+$/, '');
    if (/^www\./i.test(cleaned)) cleaned = `https://${cleaned}`;
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      results.push(cleaned);
    }
  }
  return results;
}

export function scanSingleUrl(rawUrl: string): UrlScanResult {
  const candidate = /^https?:\/\//i.test(rawUrl.trim()) ? rawUrl.trim() : `https://${rawUrl.trim()}`;
  const signals: string[] = [];
  let riskScore = 0;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      rawUrl,
      defangedUrl: defangUrl(rawUrl),
      scheme: 'invalid',
      hostname: rawUrl.slice(0, 80),
      registeredDomain: '',
      path: '',
      riskScore: 0.45,
      riskLevel: 'medium',
      brandImpersonation: '',
      brandSimilarity: 0,
      isShortener: false,
      isIpAddress: false,
      isPunycode: false,
      hasHomoglyphs: false,
      hasAtCredential: false,
      subdomainDepth: 0,
      entropy: shannonEntropy(rawUrl),
      signals: ['Malformed URL syntax that could indicate obfuscation.'],
    };
  }

  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  const registeredDomain = getRegisteredDomain(hostname);
  const path = `${parsed.pathname}${parsed.search}`;
  const tld = hostname.split('.').pop() ?? '';

  if (scheme !== 'https' && scheme !== 'http') {
    riskScore += 0.45;
    signals.push(`Non-standard URL scheme (${scheme}:).`);
  } else if (scheme === 'http') {
    riskScore += 0.12;
    signals.push('Unencrypted HTTP link (missing TLS/HTTPS).');
  }

  const isIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.startsWith('[');
  if (isIpAddress) {
    riskScore += 0.35;
    signals.push('Direct IP address used instead of a registered domain name.');
  }

  const isPunycode = hostname.includes('xn--');
  if (isPunycode) {
    riskScore += 0.32;
    signals.push('Internationalized punycode domain (xn--) — possible IDN homograph attack.');
  }

  const hasNonAsciiHost = /[^\x00-\x7F]/.test(hostname);
  if (hasNonAsciiHost) {
    riskScore += 0.34;
    signals.push('Non-ASCII characters in hostname — potential homoglyph spoofing.');
  }

  const hasAtCredential = rawUrl.includes('@');
  if (hasAtCredential) {
    riskScore += 0.3;
    signals.push('Contains "@" symbol inside URL, which can obscure the true destination host.');
  }

  const isShortener = URL_SHORTENERS.has(registeredDomain);
  if (isShortener) {
    riskScore += 0.22;
    signals.push(`Uses URL shortener (${registeredDomain}), hiding the final destination.`);
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    riskScore += 0.18;
    signals.push(`High-abuse top-level domain (.${tld}) frequently observed in threat campaigns.`);
  }

  const hostParts = hostname.split('.').filter(Boolean);
  const subdomainDepth = isIpAddress ? 0 : Math.max(0, hostParts.length - registeredDomain.split('.').length);
  if (subdomainDepth >= 3) {
    riskScore += 0.18;
    signals.push(`Excessive subdomain depth (${subdomainDepth} levels), common in brand-spoofing paths.`);
  } else if (subdomainDepth === 2 && !isShortener) {
    riskScore += 0.06;
  }

  const pathLower = path.toLowerCase();
  const matchedKeywords = LURE_PATH_KEYWORDS.filter((kw) => pathLower.includes(kw));
  if (matchedKeywords.length >= 2) {
    riskScore += 0.2;
    signals.push(`Multiple sensitive path/query keywords: ${matchedKeywords.slice(0, 4).join(', ')}.`);
  } else if (matchedKeywords.length === 1) {
    riskScore += 0.08;
    signals.push(`Sensitive path keyword detected: "${matchedKeywords[0]}".`);
  }

  if (rawUrl.length > 100) {
    riskScore += 0.1;
    signals.push(`Unusually long URL (${rawUrl.length} characters).`);
  }

  const entropy = shannonEntropy(hostname + parsed.pathname);
  if (entropy > 4.25 && rawUrl.length > 35) {
    riskScore += 0.1;
    signals.push(`High URL character entropy (${entropy}), suggesting generated tokens or obfuscation.`);
  }

  // Brand impersonation & typosquatting
  let brandImpersonation = '';
  let brandSimilarity = 0;
  const hostSld = registeredDomain.split('.')[0] ?? '';
  const normalizedSld = normalizeLookalikeChars(hostSld);
  const fullHostNoTld = hostname.slice(0, Math.max(0, hostname.length - tld.length));
  const normalizedFullHost = normalizeLookalikeChars(fullHostNoTld);
  const hostTokens = normalizedFullHost.split(/[^a-z0-9]+/).filter((tok) => tok.length >= 4);

  for (const entry of PROTECTED_BRANDS) {
    const isLegitBrandDomain = entry.domains.some(
      (d) => registeredDomain === d || hostname.endsWith(`.${d}`),
    );
    if (isLegitBrandDomain) {
      brandImpersonation = '';
      brandSimilarity = 0;
      break;
    }

    const brandToken = entry.brand.toLowerCase().replace(/[^a-z0-9]/g, '');
    const domainToken = entry.domains[0].split('.')[0];

    // Check substring placement in normalized host (catches micros0ft-verify.xyz, paypa1-login.top)
    if (
      normalizedFullHost.includes(domainToken) ||
      (brandToken.length >= 4 && normalizedFullHost.includes(brandToken))
    ) {
      if (domainToken.length >= 3) {
        brandImpersonation = entry.brand;
        brandSimilarity = fullHostNoTld.includes(domainToken) ? 0.94 : 0.9;
        riskScore += 0.36;
        signals.push(`Potential ${entry.brand} impersonation: brand name or lookalike appears on unrelated domain "${registeredDomain}".`);
        break;
      }
    }

    // Check Levenshtein typosquatting across SLD and hyphen-separated host tokens
    const candidates = Array.from(new Set([normalizedSld, ...hostTokens]));
    for (const candidateTok of candidates) {
      if (domainToken.length >= 5 && Math.abs(candidateTok.length - domainToken.length) <= 2) {
        const dist = levenshtein(candidateTok, domainToken);
        const sim = 1 - dist / Math.max(candidateTok.length, domainToken.length);
        if (dist <= 2 && sim >= 0.72) {
          brandImpersonation = entry.brand;
          brandSimilarity = Number(sim.toFixed(2));
          riskScore += 0.34;
          signals.push(`Possible typosquatting of ${entry.brand} ("${candidateTok}" closely resembles "${domainToken}").`);
          break;
        }
      }
    }
    if (brandImpersonation) break;
  }

  // Check executable/archive file lure in URL path
  if (/\.(exe|scr|bat|cmd|js|vbs|iso|img|docm|xlsm|zip|rar)(\?|$)/i.test(parsed.pathname)) {
    riskScore += 0.25;
    signals.push('URL links directly to a potentially hazardous executable or archive file extension.');
  }

  const clamped = Math.min(1, Number(riskScore.toFixed(3)));
  const riskLevel: RiskLevel =
    clamped >= 0.7 ? 'critical' : clamped >= 0.45 ? 'high' : clamped >= 0.22 ? 'medium' : 'low';

  if (signals.length === 0) {
    signals.push('No structural URL anomalies detected by static analysis.');
  }

  return {
    rawUrl: candidate,
    defangedUrl: defangUrl(candidate),
    scheme,
    hostname,
    registeredDomain,
    path: path.slice(0, 120),
    riskScore: clamped,
    riskLevel,
    brandImpersonation,
    brandSimilarity,
    isShortener,
    isIpAddress,
    isPunycode,
    hasHomoglyphs: hasNonAsciiHost || isPunycode,
    hasAtCredential,
    subdomainDepth,
    entropy,
    signals,
  };
}
