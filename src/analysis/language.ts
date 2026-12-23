import type { LanguageDetectionResult, SupportedLanguage } from '../types/analysis.ts';

// Common Cyrillic and Greek lookalikes mapped to ASCII equivalents for confusable checks
const CONFUSABLE_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0455': 's', '\u04BB': 'h',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M',
  '\u041D': 'H', '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
  '\u0425': 'X', '\u03B1': 'a', '\u03B5': 'e', '\u03BF': 'o', '\u03C1': 'p',
  '\u03C7': 'x', '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u039F': 'O',
  '\u03A1': 'P', '\u03A4': 'T',
};

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g;

export function normalizeUnicodeText(raw: string): { normalized: string; anomalies: string[] } {
  const anomalies: string[] = [];

  const zeroWidthMatches = raw.match(ZERO_WIDTH_REGEX);
  if (zeroWidthMatches && zeroWidthMatches.length > 0) {
    anomalies.push(`Detected ${zeroWidthMatches.length} invisible zero-width/bidi Unicode control character(s).`);
  }

  // Check if Latin words contain mixed Cyrillic/Greek homoglyphs
  let homoglyphCount = 0;
  let hasLatin = false;
  let hasConfusable = false;
  for (const ch of raw) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) hasLatin = true;
    if (CONFUSABLE_MAP[ch]) {
      homoglyphCount++;
      hasConfusable = true;
    }
  }
  if (hasLatin && hasConfusable) {
    anomalies.push(`Detected ${homoglyphCount} Cyrillic/Greek homoglyph lookalike character(s) mixed with Latin script.`);
  }

  const nfkc = raw.normalize('NFKC').replace(ZERO_WIDTH_REGEX, '');
  let folded = '';
  for (const ch of nfkc) {
    folded += CONFUSABLE_MAP[ch] ?? ch;
  }

  return {
    normalized: folded.replace(/\r\n/g, '\n').replace(/\t/g, ' ').replace(/[ ]{2,}/g, ' ').trim(),
    anomalies,
  };
}

export function detectLanguage(text: string): LanguageDetectionResult {
  let latin = 0;
  let devanagari = 0;
  let telugu = 0;
  let other = 0;

  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if ((code >= 0x0041 && code <= 0x005a) || (code >= 0x0061 && code <= 0x007a)) {
      latin++;
    } else if (code >= 0x0900 && code <= 0x097f) {
      devanagari++;
    } else if (code >= 0x0c00 && code <= 0x0c7f) {
      telugu++;
    } else if (/\p{L}/u.test(ch)) {
      other++;
    }
  }

  const total = latin + devanagari + telugu + other;
  if (total === 0) {
    return {
      language: 'unknown',
      confidence: 0,
      scriptBreakdown: { latin: 0, devanagari: 0, telugu: 0, other: 0 },
      displayName: 'Unknown',
    };
  }

  const breakdown = {
    latin: Number((latin / total).toFixed(3)),
    devanagari: Number((devanagari / total).toFixed(3)),
    telugu: Number((telugu / total).toFixed(3)),
    other: Number((other / total).toFixed(3)),
  };

  // Detect romanized Hindi/Telugu hint keywords only if script is heavily Latin
  const lower = text.toLowerCase();
  const romanHindiHits = /\b(aapka|khata|turant|satyapan|kripya|band|karen|paisa|bhejen|otp)\b/g;
  const romanTeluguHits = /\b(mee|khata|ventane|dhruveekarana|dayachesi|apaveyabaduthundi|cheyandi)\b/g;

  if (breakdown.telugu >= 0.25 && breakdown.devanagari < 0.15) {
    return {
      language: breakdown.latin >= 0.35 ? 'mixed' : 'te',
      confidence: Math.min(0.99, Math.max(0.65, breakdown.telugu + 0.25)),
      scriptBreakdown: breakdown,
      displayName: breakdown.latin >= 0.35 ? 'Mixed (Telugu / English)' : 'Telugu',
    };
  }

  if (breakdown.devanagari >= 0.25 && breakdown.telugu < 0.15) {
    return {
      language: breakdown.latin >= 0.35 ? 'mixed' : 'hi',
      confidence: Math.min(0.99, Math.max(0.65, breakdown.devanagari + 0.25)),
      scriptBreakdown: breakdown,
      displayName: breakdown.latin >= 0.35 ? 'Mixed (Hindi / English)' : 'Hindi',
    };
  }

  if (breakdown.devanagari >= 0.15 && breakdown.telugu >= 0.15) {
    return {
      language: 'mixed',
      confidence: 0.72,
      scriptBreakdown: breakdown,
      displayName: 'Mixed (Hindi / Telugu)',
    };
  }

  if (breakdown.latin >= 0.65) {
    const hiMatches = lower.match(romanHindiHits)?.length ?? 0;
    const teMatches = lower.match(romanTeluguHits)?.length ?? 0;
    if (teMatches >= 2) {
      return {
        language: 'te',
        confidence: Math.min(0.82, 0.55 + teMatches * 0.08),
        scriptBreakdown: breakdown,
        displayName: 'Telugu (Romanized)',
      };
    }
    if (hiMatches >= 2) {
      return {
        language: 'hi',
        confidence: Math.min(0.82, 0.55 + hiMatches * 0.08),
        scriptBreakdown: breakdown,
        displayName: 'Hindi (Romanized)',
      };
    }
    return {
      language: 'en',
      confidence: Math.min(0.99, 0.6 + breakdown.latin * 0.38),
      scriptBreakdown: breakdown,
      displayName: 'English',
    };
  }

  const lang: SupportedLanguage = breakdown.latin > 0.2 ? 'mixed' : 'unknown';
  return {
    language: lang,
    confidence: 0.45,
    scriptBreakdown: breakdown,
    displayName: lang === 'mixed' ? 'Mixed Script' : 'Other / Unknown',
  };
}

export const MULTILINGUAL_LEXICONS = {
  urgency: [
    'urgent', 'immediately', 'within 24 hours', 'within 48 hours', 'act now', 'final notice',
    'last chance', 'expires today', 'right away', 'time sensitive', 'asap', 'deadline',
    'तुरंत', 'अभी', '24 घंटे', 'अंतिम चेतावनी', 'आज ही', 'शीघ्र', 'जल्द',
    'వెంటనే', '24 గంటల్లో', 'చివరి హెచ్చరిక', 'ఈరోజే', 'తక్షణమే', 'ventane', 'turant',
  ],
  threat: [
    'suspended', 'deactivated', 'locked', 'terminated', 'blocked', 'restricted',
    'legal action', 'penalty', 'unauthorized access', 'compromised', 'frozen', 'closed permanently',
    'निलंबित', 'बंद', 'ब्लॉक', 'अवरुद्ध', 'कानूनी कार्रवाई', 'फ्रीज', 'प्रतिबंधित',
    'సస్పెండ్', 'నిలిపివేయబడింది', 'బ్లాక్', 'లాక్', 'చట్టపరమైన చర్య', 'రద్దు',
  ],
  credentials: [
    'verify your account', 'confirm your identity', 'update your password', 'reset your password',
    'sign in immediately', 'validate your account', 'enter your otp', 'one-time password',
    'security code', 'login credentials', 'kyc update', 're-verify', 'ssn', 'cvv', 'pin',
    'पासवर्ड', 'सत्यापित', 'सत्यापन', 'ओटीपी', 'केवाईसी', 'लॉगिन', 'खाता अपडेट',
    'పాస్‌వర్డ్', 'ధృవీకరించండి', 'ధృవీకరణ', 'ఓటీపీ', 'కేవైసీ', 'లాగిన్', 'ఖాతా',
  ],
  financial: [
    'wire transfer', 'gift card', 'bitcoin', 'crypto', 'bank account', 'refund', 'invoice attached',
    'overdue payment', 'claim your prize', 'lottery', 'inheritance', 'tax refund', 'unclaimed funds',
    'बैंक खाता', 'रिफंड', 'लॉटरी', 'इनाम', 'भुगतान', 'रुपये', 'ट्रांसफर',
    'బ్యాంకు ఖాతా', 'రిఫండ్', 'లాటరీ', 'బహుమతి', 'చెల్లింపు', 'బదిలీ', 'రూపాయలు',
  ],
  authority: [
    'it helpdesk', 'it department', 'security team', 'compliance department', 'ceo', 'cfo',
    'hr department', 'payroll', 'internal revenue', 'irs', 'reserve bank', 'rbi', 'income tax',
    'bank security', 'administrator', 'official notice',
    'आरबीआई', 'आयकर विभाग', 'बैंक प्रबंधक', 'सुरक्षा टीम', 'आधिकारिक सूचना',
    'ఆర్బీఐ', 'ఆదాయపు పన్ను', 'బ్యాంక్ భద్రతా విభాగం', 'అధికారిక నోటీసు',
  ],
  secrecy: [
    'keep this confidential', 'do not share', 'do not tell anyone', 'strictly private',
    'bypass', 'between us', 'confidential request', 'discreetly',
    'किसी को न बताएं', 'गोपनीय', 'ఎవరికీ చెప్పకండి', 'గోప్యంగా',
  ],
};

export function countLexiconHits(text: string, terms: string[]): string[] {
  const lower = text.toLowerCase();
  const hits: string[] = [];
  for (const term of terms) {
    if (lower.includes(term.toLowerCase())) {
      hits.push(term);
    }
  }
  return hits;
}
