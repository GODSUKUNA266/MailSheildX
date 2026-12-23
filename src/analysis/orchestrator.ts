import type {
  ConfidenceLevel,
  EmailAnalysisResult,
  ModelVote,
  PhishingLabel,
  PsychologicalTactic,
  RiskLevel,
} from '../types/analysis.ts';
import { estimateAiAuthorship } from './aiAuthorship.ts';
import { analyzeEmailAuth } from './authAnalyzer.ts';
import { parseEmailInput } from './emailParser.ts';
import { countLexiconHits, detectLanguage, MULTILINGUAL_LEXICONS } from './language.ts';
import { scanSingleUrl } from './urlScanner.ts';
import { extractStructuredFeatureVector, tokenizeForTfidf } from '../ml/features.ts';
import { getTrainedBundle } from '../ml/evaluation.ts';

function detectPsychologicalTactics(text: string): PsychologicalTactic[] {
  const tactics: PsychologicalTactic[] = [];

  const check = (
    tactic: PsychologicalTactic['tactic'],
    terms: string[],
    severity: RiskLevel,
    description: string,
  ) => {
    const hits = countLexiconHits(text, terms);
    if (hits.length > 0) {
      tactics.push({
        tactic,
        severity: hits.length >= 2 && severity === 'medium' ? 'high' : severity,
        evidence: hits.slice(0, 6),
        description,
      });
    }
  };

  check(
    'Urgency',
    MULTILINGUAL_LEXICONS.urgency,
    'medium',
    'Creates artificial time pressure to discourage careful verification.',
  );
  check(
    'Fear / Threat',
    MULTILINGUAL_LEXICONS.threat,
    'high',
    'Warns of account suspension, legal penalty, or service loss to force compliance.',
  );
  check(
    'Credential Request',
    MULTILINGUAL_LEXICONS.credentials,
    'critical',
    'Prompts the recipient to submit passwords, OTP codes, KYC records, or identity details.',
  );
  check(
    'Authority Impersonation',
    MULTILINGUAL_LEXICONS.authority,
    'medium',
    'Invokes trusted roles (IT, HR, executives, tax agencies, banks) to command trust.',
  );
  check(
    'Financial / Greed',
    MULTILINGUAL_LEXICONS.financial,
    'high',
    'Uses payments, refunds, prizes, or wire transfers as monetary leverage.',
  );
  check(
    'Secrecy / Isolation',
    MULTILINGUAL_LEXICONS.secrecy,
    'high',
    'Instructs the recipient not to verify with colleagues or share the request.',
  );

  return tactics;
}

function classifyPhishingLabel(
  probability: number,
  phishingThreshold: number,
  suspiciousThreshold: number,
  hasMinimalContent: boolean,
): { label: PhishingLabel; confidence: ConfidenceLevel } {
  if (hasMinimalContent && probability >= suspiciousThreshold - 0.12 && probability <= phishingThreshold + 0.08) {
    return { label: 'inconclusive', confidence: 'low' };
  }
  if (probability >= phishingThreshold) {
    return {
      label: 'phishing',
      confidence: probability >= 0.8 ? 'high' : 'medium',
    };
  }
  if (probability >= suspiciousThreshold) {
    return {
      label: 'suspicious',
      confidence: Math.abs(probability - phishingThreshold) < 0.08 ? 'low' : 'medium',
    };
  }
  return {
    label: 'legitimate',
    confidence: probability <= 0.18 ? 'high' : 'medium',
  };
}

export function analyzeEmailFull(input: {
  rawContent: string;
  sourceFilename?: string;
  subjectOverride?: string;
  senderOverride?: string;
  phishingThreshold?: number;
  suspiciousThreshold?: number;
}): EmailAnalysisResult {
  const start = performance.now();
  const phishingThreshold = input.phishingThreshold ?? 0.65;
  const suspiciousThreshold = input.suspiciousThreshold ?? 0.4;

  // 1. Parse & preprocess email
  const parsed = parseEmailInput({
    rawContent: input.rawContent,
    sourceFilename: input.sourceFilename,
    subjectOverride: input.subjectOverride,
    senderOverride: input.senderOverride,
  });

  // 2. Language detection
  const language = detectLanguage(`${parsed.subject}\n${parsed.cleanTextBody}`);

  // 3. URL Intelligence
  const urls = parsed.extractedUrls.map((u) => scanSingleUrl(u));

  // 4. Authentication & header alignment
  const auth = analyzeEmailAuth({
    headers: parsed.headers,
    from: parsed.from,
    replyTo: parsed.replyTo,
    returnPath: parsed.returnPath,
    hasHeaders: parsed.hasHeaders,
  });

  // 5. Psychological manipulation tactics
  const fullText = `${parsed.subject}\n${parsed.normalizedText}`;
  const tactics = detectPsychologicalTactics(fullText);

  // 6. Task A: Independent Phishing Classification (4 trained local models)
  const bundle = getTrainedBundle();
  const structured = extractStructuredFeatureVector({ parsed, urls, auth });
  const tokens = tokenizeForTfidf(`${parsed.subject} ${parsed.normalizedText} ${parsed.fromDomain}`);

  const lrProb = bundle.logistic.predictProba(structured, tokens);
  const rfProb = bundle.randomForest.predictProba(structured);
  const gbProb = bundle.gradientBoosting.predictProba(structured);
  const hybridProb = Number((lrProb * 0.45 + rfProb * 0.25 + gbProb * 0.3).toFixed(4));

  const hasMinimalContent = parsed.cleanTextBody.trim().length < 25 && urls.length === 0 && !parsed.hasHeaders;

  const toVoteLabel = (p: number): PhishingLabel =>
    classifyPhishingLabel(p, phishingThreshold, suspiciousThreshold, hasMinimalContent).label;

  const modelVotes: ModelVote[] = [
    {
      modelId: 'logistic-tfidf',
      modelName: 'Logistic Regression (TF-IDF + Features)',
      phishingProbability: lrProb,
      prediction: toVoteLabel(lrProb),
      description: 'L2-regularized linear model over multilingual tokens and 20 structured signals.',
    },
    {
      modelId: 'random-forest',
      modelName: 'Random Forest (28 Trees)',
      phishingProbability: rfProb,
      prediction: toVoteLabel(rfProb),
      description: 'Bagged decision stumps scoring URL, authentication, header, and cue features.',
    },
    {
      modelId: 'gradient-boosting',
      modelName: 'Gradient Boosted Trees',
      phishingProbability: gbProb,
      prediction: toVoteLabel(gbProb),
      description: 'Sequential residual boosting ensemble over 20 structured threat signals.',
    },
    {
      modelId: 'hybrid-ensemble',
      modelName: 'Hybrid Ensemble (A + B + C)',
      phishingProbability: hybridProb,
      prediction: toVoteLabel(hybridProb),
      description: 'Weighted blend combining text TF-IDF with technical URL and auth ensembles.',
    },
  ];

  const { label: phishingLabel, confidence: phishingConfidence } = classifyPhishingLabel(
    hybridProb,
    phishingThreshold,
    suspiciousThreshold,
    hasMinimalContent,
  );

  // 7. Task B: Independent AI Authorship Estimation (strictly decoupled from phishing verdict!)
  const authorship = estimateAiAuthorship(parsed.cleanTextBody, language.language);

  // 8. Joint interpretation explicitly preserving Task A ≠ Task B
  let jointInterpretation = '';
  if (phishingLabel === 'phishing' && authorship.prediction === 'likely_ai') {
    jointInterpretation =
      'AI-Assisted Threat Risk: Stylometric signals suggest synthetic phrasing, AND independent threat classifiers flagged malicious indicators. Treat as a polished threat attempt.';
  } else if (phishingLabel === 'phishing' && authorship.prediction === 'likely_human') {
    jointInterpretation =
      'Human-Authored Threat Risk: Writing style resembles human composition, AND threat classifiers detected malicious indicators. Remember that human-written emails can be equally dangerous.';
  } else if (phishingLabel === 'legitimate' && authorship.prediction === 'likely_ai') {
    jointInterpretation =
      'Likely AI-Generated & Secure: Stylometric patterns resemble AI-assisted drafting, but NO threat indicators were detected. AI-generated prose alone does not imply malicious intent.';
  } else if (phishingLabel === 'legitimate' && authorship.prediction === 'likely_human') {
    jointInterpretation =
      'Likely Human-Written & Secure: Both threat detection and stylometry indicate routine, low-risk human communication.';
  } else {
    const verdictDisplay =
      phishingLabel === 'phishing' ? 'threat' : phishingLabel === 'legitimate' ? 'secure' : phishingLabel;
    jointInterpretation =
      `Threat verdict (${verdictDisplay}) and AI authorship estimation (${authorship.prediction}) are evaluated independently. Review supporting evidence below before taking action.`;
  }

  // 9. Explainable AI (exact linear log-odds contributions + TF-IDF token weights)
  const explained = bundle.logistic.explain(structured, tokens);

  // 10. Threat categories & overall risk
  const threatCategories: string[] = [];
  if (urls.some((u) => Boolean(u.brandImpersonation))) threatCategories.push('Brand Impersonation');
  if (urls.some((u) => u.riskScore >= 0.45)) threatCategories.push('Suspicious URL');
  if (parsed.anchorMismatches.length > 0) threatCategories.push('Link Masking');
  if (auth.spfStatus === 'fail' || auth.dkimStatus === 'fail' || auth.dmarcStatus === 'fail') {
    threatCategories.push('Authentication Failure');
  }
  if (auth.replyToMismatch || auth.returnPathMismatch) threatCategories.push('Sender Spoofing');
  if (tactics.some((t) => t.tactic === 'Credential Request')) threatCategories.push('Credential Harvesting');
  if (tactics.some((t) => t.tactic === 'Financial / Greed')) threatCategories.push('Financial Fraud');
  if (tactics.some((t) => t.tactic === 'Urgency' || t.tactic === 'Fear / Threat')) {
    threatCategories.push('Social Engineering');
  }
  if (parsed.attachments.some((a) => a.riskLevel === 'high')) threatCategories.push('Risky Attachment');
  if (parsed.unicodeAnomalies.length > 0) threatCategories.push('Unicode Homoglyph / Obfuscation');

  const maxUrl = urls.length > 0 ? Math.max(...urls.map((u) => u.riskScore)) : 0;
  const authRisk = auth.headersPresent ? 1 - auth.alignmentScore : 0;
  const riskScore = Number(
    Math.min(100, Math.round((hybridProb * 0.72 + maxUrl * 0.16 + authRisk * 0.12) * 100)),
  );
  const riskLevel: RiskLevel =
    riskScore >= 75 ? 'critical' : riskScore >= 52 ? 'high' : riskScore >= 30 ? 'medium' : 'low';

  // 11. Actionable recommendations
  const recommendations: string[] = [];
  if (phishingLabel === 'phishing' || phishingLabel === 'suspicious') {
    recommendations.push('Do not click any embedded links, reply to the sender, or download attachments.');
    recommendations.push('Verify the request independently using an official phone number or bookmarked website.');
  }
  if (urls.some((u) => u.riskScore >= 0.45)) {
    recommendations.push('Inspect defanged URLs carefully before allow-listing; block lookalike domains at the secure email gateway.');
  }
  if (auth.spfStatus === 'fail' || auth.dmarcStatus === 'fail') {
    recommendations.push('Quarantine the message due to SPF/DMARC authentication failure and inspect the sender mail server IP.');
  }
  if (auth.replyToMismatch) {
    recommendations.push('Confirm the Reply-To address owner before responding, as it routes replies outside the From domain.');
  }
  if (tactics.some((t) => t.tactic === 'Credential Request')) {
    recommendations.push('If credentials or an OTP were already entered, immediately reset passwords and revoke active sessions.');
  }
  if (parsed.attachments.some((a) => a.riskLevel === 'high' || a.riskLevel === 'medium')) {
    recommendations.push('Do not open attachments locally; analyze suspect files only inside an isolated malware sandbox.');
  }
  if (recommendations.length === 0) {
    recommendations.push('No immediate threat indicators found; continue standard verification before approving sensitive requests.');
  }

  const limitations: string[] = [
    'Local ML classifiers are trained on the built-in multilingual benchmark corpus; expand with production telemetry before fully automated blocking.',
    'Static URL inspection does not perform live remote page crawling, DNS lookups, or dynamic sandbox detonation.',
  ];
  if (!parsed.hasHeaders) {
    limitations.push('No raw RFC 5322 headers provided: SPF, DKIM, DMARC, and Reply-To spoofing checks could not be executed.');
  }
  if (language.language === 'hi' || language.language === 'te' || language.language === 'mixed') {
    limitations.push('Non-English / multilingual email detected; consider enabling Gemini deep semantic review for nuanced idiom analysis.');
  }

  const elapsed = Math.max(1, Math.round(performance.now() - start));

  return {
    parsed: {
      ...parsed,
      rawInput: input.rawContent,
    },
    language,
    phishing: {
      label: phishingLabel,
      probability: hybridProb,
      confidence: phishingConfidence,
      modelVotes,
      primaryModel: 'Hybrid Ensemble (A + B + C)',
      thresholds: { phishing: phishingThreshold, suspicious: suspiciousThreshold },
    },
    authorship,
    jointInterpretation,
    risk: {
      score: riskScore,
      level: riskLevel,
      threatCategories,
    },
    urls,
    auth,
    tactics,
    explainability: {
      featureContributions: explained.featureContributions,
      tokenHighlights: explained.tokenHighlights,
      methodNote:
        'Feature contributions show local marginal log-odds impact relative to the training baseline (linear SHAP equivalent). Token weights reflect TF-IDF term contributions from Model A.',
    },
    recommendations,
    modelVersions: {
      'logistic-tfidf': '1.0.0',
      'random-forest': '1.0.0',
      'gradient-boosting': '1.0.0',
      'hybrid-ensemble': '1.0.0',
      'stylometric-authorship': '1.0.0',
    },
    analysisDurationMs: elapsed,
    limitations,
  };
}
