export type PhishingLabel = 'legitimate' | 'phishing' | 'suspicious' | 'inconclusive';
export type AuthorshipLabel = 'likely_ai' | 'likely_human' | 'uncertain';
export type ConfidenceLevel = 'low' | 'medium' | 'high';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type AuthCheckStatus = 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'not_present';
export type SupportedLanguage = 'en' | 'hi' | 'te' | 'mixed' | 'unknown';

export interface EmailAttachmentMeta {
  filename: string;
  safeFilename: string;
  contentType: string;
  sizeBytes: number;
  riskFlags: string[];
  riskLevel: RiskLevel;
}

export interface AnchorMismatch {
  displayText: string;
  href: string;
  displayDomain: string;
  hrefDomain: string;
  reason: string;
}

export interface ParsedEmail {
  inputType: 'eml' | 'text' | 'html';
  sourceFilename: string;
  headers: Record<string, string[]>;
  from: string;
  fromName: string;
  fromEmail: string;
  fromDomain: string;
  to: string;
  cc: string;
  replyTo: string;
  replyToDomain: string;
  returnPath: string;
  returnPathDomain: string;
  subject: string;
  date: string;
  messageId: string;
  contentType: string;
  rawAuthenticationResults: string[];
  receivedHops: string[];
  rawInput?: string;
  rawTextBody: string;
  rawHtmlPresent: boolean;
  cleanTextBody: string;
  normalizedText: string;
  extractedUrls: string[];
  anchorMismatches: AnchorMismatch[];
  attachments: EmailAttachmentMeta[];
  unicodeAnomalies: string[];
  evidenceHash: string;
  hasHeaders: boolean;
}

export interface LanguageDetectionResult {
  language: SupportedLanguage;
  confidence: number;
  scriptBreakdown: {
    latin: number;
    devanagari: number;
    telugu: number;
    other: number;
  };
  displayName: string;
}

export interface UrlScanResult {
  rawUrl: string;
  defangedUrl: string;
  scheme: string;
  hostname: string;
  registeredDomain: string;
  path: string;
  riskScore: number;
  riskLevel: RiskLevel;
  brandImpersonation: string;
  brandSimilarity: number;
  isShortener: boolean;
  isIpAddress: boolean;
  isPunycode: boolean;
  hasHomoglyphs: boolean;
  hasAtCredential: boolean;
  subdomainDepth: number;
  entropy: number;
  signals: string[];
}

export interface AuthAnalysisResult {
  headersPresent: boolean;
  spfStatus: AuthCheckStatus;
  dkimStatus: AuthCheckStatus;
  dmarcStatus: AuthCheckStatus;
  dmarcPolicy: string;
  senderDomain: string;
  replyToDomain: string;
  returnPathDomain: string;
  replyToMismatch: boolean;
  returnPathMismatch: boolean;
  receivedHopCount: number;
  alignmentScore: number;
  riskLevel: RiskLevel;
  anomalies: string[];
  summary: string;
}

export interface StylometricFeatures {
  wordCount: number;
  sentenceCount: number;
  avgSentenceLength: number;
  sentenceLengthStdDev: number;
  burstinessIndex: number;
  typeTokenRatio: number;
  hapaxRatio: number;
  avgWordLength: number;
  discourseMarkerCount: number;
  discourseMarkerDensity: number;
  transitionPhrasesFound: string[];
  exclamationRate: number;
  punctuationSymmetry: number;
  bulletLineRatio: number;
  wordEntropy: number;
  contractionRatio: number;
  repeatBigramRatio: number;
}

export interface AuthorshipResult {
  ai_writing_likelihood: number;
  human_writing_likelihood: number;
  prediction: AuthorshipLabel;
  confidence: ConfidenceLevel;
  stylometry: StylometricFeatures;
  supporting_indicators: string[];
  limitations: string[];
  modelName: string;
}

export interface PsychologicalTactic {
  tactic: 'Urgency' | 'Fear / Threat' | 'Authority Impersonation' | 'Financial / Greed' | 'Scarcity' | 'Credential Request' | 'Secrecy / Isolation';
  severity: RiskLevel;
  evidence: string[];
  description: string;
}

export interface FeatureContribution {
  feature: string;
  label: string;
  value: number;
  contribution: number;
  direction: 'phishing' | 'legitimate';
  category: 'url' | 'auth' | 'content' | 'header' | 'unicode' | 'attachment';
}

export interface TokenHighlight {
  token: string;
  weight: number;
  direction: 'phishing' | 'legitimate';
}

export interface ModelVote {
  modelId: string;
  modelName: string;
  phishingProbability: number;
  prediction: PhishingLabel;
  description: string;
}

export interface GeminiSemanticResult {
  available: boolean;
  model: string;
  phishingAssessment: PhishingLabel;
  phishingProbability: number;
  aiAuthorshipAssessment: AuthorshipLabel;
  aiWritingLikelihood: number;
  summary: string;
  manipulationTactics: string[];
  multilingualNotes: string;
  recommendations: string[];
  limitations: string[];
}

export interface EmailAnalysisResult {
  id?: number;
  createdAt?: string;
  parsed: ParsedEmail;
  language: LanguageDetectionResult;
  phishing: {
    label: PhishingLabel;
    probability: number;
    confidence: ConfidenceLevel;
    modelVotes: ModelVote[];
    primaryModel: string;
    thresholds: {
      phishing: number;
      suspicious: number;
    };
  };
  authorship: AuthorshipResult;
  jointInterpretation: string;
  risk: {
    score: number;
    level: RiskLevel;
    threatCategories: string[];
  };
  urls: UrlScanResult[];
  auth: AuthAnalysisResult;
  tactics: PsychologicalTactic[];
  explainability: {
    featureContributions: FeatureContribution[];
    tokenHighlights: TokenHighlight[];
    methodNote: string;
  };
  recommendations: string[];
  gemini?: GeminiSemanticResult;
  geminiError?: string;
  modelVersions: Record<string, string>;
  analysisDurationMs: number;
  limitations: string[];
}

export interface ConfusionMatrixData {
  truePositive: number;
  falsePositive: number;
  trueNegative: number;
  falseNegative: number;
}

export interface LanguageEvalMetrics {
  language: 'en' | 'hi' | 'te';
  displayName: string;
  sampleCount: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  note?: string;
}

export interface ModelEvaluationReport {
  modelId: string;
  modelName: string;
  architecture: string;
  featureScope: string;
  trainSamples: number;
  testSamples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  rocAuc: number;
  prAuc: number;
  brierScore: number;
  confusionMatrix: ConfusionMatrixData;
  perClass: {
    phishing: { precision: number; recall: number; f1: number; support: number };
    legitimate: { precision: number; recall: number; f1: number; support: number };
  };
  perLanguage: LanguageEvalMetrics[];
  rocCurve: Array<{ fpr: number; tpr: number }>;
  featureImportances: Array<{ feature: string; label: string; importance: number }>;
}

export interface BenchmarkSummary {
  datasetName: string;
  totalSamples: number;
  trainCount: number;
  testCount: number;
  campaignGroupCount: number;
  leakageCheckPassed: boolean;
  quadrantBreakdown: {
    humanPhishing: number;
    aiPhishing: number;
    humanLegitimate: number;
    aiLegitimate: number;
  };
  languageBreakdown: Record<string, number>;
  models: ModelEvaluationReport[];
  authorshipEval: {
    modelName: string;
    accuracy: number;
    precision: number;
    recall: number;
    f1: number;
    testSamples: number;
    confusionMatrix: ConfusionMatrixData;
    note: string;
  };
  evaluatedAt: string;
}

export interface AnalysisHistoryItem {
  id: number;
  sourceFilename: string;
  inputType: string;
  subject: string;
  sender: string;
  senderDomain: string;
  language: string;
  phishingLabel: PhishingLabel;
  phishingScore: number;
  phishingConfidence: ConfidenceLevel;
  aiAuthorshipLabel: AuthorshipLabel;
  aiWritingLikelihood: number;
  humanWritingLikelihood: number;
  aiAuthorshipConfidence: ConfidenceLevel;
  riskLevel: RiskLevel;
  riskScore: number;
  threatCategories: string[];
  usedGemini: boolean;
  bodyPreview: string;
  evidenceHash: string;
  createdAt: string;
}

export interface DashboardSummary {
  totalAnalyses: number;
  phishingCount: number;
  legitimateCount: number;
  suspiciousCount: number;
  inconclusiveCount: number;
  highRiskCount: number;
  aiLikelyCount: number;
  humanLikelyCount: number;
  uncertainAuthorshipCount: number;
  avgRiskScore: number;
  languageDistribution: Array<{ language: string; count: number }>;
  threatCategories: Array<{ category: string; count: number }>;
  authorshipDistribution: Array<{ label: string; count: number }>;
  recentTrend: Array<{
    date: string;
    phishing: number;
    suspicious: number;
    legitimate: number;
    total: number;
  }>;
  recentAnalyses: AnalysisHistoryItem[];
}

export interface UserSettingsData {
  phishingThreshold: number;
  suspiciousThreshold: number;
  enableGeminiByDefault: boolean;
  defaultLanguageFilter: string;
  retainEvidenceText: boolean;
}

export interface ReportRecord {
  id: number;
  analysisId: number | null;
  batchId: number | null;
  title: string;
  reportType: string;
  format: string;
  summary: string;
  createdAt: string;
}

export interface ThreatPattern {
  id: string;
  name: string;
  category: string;
  severity: RiskLevel;
  languages: string[];
  indicators: string[];
  description: string;
  mitigation: string;
}
