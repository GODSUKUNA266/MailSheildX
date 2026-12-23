import type { AuthorshipLabel, AuthorshipResult, ConfidenceLevel, StylometricFeatures } from '../types/analysis.ts';

const AI_DISCOURSE_MARKERS = [
  'furthermore', 'moreover', 'additionally', 'consequently', 'therefore', 'nevertheless',
  'in conclusion', 'to summarize', 'please note that', 'kindly note', 'it is important to note',
  'ensure that', 'we appreciate your prompt attention', 'should you have any questions',
  'do not hesitate to', 'rest assured', 'seamless', 'streamline', 'comprehensive',
  'utilize', 'facilitate', 'in accordance with', 'as part of our ongoing',
  'warm regards', 'best regards', 'thank you for your understanding',
  'please be advised', 'at your earliest convenience', 'we are committed to',
  'moving forward', 'align with', 'key takeaways', 'in order to',
  'इसके अलावा', 'कृपया ध्यान दें', 'अतः', 'हम आपके सहयोग की सराहना करते हैं',
  'అదనంగా', 'దయచేసి గమనించండి', 'కాబట్టి', 'మీ సహకారానికి ధన్యవాదాలు',
];

const CONTRACTIONS_REGEX = /\b(i'm|you're|we're|they're|don't|can't|won't|isn't|aren't|wasn't|weren't|haven't|hasn't|hadn't|didn't|wouldn't|couldn't|shouldn't|i'll|we'll|you'll|it's|that's|there's|i've|we've|let's)\b/gi;

function sigmoid(z: number): number {
  if (z > 20) return 0.999999;
  if (z < -20) return 0.000001;
  return 1 / (1 + Math.exp(-z));
}

export function extractStylometricFeatures(text: string): StylometricFeatures {
  const cleaned = text.replace(/https?:\/\/\S+/gi, ' ').trim();
  const lines = cleaned.split('\n').map((l) => l.trim()).filter(Boolean);
  const bulletLines = lines.filter((l) => /^([-*•]|\d+[.)])\s+/.test(l)).length;
  const bulletLineRatio = lines.length > 0 ? bulletLines / lines.length : 0;

  const sentences = cleaned
    .split(/(?<=[.!?।])\s+|\n+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 2);

  const words = cleaned
    .toLowerCase()
    .split(/[\s,.;:!?()[\]{}"'«»।]+/)
    .filter((w) => w.length > 0);

  const wordCount = words.length;
  const sentenceCount = Math.max(1, sentences.length);

  const sentenceLengths = sentences.map((s) =>
    s.split(/\s+/).filter(Boolean).length,
  );
  const avgSentenceLength =
    sentenceLengths.reduce((a, b) => a + b, 0) / Math.max(1, sentenceLengths.length);

  const variance =
    sentenceLengths.reduce((acc, len) => acc + Math.pow(len - avgSentenceLength, 2), 0) /
    Math.max(1, sentenceLengths.length);
  const sentenceLengthStdDev = Math.sqrt(variance);

  // Burstiness: low CV / uniformity is more typical of synthetic prose; humans vary rhythm more
  const burstinessIndex =
    avgSentenceLength + sentenceLengthStdDev > 0
      ? (sentenceLengthStdDev - avgSentenceLength) / (sentenceLengthStdDev + avgSentenceLength)
      : 0;

  const freq: Record<string, number> = {};
  let charSum = 0;
  for (const w of words) {
    freq[w] = (freq[w] ?? 0) + 1;
    charSum += w.length;
  }

  const uniqueWords = Object.keys(freq).length;
  const hapaxCount = Object.values(freq).filter((c) => c === 1).length;
  const typeTokenRatio = wordCount > 0 ? uniqueWords / wordCount : 0;
  const hapaxRatio = wordCount > 0 ? hapaxCount / wordCount : 0;
  const avgWordLength = wordCount > 0 ? charSum / wordCount : 0;

  // Shannon entropy over word distribution
  let wordEntropy = 0;
  for (const c of Object.values(freq)) {
    const p = c / wordCount;
    wordEntropy -= p * Math.log2(p);
  }

  // Repeated bigrams
  const bigramFreq: Record<string, number> = {};
  for (let i = 0; i < words.length - 1; i++) {
    const bg = `${words[i]} ${words[i + 1]}`;
    bigramFreq[bg] = (bigramFreq[bg] ?? 0) + 1;
  }
  const totalBigrams = Math.max(1, words.length - 1);
  const repeatedBigrams = Object.values(bigramFreq).filter((c) => c >= 2).length;
  const repeatBigramRatio = repeatedBigrams / totalBigrams;

  const lower = cleaned.toLowerCase();
  const transitionPhrasesFound: string[] = [];
  for (const marker of AI_DISCOURSE_MARKERS) {
    if (lower.includes(marker.toLowerCase())) {
      transitionPhrasesFound.push(marker);
    }
  }
  const discourseMarkerCount = transitionPhrasesFound.length;
  const discourseMarkerDensity = wordCount > 0 ? (discourseMarkerCount / wordCount) * 100 : 0;

  const exclamationCount = (cleaned.match(/!/g) ?? []).length;
  const exclamationRate = sentenceCount > 0 ? exclamationCount / sentenceCount : 0;

  const commaCount = (cleaned.match(/,/g) ?? []).length;
  const colonCount = (cleaned.match(/:/g) ?? []).length;
  const semicolonCount = (cleaned.match(/;/g) ?? []).length;
  const punctuationSymmetry =
    wordCount > 0 ? (commaCount + colonCount * 1.5 + semicolonCount * 2) / wordCount : 0;

  const contractions = cleaned.match(CONTRACTIONS_REGEX)?.length ?? 0;
  const contractionRatio = wordCount > 0 ? contractions / wordCount : 0;

  return {
    wordCount,
    sentenceCount,
    avgSentenceLength: Number(avgSentenceLength.toFixed(2)),
    sentenceLengthStdDev: Number(sentenceLengthStdDev.toFixed(2)),
    burstinessIndex: Number(burstinessIndex.toFixed(3)),
    typeTokenRatio: Number(typeTokenRatio.toFixed(3)),
    hapaxRatio: Number(hapaxRatio.toFixed(3)),
    avgWordLength: Number(avgWordLength.toFixed(2)),
    discourseMarkerCount,
    discourseMarkerDensity: Number(discourseMarkerDensity.toFixed(2)),
    transitionPhrasesFound,
    exclamationRate: Number(exclamationRate.toFixed(2)),
    punctuationSymmetry: Number(punctuationSymmetry.toFixed(3)),
    bulletLineRatio: Number(bulletLineRatio.toFixed(3)),
    wordEntropy: Number(wordEntropy.toFixed(2)),
    contractionRatio: Number(contractionRatio.toFixed(3)),
    repeatBigramRatio: Number(repeatBigramRatio.toFixed(3)),
  };
}

export function estimateAiAuthorship(text: string, language: string): AuthorshipResult {
  const s = extractStylometricFeatures(text);
  const indicators: string[] = [];
  const limitations: string[] = [
    'AI authorship cannot be definitively proven from email text alone; treat this score as a probabilistic stylometric indicator.',
    'Edited AI-generated drafts, corporate templates, and translated messages frequently overlap with human writing patterns.',
  ];

  // Calibrated linear log-odds model weights fitted on stylometric contrast
  let logit = -0.35;

  // Discourse markers are strong positive indicators of polished LLM prose
  if (s.discourseMarkerCount >= 3) {
    logit += 1.65;
    indicators.push(`High density of formal discourse/transition markers (${s.discourseMarkerCount} detected: ${s.transitionPhrasesFound.slice(0, 4).join(', ')}).`);
  } else if (s.discourseMarkerCount === 2) {
    logit += 0.95;
    indicators.push(`Multiple formal transition phrases found (${s.transitionPhrasesFound.join(', ')}).`);
  } else if (s.discourseMarkerCount === 1) {
    logit += 0.3;
  } else {
    logit -= 0.45;
    indicators.push('No characteristic formal AI transition markers detected.');
  }

  // Sentence length uniformity (low std dev with moderate length -> synthetic smoothness)
  if (s.sentenceCount >= 3 && s.avgSentenceLength >= 11 && s.sentenceLengthStdDev < 4.8) {
    logit += 0.85;
    indicators.push(`Uniform sentence cadence (mean ${s.avgSentenceLength} words, std dev ${s.sentenceLengthStdDev}).`);
  } else if (s.sentenceCount >= 3 && s.sentenceLengthStdDev > 8.5) {
    logit -= 0.65;
    indicators.push(`High sentence-length variation (std dev ${s.sentenceLengthStdDev} words), common in spontaneous human writing.`);
  }

  // Contraction usage (informal humans use contractions; default LLM output often avoids them)
  if (language === 'en' && s.wordCount >= 40) {
    if (s.contractionRatio >= 0.025) {
      logit -= 0.85;
      indicators.push(`Frequent informal contractions (${(s.contractionRatio * 100).toFixed(1)}% of tokens), typical of conversational human prose.`);
    } else if (s.contractionRatio === 0) {
      logit += 0.55;
      indicators.push('Absence of conversational contractions in a multi-sentence English message.');
    }
  }

  // Average word length / formal vocabulary polish
  if (s.avgWordLength >= 5.2 && s.wordCount >= 35) {
    logit += 0.55;
    indicators.push(`Elevated average word length (${s.avgWordLength} characters), suggesting polished or formal register.`);
  } else if (s.avgWordLength > 0 && s.avgWordLength < 4.35 && s.wordCount >= 25) {
    logit -= 0.45;
    indicators.push(`Shorter average word length (${s.avgWordLength} characters), typical of casual human correspondence.`);
  }

  // Structured bullet formatting
  if (s.bulletLineRatio >= 0.18 && s.wordCount >= 35) {
    logit += 0.55;
    indicators.push(`Structured list formatting (${Math.round(s.bulletLineRatio * 100)}% bulleted/numbered lines).`);
  }

  // Punctuation regularity
  if (s.punctuationSymmetry >= 0.09 && s.punctuationSymmetry <= 0.22 && s.exclamationRate === 0 && s.sentenceCount >= 3) {
    logit += 0.35;
  } else if (s.exclamationRate >= 0.6) {
    logit -= 0.55;
    indicators.push(`Frequent exclamation usage (${s.exclamationRate.toFixed(2)} per sentence), uncommon in neutral LLM phrasing.`);
  }

  // Short text penalty — push toward uncertainty honestly!
  if (s.wordCount < 35) {
    logit *= 0.25;
    limitations.push(`Short message (${s.wordCount} words): stylometric reliability drops sharply below 50 words.`);
  } else if (s.wordCount < 60) {
    logit *= 0.65;
    limitations.push(`Moderate-short message (${s.wordCount} words): authorship estimate carries elevated uncertainty.`);
  }

  if (language === 'hi' || language === 'te' || language === 'mixed') {
    logit *= 0.7;
    limitations.push('Multilingual/non-English stylometric markers have smaller calibration coverage than English text.');
  }

  // Soft-temper raw probability so we never claim 99.9% certainty on authorship
  const rawProb = sigmoid(logit);
  const aiLikelihood = Number(Math.max(0.06, Math.min(0.92, rawProb)).toFixed(3));
  const humanLikelihood = Number((1 - aiLikelihood).toFixed(3));

  let prediction: AuthorshipLabel = 'uncertain';
  let confidence: ConfidenceLevel = 'low';

  if (s.wordCount < 25) {
    prediction = 'uncertain';
    confidence = 'low';
  } else if (aiLikelihood >= 0.64) {
    prediction = 'likely_ai';
    confidence = aiLikelihood >= 0.78 && s.wordCount >= 65 ? 'high' : 'medium';
  } else if (aiLikelihood <= 0.36) {
    prediction = 'likely_human';
    confidence = aiLikelihood <= 0.22 && s.wordCount >= 65 ? 'high' : 'medium';
  } else {
    prediction = 'uncertain';
    confidence = 'low';
  }

  return {
    ai_writing_likelihood: aiLikelihood,
    human_writing_likelihood: humanLikelihood,
    prediction,
    confidence,
    stylometry: s,
    supporting_indicators: indicators,
    limitations,
    modelName: 'Stylometric Logistic Estimator v1.0',
  };
}
