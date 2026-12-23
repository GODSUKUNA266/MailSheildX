import type {
  BenchmarkSummary,
  ConfusionMatrixData,
  LanguageEvalMetrics,
  ModelEvaluationReport,
} from '../types/analysis.ts';
import { estimateAiAuthorship } from '../analysis/aiAuthorship.ts';
import { analyzeEmailAuth } from '../analysis/authAnalyzer.ts';
import { parseEmailInput } from '../analysis/emailParser.ts';
import { detectLanguage } from '../analysis/language.ts';
import { scanSingleUrl } from '../analysis/urlScanner.ts';
import { LABELED_CORPUS, splitDatasetByCampaignGroup } from './dataset.ts';
import {
  extractStructuredFeatureVector,
  STRUCTURED_FEATURE_SPECS,
  tokenizeForTfidf,
} from './features.ts';
import {
  trainGradientBoosting,
  trainLogisticRegression,
  trainRandomForest,
  type PreparedExample,
  type TrainedLogisticModel,
  type TrainedTreeEnsemble,
} from './models.ts';

interface MetricsResult {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  rocAuc: number;
  prAuc: number;
  brierScore: number;
  confusionMatrix: ConfusionMatrixData;
  rocCurve: Array<{ fpr: number; tpr: number }>;
  perClass: {
    phishing: { precision: number; recall: number; f1: number; support: number };
    legitimate: { precision: number; recall: number; f1: number; support: number };
  };
}

function safeDiv(num: number, den: number): number {
  return den === 0 ? 0 : num / den;
}

function computeBinaryMetrics(labels: Array<0 | 1>, probs: number[], threshold = 0.5): MetricsResult {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let brierSum = 0;

  for (let i = 0; i < labels.length; i++) {
    const y = labels[i];
    const p = probs[i];
    const pred = p >= threshold ? 1 : 0;
    if (y === 1 && pred === 1) tp++;
    else if (y === 0 && pred === 1) fp++;
    else if (y === 0 && pred === 0) tn++;
    else fn++;
    brierSum += Math.pow(p - y, 2);
  }

  const accuracy = safeDiv(tp + tn, labels.length);
  const precision = safeDiv(tp, tp + fp);
  const recall = safeDiv(tp, tp + fn);
  const f1 = safeDiv(2 * precision * recall, precision + recall);

  const legitPrec = safeDiv(tn, tn + fn);
  const legitRec = safeDiv(tn, tn + fp);
  const legitF1 = safeDiv(2 * legitPrec * legitRec, legitPrec + legitRec);

  const brierScore = safeDiv(brierSum, labels.length);

  // ROC Curve & AUC via trapezoidal rule
  const thresholds = Array.from({ length: 21 }, (_, i) => i / 20).reverse();
  const rocCurve = thresholds.map((th) => {
    let ttp = 0;
    let tfp = 0;
    let tfn = 0;
    let ttn = 0;
    for (let i = 0; i < labels.length; i++) {
      const pred = probs[i] >= th ? 1 : 0;
      if (labels[i] === 1 && pred === 1) ttp++;
      else if (labels[i] === 0 && pred === 1) tfp++;
      else if (labels[i] === 0 && pred === 0) ttn++;
      else tfn++;
    }
    return {
      fpr: Number(safeDiv(tfp, tfp + ttn).toFixed(3)),
      tpr: Number(safeDiv(ttp, ttp + tfn).toFixed(3)),
    };
  });

  // Deduplicate ROC points by keeping the highest TPR at each distinct FPR
  const rocByFpr = new Map<number, number>();
  for (const pt of rocCurve) {
    const prev = rocByFpr.get(pt.fpr);
    if (prev === undefined || pt.tpr > prev) rocByFpr.set(pt.fpr, pt.tpr);
  }
  const sortedRoc = Array.from(rocByFpr.entries())
    .map(([fpr, tpr]) => ({ fpr, tpr }))
    .sort((a, b) => a.fpr - b.fpr || a.tpr - b.tpr);
  if (sortedRoc.length === 0 || sortedRoc[0].fpr !== 0 || sortedRoc[0].tpr !== 0) {
    sortedRoc.unshift({ fpr: 0, tpr: 0 });
  }
  const lastRoc = sortedRoc[sortedRoc.length - 1];
  if (!lastRoc || lastRoc.fpr !== 1 || lastRoc.tpr !== 1) {
    sortedRoc.push({ fpr: 1, tpr: 1 });
  }
  let rocAuc = 0;
  for (let i = 1; i < sortedRoc.length; i++) {
    rocAuc += (sortedRoc[i].fpr - sortedRoc[i - 1].fpr) * ((sortedRoc[i].tpr + sortedRoc[i - 1].tpr) / 2);
  }

  // PR-AUC
  const prPoints = thresholds
    .map((th) => {
      let ttp = 0;
      let tfp = 0;
      let tfn = 0;
      for (let i = 0; i < labels.length; i++) {
        const pred = probs[i] >= th ? 1 : 0;
        if (labels[i] === 1 && pred === 1) ttp++;
        else if (labels[i] === 0 && pred === 1) tfp++;
        else if (labels[i] === 1 && pred === 0) tfn++;
      }
      return {
        rec: safeDiv(ttp, ttp + tfn),
        prec: ttp + tfp === 0 ? 1 : safeDiv(ttp, ttp + tfp),
      };
    })
    .sort((a, b) => a.rec - b.rec);

  let prAuc = 0;
  for (let i = 1; i < prPoints.length; i++) {
    prAuc += (prPoints[i].rec - prPoints[i - 1].rec) * ((prPoints[i].prec + prPoints[i - 1].prec) / 2);
  }

  return {
    accuracy: Number(accuracy.toFixed(3)),
    precision: Number(precision.toFixed(3)),
    recall: Number(recall.toFixed(3)),
    f1: Number(f1.toFixed(3)),
    rocAuc: Number(Math.max(0, Math.min(1, rocAuc)).toFixed(3)),
    prAuc: Number(Math.max(0, Math.min(1, prAuc)).toFixed(3)),
    brierScore: Number(brierScore.toFixed(4)),
    confusionMatrix: { truePositive: tp, falsePositive: fp, trueNegative: tn, falseNegative: fn },
    rocCurve: sortedRoc,
    perClass: {
      phishing: {
        precision: Number(precision.toFixed(3)),
        recall: Number(recall.toFixed(3)),
        f1: Number(f1.toFixed(3)),
        support: tp + fn,
      },
      legitimate: {
        precision: Number(legitPrec.toFixed(3)),
        recall: Number(legitRec.toFixed(3)),
        f1: Number(legitF1.toFixed(3)),
        support: tn + fp,
      },
    },
  };
}

export interface TrainedRuntimeBundle {
  logistic: TrainedLogisticModel;
  randomForest: TrainedTreeEnsemble;
  gradientBoosting: TrainedTreeEnsemble;
  benchmark: BenchmarkSummary;
}

let cachedBundle: TrainedRuntimeBundle | null = null;

function prepareSample(rawEmail: string, label: 0 | 1, language: string): PreparedExample {
  const parsed = parseEmailInput({ rawContent: rawEmail });
  const urls = parsed.extractedUrls.map((u) => scanSingleUrl(u));
  const auth = analyzeEmailAuth({
    headers: parsed.headers,
    from: parsed.from,
    replyTo: parsed.replyTo,
    returnPath: parsed.returnPath,
    hasHeaders: parsed.hasHeaders,
  });
  const structured = extractStructuredFeatureVector({ parsed, urls, auth });
  const tokens = tokenizeForTfidf(`${parsed.subject} ${parsed.normalizedText} ${parsed.fromDomain}`);
  return { structured, tokens, label, language };
}

export function getTrainedBundle(): TrainedRuntimeBundle {
  if (cachedBundle) return cachedBundle;

  const { train, test, leakageCheckPassed } = splitDatasetByCampaignGroup(LABELED_CORPUS);
  const trainPrepared = train.map((s) => prepareSample(s.rawEmail, s.label, s.language));
  const testPrepared = test.map((s) => prepareSample(s.rawEmail, s.label, s.language));

  const logistic = trainLogisticRegression(trainPrepared);
  const randomForest = trainRandomForest(trainPrepared, 28);
  const gradientBoosting = trainGradientBoosting(trainPrepared, 22);

  const testLabels = testPrepared.map((e) => e.label);

  const evaluateLangSlices = (probs: number[]): LanguageEvalMetrics[] => {
    const langs: Array<{ code: 'en' | 'hi' | 'te'; name: string }> = [
      { code: 'en', name: 'English' },
      { code: 'hi', name: 'Hindi' },
      { code: 'te', name: 'Telugu' },
    ];
    return langs.map(({ code, name }) => {
      const idxs = testPrepared
        .map((e, i) => (e.language === code ? i : -1))
        .filter((i) => i >= 0);
      if (idxs.length === 0) {
        return {
          language: code,
          displayName: name,
          sampleCount: 0,
          accuracy: 0,
          precision: 0,
          recall: 0,
          f1: 0,
          note: 'No samples of this language in the held-out split.',
        };
      }
      const m = computeBinaryMetrics(
        idxs.map((i) => testLabels[i]),
        idxs.map((i) => probs[i]),
      );
      return {
        language: code,
        displayName: name,
        sampleCount: idxs.length,
        accuracy: m.accuracy,
        precision: m.precision,
        recall: m.recall,
        f1: m.f1,
        note: idxs.length < 5 ? 'Small held-out sample size; treat metrics as preliminary.' : undefined,
      };
    });
  };

  const logProbs = testPrepared.map((e) => logistic.predictProba(e.structured, e.tokens));
  const rfProbs = testPrepared.map((e) => randomForest.predictProba(e.structured));
  const gbProbs = testPrepared.map((e) => gradientBoosting.predictProba(e.structured));
  const hybridProbs = testPrepared.map((_, i) =>
    Number((logProbs[i] * 0.45 + rfProbs[i] * 0.25 + gbProbs[i] * 0.3).toFixed(4)),
  );

  const buildReport = (
    modelId: string,
    modelName: string,
    architecture: string,
    featureScope: string,
    probs: number[],
    featureImportances: Array<{ feature: string; label: string; importance: number }>,
  ): ModelEvaluationReport => {
    const m = computeBinaryMetrics(testLabels, probs);
    return {
      modelId,
      modelName,
      architecture,
      featureScope,
      trainSamples: trainPrepared.length,
      testSamples: testPrepared.length,
      ...m,
      perLanguage: evaluateLangSlices(probs),
      featureImportances,
    };
  };

  const lrAbsWeights = logistic.structWeights.map((w) => Math.abs(w));
  const lrSum = lrAbsWeights.reduce((a, b) => a + b, 0) || 1;
  const lrNormMap = new Map<string, number>();
  STRUCTURED_FEATURE_SPECS.forEach((spec, idx) => {
    lrNormMap.set(spec.key, lrAbsWeights[idx] / lrSum);
  });

  const rfNormMap = new Map<string, number>();
  for (const f of randomForest.featureImportances) rfNormMap.set(f.feature, f.importance);

  const gbNormMap = new Map<string, number>();
  for (const f of gradientBoosting.featureImportances) gbNormMap.set(f.feature, f.importance);

  const logImportances = STRUCTURED_FEATURE_SPECS.map((spec, idx) => ({
    feature: spec.key,
    label: spec.label,
    importance: Number((lrAbsWeights[idx] / lrSum).toFixed(4)),
  }))
    .sort((a, b) => b.importance - a.importance)
    .slice(0, 8);

  const hybridImportances = STRUCTURED_FEATURE_SPECS.map((spec) => {
    const score =
      (lrNormMap.get(spec.key) ?? 0) * 0.45 +
      (rfNormMap.get(spec.key) ?? 0) * 0.25 +
      (gbNormMap.get(spec.key) ?? 0) * 0.3;
    return {
      feature: spec.key,
      label: spec.label,
      importance: Number(score.toFixed(4)),
    };
  })
    .sort((a, b) => b.importance - a.importance)
    .slice(0, 8);

  const models: ModelEvaluationReport[] = [
    buildReport(
      'logistic-tfidf',
      'Model A: Logistic Regression (TF-IDF + Features)',
      'L2-regularized gradient-descent linear classifier',
      'Multilingual TF-IDF n-grams + 20 technical features',
      logProbs,
      logImportances,
    ),
    buildReport(
      'random-forest',
      'Model B: Random Forest (28 Trees)',
      'Bagged decision stump ensemble with feature subsampling',
      '20 structured URL, auth, header & linguistic features',
      rfProbs,
      randomForest.featureImportances.slice(0, 8),
    ),
    buildReport(
      'gradient-boosting',
      'Model C: Gradient Boosted Trees (XGBoost-style)',
      'Sequential residual boosting (24 rounds, lr=0.24, colsample=0.55)',
      '20 structured URL, auth, header & linguistic features',
      gbProbs,
      gradientBoosting.featureImportances.slice(0, 8),
    ),
    buildReport(
      'hybrid-ensemble',
      'Model D: Hybrid Ensemble (A + B + C)',
      'Weighted blend (0.45 LR + 0.25 RF + 0.30 GBT)',
      'Combined text TF-IDF & technical threat features',
      hybridProbs,
      hybridImportances,
    ),
  ];

  // Independent authorship evaluation across corpus test split
  let aTp = 0;
  let aFp = 0;
  let aTn = 0;
  let aFn = 0;
  for (const s of test) {
    const parsed = parseEmailInput({ rawContent: s.rawEmail });
    const lang = detectLanguage(parsed.normalizedText);
    const est = estimateAiAuthorship(parsed.cleanTextBody, lang.language);
    const predAi = est.prediction === 'likely_ai' ? 1 : 0;
    if (s.isAiGenerated === 1 && predAi === 1) aTp++;
    else if (s.isAiGenerated === 0 && predAi === 1) aFp++;
    else if (s.isAiGenerated === 0 && predAi === 0) aTn++;
    else aFn++;
  }
  const aAcc = safeDiv(aTp + aTn, test.length);
  const aPrec = safeDiv(aTp, aTp + aFp);
  const aRec = safeDiv(aTp, aTp + aFn);
  const aF1 = safeDiv(2 * aPrec * aRec, aPrec + aRec);

  const languageBreakdown: Record<string, number> = {};
  for (const s of LABELED_CORPUS) {
    languageBreakdown[s.language] = (languageBreakdown[s.language] ?? 0) + 1;
  }

  const benchmark: BenchmarkSummary = {
    datasetName: 'MailSheildX Multilingual Benchmark v1.0 (Group-Split)',
    totalSamples: LABELED_CORPUS.length,
    trainCount: train.length,
    testCount: test.length,
    campaignGroupCount: new Set(LABELED_CORPUS.map((s) => s.campaignGroup)).size,
    leakageCheckPassed,
    quadrantBreakdown: {
      humanPhishing: LABELED_CORPUS.filter((s) => s.label === 1 && s.isAiGenerated === 0).length,
      aiPhishing: LABELED_CORPUS.filter((s) => s.label === 1 && s.isAiGenerated === 1).length,
      humanLegitimate: LABELED_CORPUS.filter((s) => s.label === 0 && s.isAiGenerated === 0).length,
      aiLegitimate: LABELED_CORPUS.filter((s) => s.label === 0 && s.isAiGenerated === 1).length,
    },
    languageBreakdown,
    models,
    authorshipEval: {
      modelName: 'Stylometric Logistic Estimator v1.0',
      accuracy: Number(aAcc.toFixed(3)),
      precision: Number(aPrec.toFixed(3)),
      recall: Number(aRec.toFixed(3)),
      f1: Number(aF1.toFixed(3)),
      testSamples: test.length,
      confusionMatrix: { truePositive: aTp, falsePositive: aFp, trueNegative: aTn, falseNegative: aFn },
      note: 'Because short and non-English messages intentionally abstain as "uncertain", authorship recall is conservative by design. This estimator runs locally without requiring external GPU transformer hosting.',
    },
    evaluatedAt: new Date().toISOString(),
  };

  cachedBundle = { logistic, randomForest, gradientBoosting, benchmark };
  return cachedBundle;
}
