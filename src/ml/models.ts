import type { FeatureContribution, TokenHighlight } from '../types/analysis.ts';
import { FEATURE_COUNT, STRUCTURED_FEATURE_SPECS, tokenizeForTfidf } from './features.ts';

export interface PreparedExample {
  structured: number[];
  tokens: string[];
  label: 0 | 1;
  language: string;
}

function sigmoid(z: number): number {
  if (z > 20) return 0.999999;
  if (z < -20) return 0.000001;
  return 1 / (1 + Math.exp(-z));
}

export interface TrainedLogisticModel {
  vocab: Map<string, number>;
  idf: number[];
  tfidfWeights: number[];
  structWeights: number[];
  structMeans: number[];
  bias: number;
  predictProba: (structured: number[], tokens: string[]) => number;
  explain: (structured: number[], tokens: string[]) => {
    featureContributions: FeatureContribution[];
    tokenHighlights: TokenHighlight[];
  };
}

export function trainLogisticRegression(examples: PreparedExample[]): TrainedLogisticModel {
  // Build vocabulary & IDF
  const docFreq = new Map<string, number>();
  for (const ex of examples) {
    const uniq = new Set(ex.tokens);
    for (const t of uniq) {
      docFreq.set(t, (docFreq.get(t) ?? 0) + 1);
    }
  }

  const vocab = new Map<string, number>();
  const idf: number[] = [];
  const N = examples.length;
  for (const [term, df] of docFreq.entries()) {
    if (df >= 1) {
      vocab.set(term, idf.length);
      idf.push(Math.log((N + 1) / (df + 1)) + 1);
    }
  }

  const vecFromTokens = (tokens: string[]): Map<number, number> => {
    const tf = new Map<number, number>();
    for (const t of tokens) {
      const idx = vocab.get(t);
      if (idx !== undefined) tf.set(idx, (tf.get(idx) ?? 0) + 1);
    }
    let normSq = 0;
    const out = new Map<number, number>();
    for (const [idx, count] of tf.entries()) {
      const val = (1 + Math.log(count)) * idf[idx];
      out.set(idx, val);
      normSq += val * val;
    }
    const norm = Math.sqrt(normSq) || 1;
    for (const [idx, val] of out.entries()) {
      out.set(idx, val / norm);
    }
    return out;
  };

  const tfidfDocs = examples.map((ex) => vecFromTokens(ex.tokens));
  const structMeans = Array(FEATURE_COUNT).fill(0);
  for (const ex of examples) {
    for (let j = 0; j < FEATURE_COUNT; j++) structMeans[j] += ex.structured[j];
  }
  for (let j = 0; j < FEATURE_COUNT; j++) structMeans[j] /= Math.max(1, N);

  const tfidfWeights = Array(idf.length).fill(0);
  const structWeights = Array(FEATURE_COUNT).fill(0);
  let bias = 0;

  const epochs = 260;
  const lr = 0.28;
  const l2 = 0.018;

  for (let epoch = 0; epoch < epochs; epoch++) {
    const gradT = Array(idf.length).fill(0);
    const gradS = Array(FEATURE_COUNT).fill(0);
    let gradB = 0;

    for (let i = 0; i < N; i++) {
      let z = bias;
      for (const [idx, val] of tfidfDocs[i].entries()) z += tfidfWeights[idx] * val;
      for (let j = 0; j < FEATURE_COUNT; j++) z += structWeights[j] * examples[i].structured[j];
      const pred = sigmoid(z);
      const err = pred - examples[i].label;

      gradB += err;
      for (const [idx, val] of tfidfDocs[i].entries()) gradT[idx] += err * val;
      for (let j = 0; j < FEATURE_COUNT; j++) gradS[j] += err * examples[i].structured[j];
    }

    bias -= lr * (gradB / N);
    for (let k = 0; k < idf.length; k++) {
      tfidfWeights[k] -= lr * (gradT[k] / N + l2 * tfidfWeights[k]);
    }
    for (let j = 0; j < FEATURE_COUNT; j++) {
      structWeights[j] -= lr * (gradS[j] / N + l2 * 0.5 * structWeights[j]);
    }
  }

  const indexToToken = Array(idf.length).fill('');
  for (const [tok, idx] of vocab.entries()) indexToToken[idx] = tok;

  return {
    vocab,
    idf,
    tfidfWeights,
    structWeights,
    structMeans,
    bias,
    predictProba(structured: number[], tokens: string[]): number {
      const sparse = vecFromTokens(tokens);
      let z = bias;
      for (const [idx, val] of sparse.entries()) z += tfidfWeights[idx] * val;
      for (let j = 0; j < FEATURE_COUNT; j++) z += structWeights[j] * (structured[j] ?? 0);
      return Number(sigmoid(z).toFixed(4));
    },
    explain(structured: number[], tokens: string[]) {
      const featureContributions: FeatureContribution[] = STRUCTURED_FEATURE_SPECS.map((spec, j) => {
        const val = structured[j] ?? 0;
        // Local linear SHAP-equivalent marginal contribution against training mean baseline
        const contrib = structWeights[j] * (val - structMeans[j]);
        return {
          feature: spec.key,
          label: spec.label,
          value: Number(val.toFixed(3)),
          contribution: Number(contrib.toFixed(4)),
          direction: (contrib >= 0 ? 'phishing' : 'legitimate') as 'phishing' | 'legitimate',
          category: spec.category,
        };
      })
        .filter((c) => Math.abs(c.contribution) >= 0.015)
        .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
        .slice(0, 10);

      const sparse = vecFromTokens(tokens);
      const tokenHighlights: TokenHighlight[] = [];
      for (const [idx, tfidfVal] of sparse.entries()) {
        const w = tfidfWeights[idx] * tfidfVal;
        if (Math.abs(w) >= 0.005) {
          tokenHighlights.push({
            token: indexToToken[idx],
            weight: Number(w.toFixed(4)),
            direction: w >= 0 ? 'phishing' : 'legitimate',
          });
        }
      }
      tokenHighlights.sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight));

      return {
        featureContributions,
        tokenHighlights: tokenHighlights.slice(0, 14),
      };
    },
  };
}

interface DecisionStump {
  featureIdx: number;
  threshold: number;
  leftVal: number;
  rightVal: number;
  gain: number;
}

function fitStump(
  examples: PreparedExample[],
  targets: number[],
  featureIndices: number[],
): DecisionStump {
  let best: DecisionStump = { featureIdx: featureIndices[0] ?? 0, threshold: 0.5, leftVal: 0.5, rightVal: 0.5, gain: -1 };
  const totalMean = targets.reduce((a, b) => a + b, 0) / Math.max(1, targets.length);
  const totalVar = targets.reduce((a, t) => a + Math.pow(t - totalMean, 2), 0);

  const thresholds = [0.05, 0.15, 0.3, 0.45, 0.65, 0.85];
  for (const j of featureIndices) {
    for (const th of thresholds) {
      let lSum = 0;
      let lCnt = 0;
      let rSum = 0;
      let rCnt = 0;
      for (let i = 0; i < examples.length; i++) {
        if ((examples[i].structured[j] ?? 0) <= th) {
          lSum += targets[i];
          lCnt++;
        } else {
          rSum += targets[i];
          rCnt++;
        }
      }
      if (lCnt === 0 || rCnt === 0) continue;
      const lMean = lSum / lCnt;
      const rMean = rSum / rCnt;
      let sse = 0;
      for (let i = 0; i < examples.length; i++) {
        const pred = (examples[i].structured[j] ?? 0) <= th ? lMean : rMean;
        sse += Math.pow(targets[i] - pred, 2);
      }
      const gain = totalVar - sse;
      if (gain > best.gain) {
        best = { featureIdx: j, threshold: th, leftVal: lMean, rightVal: rMean, gain };
      }
    }
  }
  return best;
}

function pseudoRandom(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

export interface TrainedTreeEnsemble {
  predictProba: (structured: number[]) => number;
  featureImportances: Array<{ feature: string; label: string; importance: number }>;
}

export function trainRandomForest(examples: PreparedExample[], numTrees = 28): TrainedTreeEnsemble {
  const rng = pseudoRandom(42);
  const trees: DecisionStump[] = [];
  const imp = Array(FEATURE_COUNT).fill(0);
  const n = examples.length;
  const mtry = Math.max(4, Math.floor(Math.sqrt(FEATURE_COUNT)) + 2);

  for (let t = 0; t < numTrees; t++) {
    // Bootstrap sample
    const boot: PreparedExample[] = [];
    const bootTargets: number[] = [];
    for (let i = 0; i < n; i++) {
      const idx = Math.floor(rng() * n);
      boot.push(examples[idx]);
      bootTargets.push(examples[idx].label);
    }

    // Random feature subset
    const allIdx = Array.from({ length: FEATURE_COUNT }, (_, i) => i);
    for (let i = allIdx.length - 1; i > 0; i--) {
      const k = Math.floor(rng() * (i + 1));
      [allIdx[i], allIdx[k]] = [allIdx[k], allIdx[i]];
    }
    const subset = allIdx.slice(0, mtry);
    const stump = fitStump(boot, bootTargets, subset);
    trees.push(stump);
    imp[stump.featureIdx] += Math.max(0, stump.gain);
  }

  const impSum = imp.reduce((a, b) => a + b, 0) || 1;
  const featureImportances = STRUCTURED_FEATURE_SPECS.map((spec, j) => ({
    feature: spec.key,
    label: spec.label,
    importance: Number((imp[j] / impSum).toFixed(4)),
  })).sort((a, b) => b.importance - a.importance);

  return {
    predictProba(structured: number[]): number {
      let sum = 0;
      for (const tree of trees) {
        sum += (structured[tree.featureIdx] ?? 0) <= tree.threshold ? tree.leftVal : tree.rightVal;
      }
      return Number(Math.max(0.01, Math.min(0.99, sum / trees.length)).toFixed(4));
    },
    featureImportances,
  };
}

export function trainGradientBoosting(examples: PreparedExample[], rounds = 24): TrainedTreeEnsemble {
  const rng = pseudoRandom(1337);
  const n = examples.length;
  const basePos = examples.reduce((a, e) => a + e.label, 0) / Math.max(1, n);
  const clampedPos = Math.max(0.05, Math.min(0.95, basePos));
  const initLogit = Math.log(clampedPos / (1 - clampedPos));
  const logits = Array(n).fill(initLogit);
  const stumps: DecisionStump[] = [];
  const imp = Array(FEATURE_COUNT).fill(0);
  const learningRate = 0.24;
  const colsample = Math.max(6, Math.floor(FEATURE_COUNT * 0.55));

  for (let r = 0; r < rounds; r++) {
    const residuals = examples.map((ex, i) => ex.label - sigmoid(logits[i]));
    const shuffled = Array.from({ length: FEATURE_COUNT }, (_, i) => i);
    for (let i = shuffled.length - 1; i > 0; i--) {
      const k = Math.floor(rng() * (i + 1));
      [shuffled[i], shuffled[k]] = [shuffled[k], shuffled[i]];
    }
    const subset = shuffled.slice(0, colsample);
    const stump = fitStump(examples, residuals, subset);
    stumps.push(stump);
    imp[stump.featureIdx] += Math.max(0, stump.gain);
    for (let i = 0; i < n; i++) {
      const delta = (examples[i].structured[stump.featureIdx] ?? 0) <= stump.threshold ? stump.leftVal : stump.rightVal;
      logits[i] += learningRate * delta * 2.2;
    }
  }

  const impSum = imp.reduce((a, b) => a + b, 0) || 1;
  const featureImportances = STRUCTURED_FEATURE_SPECS.map((spec, j) => ({
    feature: spec.key,
    label: spec.label,
    importance: Number((imp[j] / impSum).toFixed(4)),
  })).sort((a, b) => b.importance - a.importance);

  return {
    predictProba(structured: number[]): number {
      let z = initLogit;
      for (const stump of stumps) {
        const delta = (structured[stump.featureIdx] ?? 0) <= stump.threshold ? stump.leftVal : stump.rightVal;
        z += learningRate * delta * 2.2;
      }
      return Number(sigmoid(z).toFixed(4));
    },
    featureImportances,
  };
}

export { tokenizeForTfidf };
