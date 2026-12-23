import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  Cell,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { CheckCircle2, Info } from 'lucide-react';
import type { BenchmarkSummary } from '../types/analysis';
import { fetchModelBenchmark } from '../services/api';
import { pct } from '../utils/format';
import { GlassTilt } from '../components/GlassTilt';

const SHORT_TAB_NAMES: Record<string, string> = {
  'logistic-tfidf': 'Model A · Logistic Regression',
  'random-forest': 'Model B · Random Forest',
  'gradient-boosting': 'Model C · Gradient Boosting',
  'hybrid-ensemble': 'Model D · Hybrid Ensemble',
};

const SHORT_FEATURE_LABELS: Record<string, string> = {
  maxUrlRisk: 'Highest URL Risk',
  urlCountNorm: 'URL Density',
  hasBrandImpersonation: 'Brand Typosquat',
  hasIpOrPunycodeUrl: 'IP / Punycode URL',
  hasShortenerUrl: 'URL Shortener',
  hasAnchorMismatch: 'Link Text Mismatch',
  httpOnlyRatio: 'Unencrypted HTTP',
  urgencyHitsNorm: 'Urgency Cues',
  threatHitsNorm: 'Threat Cues',
  credentialHitsNorm: 'Credential / OTP',
  financialHitsNorm: 'Financial Cues',
  authorityHitsNorm: 'Authority Cues',
  secrecyHitsNorm: 'Secrecy Cues',
  authFailScore: 'Auth Failure (SPF/DKIM)',
  replyToMismatch: 'Reply-To Mismatch',
  returnPathMismatch: 'Return-Path Mismatch',
  unicodeAnomalyCount: 'Unicode Anomalies',
  riskyAttachmentScore: 'Risky Attachment',
  excessiveCapsOrExcl: 'Caps / Exclamation',
  genericGreeting: 'Generic Greeting',
};

export function ModelPerformance() {
  const [benchmark, setBenchmark] = useState<BenchmarkSummary | null>(null);
  const [selectedModelId, setSelectedModelId] = useState<string>('hybrid-ensemble');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchModelBenchmark()
      .then((b) => {
        setBenchmark(b);
        setSelectedModelId(b.models[b.models.length - 1]?.modelId ?? 'logistic-tfidf');
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load model metrics.'))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl sm:text-[28px] font-display font-semibold tracking-tight text-slate-900">Model Performance</h1>
        <div className="glass-panel rounded-2xl p-8 text-sm text-slate-600">
          Computing real held-out evaluation metrics across all trained models…
        </div>
      </div>
    );
  }

  if (error || !benchmark) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl sm:text-[28px] font-display font-semibold tracking-tight text-slate-900">Model Performance</h1>
        <div className="bg-red-50 border border-red-200 rounded-xl p-4 text-sm text-red-700">
          {error ?? 'Evaluation data unavailable.'}
        </div>
      </div>
    );
  }

  const selected = benchmark.models.find((m) => m.modelId === selectedModelId) ?? benchmark.models[0];

  const comparisonData = benchmark.models.map((m) => ({
    modelId: m.modelId,
    name: m.modelName.replace(/^Model [A-D]: /, '').replace(/ \(.*\)$/, ''),
    Accuracy: Number((m.accuracy * 100).toFixed(1)),
    Precision: Number((m.precision * 100).toFixed(1)),
    Recall: Number((m.recall * 100).toFixed(1)),
    F1: Number((m.f1 * 100).toFixed(1)),
    brierScore: m.brierScore,
  }));

  const featureData = selected.featureImportances.slice(0, 7).map((f) => ({
    name: SHORT_FEATURE_LABELS[f.feature] ?? f.label,
    importance: Number((f.importance * 100).toFixed(1)),
  }));

  const rocPlotData = selected.rocCurve.map((pt) => ({
    fpr: pt.fpr,
    tpr: pt.tpr,
    baseline: pt.fpr,
  }));

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-[28px] font-display font-semibold tracking-tight text-slate-900">
          Model Performance
        </h1>
        <p className="text-sm text-slate-600">
          Live evaluation metrics computed directly against a group-split held-out test set ({benchmark.testCount} unseen campaign samples, zero template leakage).
        </p>
      </div>

      {/* Dataset Integrity Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-300/40 glass-panel rounded-2xl overflow-hidden">
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Total Corpus Samples</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-slate-900 mt-1">
            {benchmark.totalSamples}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {benchmark.trainCount} train · {benchmark.testCount} test
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Campaign Group Split</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-emerald-700 mt-1 flex items-center gap-2">
            {benchmark.campaignGroupCount}
            {benchmark.leakageCheckPassed && <CheckCircle2 className="w-4 h-4" aria-hidden="true" />}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {benchmark.leakageCheckPassed ? 'Zero leakage verified' : 'Check failed'}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">4-Quadrant Balance</div>
          <div className="text-xs font-mono text-slate-800 mt-2 space-y-0.5 tabular-nums">
            <div>HT: {benchmark.quadrantBreakdown.humanPhishing} · AT: {benchmark.quadrantBreakdown.aiPhishing}</div>
            <div>HS: {benchmark.quadrantBreakdown.humanLegitimate} · AS: {benchmark.quadrantBreakdown.aiLegitimate}</div>
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Languages Evaluated</div>
          <div className="text-xs font-mono text-slate-800 mt-2 space-y-0.5 tabular-nums">
            <div>EN: {benchmark.languageBreakdown.en ?? 0} · HI: {benchmark.languageBreakdown.hi ?? 0}</div>
            <div>TE: {benchmark.languageBreakdown.te ?? 0}</div>
          </div>
        </div>
      </div>

      {/* Model Comparison Bar Chart */}
      <GlassTilt maxTilt={1.2} className="glass-panel rounded-2xl overflow-hidden">
      <section className="p-5 sm:p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Held-Out Model Comparison (%)</h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Classification scores across Logistic Regression, Random Forest, Gradient Boosting, and Hybrid Ensemble
            </p>
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            Lower Brier Score = better calibration
          </div>
        </div>
        <div className="h-[240px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={comparisonData}>
              <XAxis dataKey="name" tick={{ fill: '#334155', fontSize: 11 }} stroke="#CBD5E1" />
              <YAxis domain={[0, 100]} unit="%" tick={{ fill: '#475569', fontSize: 11 }} stroke="#CBD5E1" />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#FFFFFF',
                  borderColor: '#CBD5E1',
                  color: '#0F172A',
                  fontSize: '12px',
                  borderRadius: '6px',
                }}
                formatter={(value: unknown) => [`${Number(value).toFixed(1)}%`]}
              />
              <Legend
                itemSorter={null}
                wrapperStyle={{ fontSize: '12px', color: '#334155' }}
              />
              <Bar
                dataKey="Accuracy"
                fill="#1D4ED8"
                radius={[2, 2, 0, 0]}
                className="cursor-pointer"
                onClick={(barData) => {
                  const id = barData?.payload?.modelId;
                  if (typeof id === 'string') setSelectedModelId(id);
                }}
              >
                {comparisonData.map((entry) => (
                  <Cell
                    key={entry.modelId}
                    fill="#1D4ED8"
                    fillOpacity={entry.modelId === selected.modelId ? 1 : 0.35}
                  />
                ))}
              </Bar>
              <Bar
                dataKey="Precision"
                fill="#059669"
                radius={[2, 2, 0, 0]}
                className="cursor-pointer"
                onClick={(barData) => {
                  const id = barData?.payload?.modelId;
                  if (typeof id === 'string') setSelectedModelId(id);
                }}
              >
                {comparisonData.map((entry) => (
                  <Cell
                    key={entry.modelId}
                    fill="#059669"
                    fillOpacity={entry.modelId === selected.modelId ? 1 : 0.35}
                  />
                ))}
              </Bar>
              <Bar
                dataKey="Recall"
                fill="#D97706"
                radius={[2, 2, 0, 0]}
                className="cursor-pointer"
                onClick={(barData) => {
                  const id = barData?.payload?.modelId;
                  if (typeof id === 'string') setSelectedModelId(id);
                }}
              >
                {comparisonData.map((entry) => (
                  <Cell
                    key={entry.modelId}
                    fill="#D97706"
                    fillOpacity={entry.modelId === selected.modelId ? 1 : 0.35}
                  />
                ))}
              </Bar>
              <Bar
                dataKey="F1"
                fill="#7C3AED"
                radius={[2, 2, 0, 0]}
                className="cursor-pointer"
                onClick={(barData) => {
                  const id = barData?.payload?.modelId;
                  if (typeof id === 'string') setSelectedModelId(id);
                }}
              >
                {comparisonData.map((entry) => (
                  <Cell
                    key={entry.modelId}
                    fill="#7C3AED"
                    fillOpacity={entry.modelId === selected.modelId ? 1 : 0.35}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] text-slate-600">
          <span>
            {comparisonData.every((r) => r.Accuracy === 100 && r.Precision === 100 && r.Recall === 100 && r.F1 === 100)
              ? `All ${comparisonData.length} models tie at 100% on the small held-out split (n=${benchmark.testCount}). Brier Score:`
              : `Brier Score calibration (test n=${benchmark.testCount}):`}
          </span>
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono tabular-nums text-slate-800">
            {comparisonData.map((row) => (
              <span key={row.name}>
                {row.name}: <strong>{row.brierScore.toFixed(4)}</strong>
              </span>
            ))}
          </div>
        </div>
      </section>
      </GlassTilt>

      {/* Floating Liquid Glass Model Selector Tabs */}
      <div className="overflow-x-auto pb-1">
        <div className="inline-flex items-center gap-1 p-1.5 glass-segmented rounded-full min-w-max">
          {benchmark.models.map((m) => {
            const isActive = selected.modelId === m.modelId;
            return (
              <button
                key={m.modelId}
                type="button"
                onClick={() => setSelectedModelId(m.modelId)}
                className={`px-4 py-1.5 text-xs rounded-full transition-all whitespace-nowrap ${
                  isActive
                    ? 'glass-tab-active font-semibold'
                    : 'text-slate-600 font-medium hover:text-slate-900 hover:bg-white/40'
                }`}
              >
                {SHORT_TAB_NAMES[m.modelId] ?? m.modelName}
              </button>
            );
          })}
        </div>
      </div>

      {/* Selected Model Detailed Metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="glass-panel glass-panel-hover rounded-2xl p-5 sm:p-6 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">{selected.modelName}</h2>
            <p className="text-xs text-slate-600 mt-0.5">{selected.architecture} · {selected.featureScope}</p>
          </div>
          <div className="grid grid-cols-3 gap-4 text-xs pt-2 border-t border-slate-200">
            <div>
              <div className="text-slate-500">ROC-AUC</div>
              <div className="text-lg font-mono font-semibold tabular-nums text-blue-700 mt-0.5">
                {selected.rocAuc.toFixed(3)}
              </div>
            </div>
            <div>
              <div className="text-slate-500">PR-AUC</div>
              <div className="text-lg font-mono font-semibold tabular-nums text-slate-900 mt-0.5">
                {selected.prAuc.toFixed(3)}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Brier Score</div>
              <div className="text-lg font-mono font-semibold tabular-nums text-slate-900 mt-0.5">
                {selected.brierScore.toFixed(4)}
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-200 space-y-2">
            <div className="text-xs font-medium text-slate-800">Confusion Matrix (Test Set n={selected.testSamples})</div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono tabular-nums">
              <div className="bg-emerald-50/70 border border-emerald-200 rounded p-3">
                <div className="text-[11px] text-emerald-900/80">True Positive (Phish)</div>
                <div className="text-lg text-emerald-700 font-semibold mt-0.5">{selected.confusionMatrix.truePositive}</div>
              </div>
              <div className="bg-amber-50/70 border border-amber-200 rounded p-3">
                <div className="text-[11px] text-amber-900/80">False Positive</div>
                <div className="text-lg text-amber-700 font-semibold mt-0.5">{selected.confusionMatrix.falsePositive}</div>
              </div>
              <div className="bg-red-50/70 border border-red-200 rounded p-3">
                <div className="text-[11px] text-red-900/80">False Negative</div>
                <div className="text-lg text-red-700 font-semibold mt-0.5">{selected.confusionMatrix.falseNegative}</div>
              </div>
              <div className="bg-emerald-50/70 border border-emerald-200 rounded p-3">
                <div className="text-[11px] text-emerald-900/80">True Negative (Legit)</div>
                <div className="text-lg text-emerald-700 font-semibold mt-0.5">{selected.confusionMatrix.trueNegative}</div>
              </div>
            </div>
          </div>
        </section>

        <section className="glass-panel glass-panel-hover rounded-2xl p-5 sm:p-6 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">ROC Curve</h2>
            <p className="text-[11px] text-slate-500 mt-0.5">
              False Positive Rate vs. True Positive Rate (dashed line = random baseline)
            </p>
          </div>
          <div className="h-[225px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={rocPlotData} margin={{ left: 4, right: 12, top: 8, bottom: 16 }}>
                <XAxis
                  type="number"
                  dataKey="fpr"
                  domain={[0, 1]}
                  tickCount={6}
                  tick={{ fill: '#475569', fontSize: 11 }}
                  stroke="#CBD5E1"
                  label={{ value: 'FPR', position: 'insideBottom', offset: -10, fill: '#475569', fontSize: 11 }}
                />
                <YAxis
                  type="number"
                  domain={[0, 1]}
                  tickCount={6}
                  tick={{ fill: '#475569', fontSize: 11 }}
                  stroke="#CBD5E1"
                  label={{ value: 'TPR', angle: -90, position: 'insideLeft', fill: '#475569', fontSize: 11 }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    borderColor: '#CBD5E1',
                    color: '#0F172A',
                    fontSize: '12px',
                    borderRadius: '6px',
                  }}
                  formatter={(value: unknown, name: unknown) => [
                    Number(value).toFixed(3),
                    name === 'tpr' ? 'TPR' : 'Random',
                  ]}
                  labelFormatter={(label: unknown) => `FPR: ${Number(label).toFixed(3)}`}
                />
                <ReferenceLine
                  segment={[{ x: 0, y: 0 }, { x: 1, y: 1 }]}
                  stroke="#94A3B8"
                  strokeDasharray="4 4"
                />
                <Line type="linear" dataKey="tpr" stroke="#1D4ED8" strokeWidth={2.5} dot={{ r: 3.5 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      {/* Top Feature Importances for Selected Model */}
      <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">
            Top Feature Importances — {SHORT_TAB_NAMES[selected.modelId] ?? selected.modelName}
          </h2>
          <p className="text-xs text-slate-600 mt-0.5">
            Relative share (%) of structured threat signals driving this model&apos;s decisions
          </p>
        </div>
        <div className="h-[230px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={featureData} layout="vertical" margin={{ left: 4, right: 20 }}>
              <XAxis
                type="number"
                tick={{ fill: '#475569', fontSize: 11 }}
                stroke="#CBD5E1"
                unit="%"
              />
              <YAxis
                type="category"
                dataKey="name"
                width={175}
                tick={{ fill: '#334155', fontSize: 11 }}
                stroke="#CBD5E1"
                interval={0}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#FFFFFF',
                  borderColor: '#CBD5E1',
                  color: '#0F172A',
                  fontSize: '12px',
                  borderRadius: '6px',
                }}
                formatter={(value: unknown) => [`${Number(value).toFixed(1)}%`, 'Importance']}
              />
              <Bar dataKey="importance" fill="#1D4ED8" radius={[0, 3, 3, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* Per-Language Performance & Independent Authorship Eval */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="glass-panel rounded-2xl overflow-hidden">
          <div className="px-5 py-4 border-b glass-divider">
            <h2 className="text-sm font-semibold text-slate-900">Multilingual Test Performance</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="py-2.5 px-5 font-medium">Language</th>
                  <th className="py-2.5 px-4 font-medium text-right">n</th>
                  <th className="py-2.5 px-4 font-medium text-right">Accuracy</th>
                  <th className="py-2.5 px-4 font-medium text-right">Precision</th>
                  <th className="py-2.5 px-5 font-medium text-right">Recall / F1</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {selected.perLanguage.map((row) => (
                  <tr key={row.language} className="hover:bg-slate-50">
                    <td className="py-2.5 px-5 text-slate-800">{row.displayName}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-500">{row.sampleCount}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-800">
                      {row.sampleCount > 0 ? pct(row.accuracy) : '—'}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-800">
                      {row.sampleCount > 0 ? pct(row.precision) : '—'}
                    </td>
                    <td className="py-2.5 px-5 text-right font-mono tabular-nums text-slate-800">
                      {row.sampleCount > 0 ? `${pct(row.recall)} / ${pct(row.f1)}` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-3">
          <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
            <Info className="w-4 h-4 text-blue-700" aria-hidden="true" />
            Task B: AI Authorship Estimator Evaluation
          </div>
          <div className="grid grid-cols-4 gap-3 text-xs">
            <div>
              <div className="text-slate-500">Accuracy</div>
              <div className="font-mono text-slate-900 font-semibold tabular-nums mt-0.5">{pct(benchmark.authorshipEval.accuracy)}</div>
            </div>
            <div>
              <div className="text-slate-500">Precision</div>
              <div className="font-mono text-slate-900 font-semibold tabular-nums mt-0.5">{pct(benchmark.authorshipEval.precision)}</div>
            </div>
            <div>
              <div className="text-slate-500">Recall</div>
              <div className="font-mono text-slate-900 font-semibold tabular-nums mt-0.5">{pct(benchmark.authorshipEval.recall)}</div>
            </div>
            <div>
              <div className="text-slate-500">F1</div>
              <div className="font-mono text-slate-900 font-semibold tabular-nums mt-0.5">{pct(benchmark.authorshipEval.f1)}</div>
            </div>
          </div>
          <div className="grid grid-cols-4 gap-2 text-[11px] font-mono tabular-nums pt-2 border-t border-slate-200 text-slate-600">
            <span>TP: <strong className="text-emerald-700">{benchmark.authorshipEval.confusionMatrix.truePositive}</strong></span>
            <span>FP: <strong className="text-amber-700">{benchmark.authorshipEval.confusionMatrix.falsePositive}</strong></span>
            <span>FN: <strong className="text-red-700">{benchmark.authorshipEval.confusionMatrix.falseNegative}</strong></span>
            <span>TN: <strong className="text-emerald-700">{benchmark.authorshipEval.confusionMatrix.trueNegative}</strong></span>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">{benchmark.authorshipEval.note}</p>
        </section>
      </div>

      {/* Honest Transformer Disclosure */}
      <div className="glass-panel rounded-2xl p-4 text-xs text-slate-600 leading-relaxed">
        <span className="text-slate-900 font-medium">Architecture & evaluation disclosure: </span>
        Models A–D run natively in the Node.js/TypeScript backend on the built-in {benchmark.totalSamples}-sample multilingual benchmark (including subtle passing-SPF threats and urgent secure alerts) without fabricating GPU transformer results. Metrics reflect real held-out performance on this compact curated split and should not be assumed to generalize identically to unseen zero-day traffic. For deep contextual transformer-level semantics, enable the server-side Gemini review toggle in the Email Analyzer.
      </div>
    </div>
  );
}
