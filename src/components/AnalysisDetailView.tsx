import { useState } from 'react';
import {
  Bar,
  BarChart,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Paperclip,
} from 'lucide-react';
import type { EmailAnalysisResult } from '../types/analysis';
import { GlassTilt } from './GlassTilt';
import {
  authStatusMeta,
  authorshipLabelMeta,
  buildMarkdownReport,
  getSubmittedInputText,
  pct,
  phishingLabelMeta,
  riskLevelMeta,
  triggerFileDownload,
} from '../utils/format';

interface AnalysisDetailViewProps {
  result: EmailAnalysisResult;
  onSaveReport?: (format: 'json' | 'markdown') => void;
}

type DetailTab = 'why' | 'links' | 'writing' | 'input';

export function AnalysisDetailView({ result, onSaveReport }: AnalysisDetailViewProps) {
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<DetailTab>('why');
  const [copiedInput, setCopiedInput] = useState(false);

  const submittedInput = getSubmittedInputText(result.parsed);

  const handleCopyInput = async () => {
    if (!submittedInput) return;
    try {
      await navigator.clipboard.writeText(submittedInput);
      setCopiedInput(true);
      window.setTimeout(() => setCopiedInput(false), 1800);
    } catch {
      // clipboard unavailable
    }
  };

  const phishMeta = phishingLabelMeta(result.phishing.label);
  const authorMeta = authorshipLabelMeta(result.authorship.prediction);
  const riskMeta = riskLevelMeta(result.risk.level);

  const exportMarkdown = () => {
    triggerFileDownload(
      `mailsheildx-report-${result.parsed.evidenceHash}.md`,
      buildMarkdownReport(result),
      'text/markdown',
    );
    onSaveReport?.('markdown');
  };

  const exportJson = () => {
    triggerFileDownload(
      `mailsheildx-analysis-${result.parsed.evidenceHash}.json`,
      JSON.stringify(result, null, 2),
      'application/json',
    );
    onSaveReport?.('json');
  };

  const SHORT_LABELS: Record<string, string> = {
    'SPF/DKIM/DMARC Failure Score': 'Auth Failure Score',
    'Generic Impersonal Greeting': 'Generic Greeting',
    'Brand Typosquat / Spoof URL': 'Brand Typosquat',
    'Unencrypted HTTP Link Ratio': 'Unencrypted HTTP',
    'Reply-To Domain Mismatch': 'Reply-To Mismatch',
    'Return-Path Domain Mismatch': 'Return-Path Mismatch',
    'Threat / Suspension Cues': 'Threat / Suspension',
    'Highest URL Risk Score': 'Highest URL Risk',
    'Urgency Cue Density': 'Urgency Cues',
  };

  const contribData = result.explainability.featureContributions.slice(0, 7).map((c) => {
    const label = SHORT_LABELS[c.label] ?? c.label;
    return {
      name: label,
      contribution: Number(c.contribution.toFixed(3)),
      direction: c.direction,
    };
  });

  return (
    <div className="space-y-5">
      {/* Executive Liquid Glass Verdict Report */}
      <GlassTilt maxTilt={1.4} className="glass-panel rounded-2xl overflow-hidden">
        <section>
          <div className="px-6 py-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b glass-divider">
            <div className="min-w-0 space-y-1">
              <h2 className="text-lg font-display font-semibold text-slate-900 truncate">
                {result.parsed.subject}
              </h2>
              <p className="text-xs text-slate-500">
                From <span className="font-mono text-slate-700">{result.parsed.from}</span>
                <span aria-hidden="true" className="mx-1.5">·</span>
                {result.language.displayName}
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={exportMarkdown}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-full glass-btn-ghost text-slate-700"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Markdown
              </button>
              <button
                type="button"
                onClick={exportJson}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-full glass-btn-ghost text-slate-700"
              >
                JSON
              </button>
            </div>
          </div>

          {/* Hairline-divided 3-column glass summary band */}
          <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-300/40 border-b glass-divider">
            <div className="px-6 py-5 space-y-1 bg-white/25">
              <div className="text-xs font-medium text-slate-500">Threat verdict</div>
              <div className={`text-2xl font-display font-semibold ${phishMeta.className}`}>
                {phishMeta.text}
              </div>
              <div className="text-xs text-slate-500 tabular-nums">
                {pct(result.phishing.probability)} likelihood · {result.phishing.confidence} confidence
              </div>
            </div>

            <div className="px-6 py-5 space-y-1 bg-white/25">
              <div className="text-xs font-medium text-slate-500">AI writing style</div>
              <div className={`text-2xl font-display font-semibold ${authorMeta.className}`}>
                {authorMeta.text}
              </div>
              <div className="text-xs text-slate-500 tabular-nums">
                AI {pct(result.authorship.ai_writing_likelihood)} · Human {pct(result.authorship.human_writing_likelihood)}
              </div>
            </div>

            <div className="px-6 py-5 space-y-2 bg-white/25">
              <div className="flex items-baseline justify-between gap-2">
                <div className="text-xs font-medium text-slate-500">Overall risk score</div>
                <div className={`text-xs font-semibold ${riskMeta.className}`}>{riskMeta.text}</div>
              </div>
              <div className={`text-2xl font-display font-semibold font-mono tabular-nums ${riskMeta.className}`}>
                {result.risk.score}<span className="text-sm font-normal text-slate-400">/100</span>
              </div>
              <div className="h-2 w-full bg-slate-200/70 rounded-full overflow-hidden shadow-inner">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    result.risk.score >= 70
                      ? 'bg-gradient-to-r from-rose-500 to-red-600'
                      : result.risk.score >= 45
                        ? 'bg-gradient-to-r from-amber-400 to-amber-600'
                        : 'bg-gradient-to-r from-emerald-400 to-emerald-600'
                  }`}
                  style={{ width: `${Math.max(2, result.risk.score)}%` }}
                />
              </div>
            </div>
          </div>

          <div className="px-6 py-5 space-y-5">
            {/* Plain-English Summary */}
            <p className="text-sm text-slate-700 leading-relaxed pt-1">
              {result.jointInterpretation}
            </p>

            {/* Optional Gemini Semantic Output */}
            {result.geminiError && (
              <div className="flex items-start gap-2.5 text-xs text-amber-800 bg-amber-50/80 border border-amber-200/80 rounded-xl p-3">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600" aria-hidden="true" />
                <span>Deep AI review unavailable: {result.geminiError}</span>
              </div>
            )}

            {result.gemini && (
              <div className="pt-4 border-t glass-divider space-y-1.5">
                <div className="text-xs font-semibold text-blue-700">
                  Gemini Semantic Review ({result.gemini.model})
                </div>
                <p className="text-sm text-slate-700 leading-relaxed">{result.gemini.summary}</p>
              </div>
            )}

            {/* Top 3 Recommended Actions */}
            <div className="pt-4 border-t glass-divider space-y-2">
              <div className="text-xs font-semibold text-slate-800">What you should do</div>
              <ul className="space-y-1.5">
                {result.recommendations.slice(0, 3).map((rec) => (
                  <li key={rec} className="flex items-start gap-2 text-sm text-slate-700">
                    <CheckCircle2 className="w-4 h-4 text-blue-700 shrink-0 mt-0.5" aria-hidden="true" />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>
      </GlassTilt>

      {/* Progressive Disclosure Toggle for Technical Evidence */}
      <div className="glass-panel rounded-2xl overflow-hidden">
        <button
          type="button"
          onClick={() => setDetailsOpen((o) => !o)}
          aria-expanded={detailsOpen}
          className="w-full px-6 py-4 flex items-center justify-between text-sm font-medium text-slate-800 hover:bg-white/45 transition-colors"
        >
          <span>Technical details &amp; evidence ({result.urls.length} link{result.urls.length === 1 ? '' : 's'}, 4 models)</span>
          {detailsOpen ? (
            <ChevronUp className="w-4 h-4 text-slate-500" aria-hidden="true" />
          ) : (
            <ChevronDown className="w-4 h-4 text-slate-500" aria-hidden="true" />
          )}
        </button>

        {detailsOpen && (
          <div className="border-t glass-divider p-6 space-y-6">
            <div className="flex flex-wrap gap-6 border-b glass-divider">
              {([
                { id: 'why', label: 'Why it was flagged' },
                { id: 'links', label: 'Links & headers' },
                { id: 'writing', label: 'AI writing & limits' },
                { id: 'input', label: 'Submitted input' },
              ] as Array<{ id: DetailTab; label: string }>).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`relative pb-2.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    activeTab === tab.id
                      ? 'text-slate-900 font-semibold'
                      : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {tab.label}
                  {activeTab === tab.id && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-0 bottom-0 h-[2px] bg-blue-700"
                    />
                  )}
                </button>
              ))}
            </div>

            {activeTab === 'why' && (
              <div className="space-y-6">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="space-y-3">
                    <h3 className="text-sm font-semibold text-slate-900">Model Ensemble Scores</h3>
                    <div className="space-y-2.5">
                      {result.phishing.modelVotes.map((m) => (
                        <div key={m.modelId} className="space-y-1">
                          <div className="flex justify-between text-xs gap-2">
                            <span className="text-slate-700 truncate">{m.modelName}</span>
                            <span className={`font-mono font-medium tabular-nums ${phishingLabelMeta(m.prediction).className}`}>
                              {pct(m.phishingProbability)}
                            </span>
                          </div>
                          <div className="h-1.5 bg-slate-200 rounded overflow-hidden">
                            <div
                              className={`h-full ${
                                m.prediction === 'phishing'
                                  ? 'bg-red-600'
                                  : m.prediction === 'suspicious'
                                    ? 'bg-amber-500'
                                    : 'bg-emerald-600'
                              }`}
                              style={{ width: `${Math.max(3, Math.round(m.phishingProbability * 100))}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <h3 className="text-sm font-semibold text-slate-900">Top Signal Contributions</h3>
                    {contribData.length > 0 ? (
                      <div className="h-[225px] w-full">
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart data={contribData} layout="vertical" margin={{ left: 4, right: 12 }}>
                            <XAxis type="number" tick={{ fill: '#475569', fontSize: 11 }} stroke="#CBD5E1" />
                            <YAxis
                              type="category"
                              dataKey="name"
                              width={176}
                              tick={{ fill: '#334155', fontSize: 11 }}
                              stroke="#CBD5E1"
                              interval={0}
                            />
                            <ReferenceLine x={0} stroke="#94A3B8" />
                            <Tooltip
                              contentStyle={{
                                backgroundColor: '#FFFFFF',
                                borderColor: '#CBD5E1',
                                color: '#0F172A',
                                fontSize: '12px',
                              }}
                            />
                            <Bar dataKey="contribution" radius={[2, 2, 2, 2]}>
                              {contribData.map((entry, idx) => (
                                <Cell
                                  key={idx}
                                  fill={entry.direction === 'phishing' ? '#DC2626' : '#059669'}
                                />
                              ))}
                            </Bar>
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    ) : (
                      <p className="text-xs text-slate-600">No strong feature deviations from baseline.</p>
                    )}
                  </div>
                </div>

                {result.tactics.length > 0 && (
                  <div className="space-y-2 pt-3 border-t border-slate-200">
                    <h3 className="text-sm font-semibold text-slate-900">Manipulation Tactics Found</h3>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                      {result.tactics.map((t) => (
                        <div key={t.tactic} className="pb-2 border-b border-slate-200">
                          <div className="flex justify-between">
                            <span className="font-medium text-slate-800">{t.tactic}</span>
                            <span className={`font-medium ${riskLevelMeta(t.severity).className}`}>
                              {riskLevelMeta(t.severity).text}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 mt-1">
                            {t.evidence.join(', ')}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {result.explainability.tokenHighlights.length > 0 && (
                  <div className="space-y-2 pt-3 border-t border-slate-200">
                    <h3 className="text-sm font-semibold text-slate-900">Key Words Driving Score</h3>
                    <div className="flex flex-wrap gap-x-3 gap-y-1.5 text-xs font-mono">
                      {result.explainability.tokenHighlights.slice(0, 12).map((tok) => (
                        <span
                          key={tok.token}
                          className={tok.direction === 'phishing' ? 'text-red-700' : 'text-emerald-700'}
                        >
                          {tok.token} ({tok.weight >= 0 ? '+' : ''}
                          {tok.weight.toFixed(2)})
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {activeTab === 'links' && (
              <div className="space-y-5 text-xs">
                <div className="grid grid-cols-3 gap-4 pb-4 border-b border-slate-200">
                  <div>
                    <div className="text-slate-500">SPF</div>
                    <div className={`font-semibold text-sm mt-0.5 ${authStatusMeta(result.auth.spfStatus).className}`}>
                      {authStatusMeta(result.auth.spfStatus).text}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">DKIM</div>
                    <div className={`font-semibold text-sm mt-0.5 ${authStatusMeta(result.auth.dkimStatus).className}`}>
                      {authStatusMeta(result.auth.dkimStatus).text}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">DMARC</div>
                    <div className={`font-semibold text-sm mt-0.5 ${authStatusMeta(result.auth.dmarcStatus).className}`}>
                      {authStatusMeta(result.auth.dmarcStatus).text}
                    </div>
                  </div>
                </div>

                <div className="space-y-2">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Links Found ({result.urls.length})
                  </h3>
                  {result.urls.length > 0 ? (
                    <div className="divide-y divide-slate-200">
                      {result.urls.map((u, i) => (
                        <div key={i} className="py-2.5 space-y-1">
                          <div className="flex justify-between gap-2">
                            <span className="font-mono text-slate-800 break-all">{u.defangedUrl}</span>
                            <span className={`font-mono font-medium shrink-0 ${riskLevelMeta(u.riskLevel).className}`}>
                              {Math.round(u.riskScore * 100)}/100
                            </span>
                          </div>
                          {u.brandImpersonation && (
                            <div className="text-red-700 font-medium">
                              Possible {u.brandImpersonation} impersonation
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-slate-600">No links found in this email.</p>
                  )}
                </div>

                {result.parsed.anchorMismatches.length > 0 && (
                  <div className="space-y-1 pt-2 border-t border-slate-200">
                    <div className="text-red-700 font-semibold">Hidden Link Redirect</div>
                    {result.parsed.anchorMismatches.map((mm, i) => (
                      <div key={i} className="font-mono text-slate-700">{mm.reason}</div>
                    ))}
                  </div>
                )}

                {result.parsed.attachments.length > 0 && (
                  <div className="space-y-1.5 pt-2 border-t border-slate-200">
                    <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                      <Paperclip className="w-3.5 h-3.5" aria-hidden="true" />
                      Attachments (not opened)
                    </div>
                    {result.parsed.attachments.map((att) => (
                      <div key={att.safeFilename} className="flex justify-between">
                        <span className="font-mono text-slate-700">{att.safeFilename}</span>
                        <span className={`font-medium ${riskLevelMeta(att.riskLevel).className}`}>
                          {riskLevelMeta(att.riskLevel).text} risk
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {activeTab === 'writing' && (
              <div className="space-y-5 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                  <div>
                    <div className="text-slate-500">Words</div>
                    <div className="font-mono font-semibold text-slate-900 text-sm mt-0.5 tabular-nums">
                      {result.authorship.stylometry.wordCount}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Avg Sentence</div>
                    <div className="font-mono font-semibold text-slate-900 text-sm mt-0.5 tabular-nums">
                      {result.authorship.stylometry.avgSentenceLength} words
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Vocabulary Diversity</div>
                    <div className="font-mono font-semibold text-slate-900 text-sm mt-0.5 tabular-nums">
                      {result.authorship.stylometry.typeTokenRatio}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Formal Transitions</div>
                    <div className="font-mono font-semibold text-slate-900 text-sm mt-0.5 tabular-nums">
                      {result.authorship.stylometry.discourseMarkerCount}
                    </div>
                  </div>
                </div>

                <div className="space-y-1.5 pt-3 border-t border-slate-200">
                  <div className="font-semibold text-slate-800">Limitations to keep in mind</div>
                  <ul className="space-y-1 text-slate-600">
                    {[...result.limitations, ...result.authorship.limitations.slice(0, 1)].map((l, i) => (
                      <li key={i}>· {l}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
            {activeTab === 'input' && (
              <div className="space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-slate-600">
                    Source:{' '}
                    <span className="font-mono text-slate-800">{result.parsed.sourceFilename}</span>
                    {result.parsed.evidenceHash && (
                      <>
                        {' · '}Hash:{' '}
                        <span className="font-mono text-slate-700">{result.parsed.evidenceHash}</span>
                      </>
                    )}
                  </div>
                  {submittedInput && (
                    <button
                      type="button"
                      onClick={handleCopyInput}
                      className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full glass-btn-ghost text-slate-700 text-[11px] font-medium"
                    >
                      {copiedInput ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Copy input</span>
                        </>
                      )}
                    </button>
                  )}
                </div>

                {submittedInput ? (
                  <pre className="w-full max-h-96 overflow-auto p-4 rounded-xl bg-white/75 border border-slate-200/80 font-mono text-[12px] text-slate-800 leading-relaxed whitespace-pre-wrap break-words">
                    {submittedInput}
                  </pre>
                ) : (
                  <div className="p-4 rounded-xl bg-slate-50/80 border border-slate-200/80 text-slate-500">
                    No original input text was saved for this record.
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
