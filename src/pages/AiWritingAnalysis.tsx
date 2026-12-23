import { useState, type FormEvent } from 'react';
import { Loader2, Info } from 'lucide-react';
import type { AuthorshipResult, LanguageDetectionResult } from '../types/analysis';
import { analyzeAiWritingPreview } from '../services/api';
import { authorshipLabelMeta, pct } from '../utils/format';

const AI_SAMPLE_TEXT = `Dear team,

I am writing to provide a comprehensive summary of our Q4 engineering roadmap and outline the key takeaways from Monday's planning session. Furthermore, we are committed to ensuring a seamless transition as we finalize deliverables across the platform.

Please note the following priorities moving forward:
- Finalize accessibility refinements across the primary analytics dashboard
- Streamline automated unit test execution within the deployment pipeline
- Publish updated developer documentation to align with the latest schema changes

Additionally, should you have any questions regarding milestone ownership, do not hesitate to reach out during Thursday's office hours. Thank you for your understanding and ongoing dedication.

Best regards,
Engineering Operations`;

const HUMAN_SAMPLE_TEXT = `Hey Sam,

Just wrapped the review! Honestly the layout feels way cleaner now — only snag I ran into is the date picker jumping a bit on narrow phones. I'm grabbing coffee after standup, wanna pair on it for 10 mins?

Thanks,
Priya`;

export function AiWritingAnalysis() {
  const [text, setText] = useState('');
  const [result, setResult] = useState<{
    authorship: AuthorshipResult;
    language: LanguageDetectionResult;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!text.trim()) {
      setError('Paste email prose to run stylometric authorship estimation.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeAiWritingPreview(text);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze writing style.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-600">
        Independent writing-style estimate. AI-assisted prose is not automatically a threat, and human emails can still be malicious.
      </p>

      <form onSubmit={handleSubmit} className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="authorship-input" className="text-xs font-medium text-slate-800">
            Email Body Text
          </label>
          <div className="flex items-center gap-3 text-xs font-medium">
            <button type="button" onClick={() => setText(AI_SAMPLE_TEXT)} className="text-blue-700 hover:text-blue-800 hover:underline">
              Load polished AI sample
            </button>
            <button type="button" onClick={() => setText(HUMAN_SAMPLE_TEXT)} className="text-emerald-700 hover:text-emerald-800 hover:underline">
              Load casual human sample
            </button>
          </div>
        </div>
        <textarea
          id="authorship-input"
          rows={9}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste at least 50 words for more reliable sentence-length variance and lexical diversity estimation..."
          className="w-full px-3.5 py-2.5 text-sm glass-input rounded-xl text-slate-900 placeholder:text-slate-400 leading-relaxed"
        />
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 px-5 py-2 text-xs font-medium rounded-full glass-btn-primary disabled:opacity-50"
          >
            {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            Estimate Authorship
          </button>
        </div>
      </form>

      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg p-4 text-xs text-red-700">
          {error}
        </div>
      )}

      {result && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-300/40 glass-panel rounded-2xl overflow-hidden">
            <div className="p-5 space-y-1.5">
              <div className="text-xs text-slate-500 font-medium">Estimation</div>
              <div className={`text-2xl font-display font-semibold tracking-tight ${authorshipLabelMeta(result.authorship.prediction).className}`}>
                {authorshipLabelMeta(result.authorship.prediction).text}
              </div>
              <div className="text-xs text-slate-600 capitalize">
                {result.authorship.confidence} confidence · {result.language.displayName}
              </div>
            </div>
            <div className="p-5 space-y-1.5">
              <div className="text-xs text-slate-500 font-medium">AI-Writing Likelihood</div>
              <div className="text-2xl font-mono font-semibold tabular-nums text-blue-700">
                {pct(result.authorship.ai_writing_likelihood)}
              </div>
              <div className="h-1.5 bg-slate-200/70 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-blue-500 to-blue-700 rounded-full"
                  style={{ width: `${Math.round(result.authorship.ai_writing_likelihood * 100)}%` }}
                />
              </div>
            </div>
            <div className="p-5 space-y-1.5">
              <div className="text-xs text-slate-500 font-medium">Human-Writing Likelihood</div>
              <div className="text-2xl font-mono font-semibold tabular-nums text-emerald-700">
                {pct(result.authorship.human_writing_likelihood)}
              </div>
              <div className="h-1.5 bg-slate-200/70 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-emerald-400 to-emerald-600 rounded-full"
                  style={{ width: `${Math.round(result.authorship.human_writing_likelihood * 100)}%` }}
                />
              </div>
            </div>
          </div>

          <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Stylometric Feature Vector</h2>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
              <div>
                <div className="text-slate-500">Word Count</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.wordCount}</div>
              </div>
              <div>
                <div className="text-slate-500">Avg Sentence Length</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.avgSentenceLength} words</div>
              </div>
              <div>
                <div className="text-slate-500">Sentence Length Std Dev</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.sentenceLengthStdDev}</div>
              </div>
              <div>
                <div className="text-slate-500">Burstiness Index</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.burstinessIndex}</div>
              </div>
              <div>
                <div className="text-slate-500">Lexical Diversity (TTR)</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.typeTokenRatio}</div>
              </div>
              <div>
                <div className="text-slate-500">Hapax Ratio</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.hapaxRatio}</div>
              </div>
              <div>
                <div className="text-slate-500">Word Entropy</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.wordEntropy} bits</div>
              </div>
              <div>
                <div className="text-slate-500">Discourse Markers</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.discourseMarkerCount}</div>
              </div>
              <div>
                <div className="text-slate-500">Contraction Ratio</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{pct(result.authorship.stylometry.contractionRatio)}</div>
              </div>
              <div>
                <div className="text-slate-500">Bullet Line Ratio</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{pct(result.authorship.stylometry.bulletLineRatio)}</div>
              </div>
              <div>
                <div className="text-slate-500">Avg Word Length</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.avgWordLength} chars</div>
              </div>
              <div>
                <div className="text-slate-500">Repeat Bigram Ratio</div>
                <div className="font-mono tabular-nums text-slate-900 font-medium mt-0.5">{result.authorship.stylometry.repeatBigramRatio}</div>
              </div>
            </div>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-2.5">
              <h2 className="text-sm font-semibold text-slate-900">Supporting Indicators</h2>
              <ul className="space-y-1.5 text-xs text-slate-700 leading-relaxed">
                {result.authorship.supporting_indicators.length > 0 ? (
                  result.authorship.supporting_indicators.map((ind) => <li key={ind}>· {ind}</li>)
                ) : (
                  <li className="text-slate-500">Insufficient stylometric signal to highlight strong indicators.</li>
                )}
              </ul>
            </section>

            <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-2.5">
              <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                <Info className="w-4 h-4 text-blue-700" aria-hidden="true" />
                Uncertainty & Limitations
              </div>
              <ul className="space-y-1.5 text-xs text-slate-600 leading-relaxed">
                {result.authorship.limitations.map((lim) => (
                  <li key={lim}>· {lim}</li>
                ))}
              </ul>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
