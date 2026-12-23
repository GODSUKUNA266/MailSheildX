import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { ArrowUpRight, Check, Loader2, RotateCcw, Upload } from 'lucide-react';
import type { User } from 'firebase/auth';
import type { EmailAnalysisResult, UserSettingsData } from '../types/analysis';
import type { SampleEmail } from '../analysis/samples';
import {
  analyzeEmailAndSave,
  analyzeEmailPreview,
  createReport,
  fetchSamples,
} from '../services/api';
import { AnalysisDetailView } from '../components/AnalysisDetailView';
import { ThreatCore3D, toThreatCoreState } from '../components/ThreatCore3D';
import { GlassTilt } from '../components/GlassTilt';
import { getSubmittedInputText, phishingLabelMeta } from '../utils/format';

interface EmailAnalyzerProps {
  user: User | null;
  settings: UserSettingsData | null;
  initialResult: EmailAnalysisResult | null;
  onAnalysisSaved: (result: EmailAnalysisResult) => void;
}

const SAMPLE_META: Record<string, string> = {
  'sample-human-phish': 'Threat · Credentials & spoofed attachment',
  'sample-ai-legit': 'Secure · Formal AI-assisted memo',
  'sample-ai-phish': 'Threat · Polished AI invoice lure',
  'sample-multilingual-te': 'Threat · Telugu KYC alert',
};

const ANALYSIS_CHECKS = [
  'Threat & social-engineering intent',
  'URL structure, shorteners & typosquatting',
  'SPF, DKIM, DMARC & sender alignment',
  'Independent AI-writing stylometry',
];

export function EmailAnalyzer({
  user,
  settings,
  initialResult,
  onAnalysisSaved,
}: EmailAnalyzerProps) {
  const [rawContent, setRawContent] = useState('');
  const [sourceFilename, setSourceFilename] = useState('pasted-email');
  const [useGemini, setUseGemini] = useState(Boolean(settings?.enableGeminiByDefault));
  const [samples, setSamples] = useState<SampleEmail[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EmailAnalysisResult | null>(initialResult);
  const [notice, setNotice] = useState<string | null>(null);
  const lastRestoredKeyRef = useRef<string | null>(null);

  useEffect(() => {
    setResult(initialResult);
    if (!initialResult) {
      lastRestoredKeyRef.current = null;
      return;
    }
    const recordKey = `${initialResult.id ?? 'unsaved'}:${initialResult.parsed.evidenceHash}`;
    if (recordKey === lastRestoredKeyRef.current) return;
    lastRestoredKeyRef.current = recordKey;

    const restoredInput = getSubmittedInputText(initialResult.parsed);
    if (restoredInput) {
      setRawContent(restoredInput);
    }
    if (initialResult.parsed.sourceFilename) {
      setSourceFilename(initialResult.parsed.sourceFilename);
    }
  }, [initialResult]);

  useEffect(() => {
    if (settings) setUseGemini(settings.enableGeminiByDefault);
  }, [settings]);

  useEffect(() => {
    fetchSamples().then(setSamples).catch(() => setSamples([]));
  }, []);

  const handleFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size === 0) {
      setError('The selected file is empty.');
      return;
    }
    if (file.size > 200_000) {
      setError('File exceeds the 200 KB upload limit.');
      return;
    }
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.eml') && !lower.endsWith('.txt') && !lower.endsWith('.html') && !lower.endsWith('.htm')) {
      setError('Please upload a .eml, .txt, or .html email file.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      if (!content.trim()) {
        setError('The selected file has no readable email text.');
        return;
      }
      setRawContent(content);
      setSourceFilename(file.name.slice(0, 120));
      setError(null);
      setNotice(`Loaded ${file.name}.`);
    };
    reader.onerror = () => {
      setError(`Could not read ${file.name}.`);
    };
    reader.readAsText(file);
  };

  const handleLoadSample = (sample: SampleEmail) => {
    setRawContent(sample.rawContent);
    setSourceFilename(sample.filename);
    setError(null);
    setNotice(`Loaded sample: ${sample.label}`);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (!rawContent.trim()) {
      setError('Paste an email or upload a .eml / .txt file first.');
      return;
    }

    setLoading(true);
    try {
      const payload = {
        rawContent,
        sourceFilename,
        phishingThreshold: settings?.phishingThreshold,
        suspiciousThreshold: settings?.suspiciousThreshold,
        useGemini,
      };
      const res = user
        ? await analyzeEmailAndSave(payload)
        : await analyzeEmailPreview(payload);

      lastRestoredKeyRef.current = `${res.id ?? 'unsaved'}:${res.parsed.evidenceHash}`;
      setResult(res);
      if (user) {
        onAnalysisSaved(res);
        setNotice('Saved to your History with full input.');
      } else {
        setNotice('Sign in to save results to your History.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze email.');
    } finally {
      setLoading(false);
    }
  };

  const handleSaveReportRecord = async (format: 'json' | 'markdown') => {
    if (!user || !result) return;
    try {
      await createReport({
        analysisId: result.id ?? null,
        title: `Report: ${result.parsed.subject.slice(0, 100)}`,
        reportType: 'single_email',
        format,
        summary: `${phishingLabelMeta(result.phishing.label).text.toUpperCase()} (${Math.round(result.phishing.probability * 100)}%) · Risk ${result.risk.score}/100`,
      });
    } catch {
      // non-blocking
    }
  };

  const handleClear = () => {
    lastRestoredKeyRef.current = null;
    setRawContent('');
    setSourceFilename('pasted-email');
    setResult(null);
    setError(null);
    setNotice(null);
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
        <div className="space-y-3 max-w-2xl">
          <h1 className="text-3xl sm:text-[36px] font-display font-semibold text-slate-900 leading-tight">
            Email threat analysis
          </h1>
          <p className="text-[15px] text-slate-600 leading-relaxed">
            Inspect headers, embedded links, and message wording to separate threat risk from AI-assisted writing.
          </p>
        </div>
        <div className="hidden md:block relative w-[300px] h-[220px] shrink-0">
          <ThreatCore3D
            threatState={toThreatCoreState(result?.phishing.label)}
            explode={0}
            cameraPreset="angle"
            compact
          />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-7 items-start">
        {/* Primary 3D liquid glass composer */}
        <GlassTilt maxTilt={1.6} className="lg:col-span-8 glass-panel rounded-2xl overflow-hidden">
          <form onSubmit={handleSubmit} className="p-6 sm:p-7 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b glass-divider">
              <label htmlFor="email-input" className="text-sm font-semibold text-slate-900">
                Message source
                {sourceFilename !== 'pasted-email' && (
                  <span className="ml-2 text-xs font-mono font-normal text-slate-500">
                    {sourceFilename}
                  </span>
                )}
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer whitespace-nowrap px-2.5 py-1 rounded-full hover:bg-white/70 transition-colors">
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Upload .eml / .txt</span>
                <input
                  type="file"
                  accept=".eml,.txt,.html,.htm"
                  onChange={handleFileUpload}
                  className="sr-only"
                />
              </label>
            </div>

            <textarea
              id="email-input"
              rows={11}
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              placeholder="Paste full email headers and body here (English, Hindi, or Telugu)..."
              className="w-full px-4 py-3.5 text-[13px] font-mono glass-input rounded-xl text-slate-900 placeholder:text-slate-400 leading-relaxed resize-y"
            />

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-1">
              <label className="inline-flex items-center gap-2.5 text-xs font-medium text-slate-700 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={useGemini}
                  onChange={(e) => setUseGemini(e.target.checked)}
                  className="w-4 h-4 accent-blue-700 rounded"
                />
                <span>Include deep semantic review</span>
              </label>

              <div className="flex items-center gap-2.5">
                {(rawContent || result) && (
                  <button
                    type="button"
                    onClick={handleClear}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-full glass-btn-ghost text-slate-700"
                  >
                    <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                    Clear
                  </button>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-6 py-2.5 text-sm font-medium rounded-full glass-btn-primary disabled:opacity-60 whitespace-nowrap"
                >
                  {loading && <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />}
                  <span>{loading ? 'Analyzing…' : 'Analyze Email'}</span>
                </button>
              </div>
            </div>
          </form>
        </GlassTilt>

        {/* Liquid glass reference stack */}
        <aside className="lg:col-span-4 space-y-5">
          {samples.length > 0 && (
            <div className="glass-panel rounded-2xl p-5 space-y-3">
              <h2 className="text-xs font-semibold text-slate-900">Sample messages</h2>
              <div className="space-y-2">
                {samples.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => handleLoadSample(s)}
                    className="w-full p-3 text-left flex items-start justify-between gap-3 rounded-xl bg-white/50 hover:bg-white/85 border border-white/75 transition-all duration-200 hover:-translate-y-0.5 hover:shadow-sm group"
                  >
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-slate-800 group-hover:text-blue-700 transition-colors truncate">
                        {s.label}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {SAMPLE_META[s.id] ?? s.filename}
                      </div>
                    </div>
                    <ArrowUpRight
                      className="w-4 h-4 text-slate-400 group-hover:text-blue-700 shrink-0 mt-0.5 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                      aria-hidden="true"
                    />
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="glass-panel rounded-2xl p-5 space-y-3">
            <h2 className="text-xs font-semibold text-slate-900">Included checks</h2>
            <ul className="space-y-2.5">
              {ANALYSIS_CHECKS.map((item) => (
                <li key={item} className="flex items-start gap-2.5 text-xs text-slate-600 leading-relaxed">
                  <Check className="w-3.5 h-3.5 text-blue-700 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>

      {error && (
        <div role="alert" className="glass-panel border-red-200/80 bg-red-50/75 rounded-2xl px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}

      {notice && !error && <div className="text-xs text-slate-600">{notice}</div>}

      {result && <AnalysisDetailView result={result} onSaveReport={handleSaveReportRecord} />}
    </div>
  );
}
