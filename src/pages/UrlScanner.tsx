import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Loader2, Link2, RotateCcw } from 'lucide-react';
import type { User } from 'firebase/auth';
import type { UrlScanResult } from '../types/analysis';
import { fetchUrlHistory, scanUrlsBatchPreview } from '../services/api';
import { formatShortDate, pct, riskLevelMeta } from '../utils/format';

interface UrlScannerProps {
  user: User | null;
}

const MAX_URLS = 50;

const SAMPLE_URLS = [
  'http://micros0ft-verify.xyz/login/reset',
  'http://192.168.10.22/chase/verify-account',
  'https://bit.ly/3xFakeVerify',
  'https://github.com/org/repo',
];

function parseUrlList(raw: string): string[] {
  const parts = raw
    .split(/[\r\n,;\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  return Array.from(new Set(parts));
}

export function UrlScanner({ user }: UrlScannerProps) {
  const [urlInput, setUrlInput] = useState('');
  const [scans, setScans] = useState<UrlScanResult[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [history, setHistory] = useState<
    Array<{
      id: number;
      defangedUrl: string;
      hostname: string;
      registeredDomain: string;
      riskScore: number;
      riskLevel: string;
      brandImpersonation: string;
      createdAt: string;
    }>
  >([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!user) {
      setHistory([]);
      return;
    }
    fetchUrlHistory().then(setHistory).catch(() => setHistory([]));
  }, [user]);

  const parsedUrls = useMemo(() => parseUrlList(urlInput), [urlInput]);
  const activeScan = scans[selectedIndex] ?? scans[0] ?? null;

  const handleScan = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (parsedUrls.length === 0) {
      setError('Enter one or more URLs (one per line, or separated by commas/spaces).');
      return;
    }

    const toScan = parsedUrls.slice(0, MAX_URLS);
    if (parsedUrls.length > MAX_URLS) {
      setNotice(`Scanning the first ${MAX_URLS} unique URLs (maximum per check).`);
    }

    setLoading(true);
    try {
      const results = await scanUrlsBatchPreview(toScan);
      setScans(results);
      setSelectedIndex(0);
      if (parsedUrls.length <= MAX_URLS) {
        setNotice(`Scanned ${results.length} unique URL${results.length === 1 ? '' : 's'}.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to scan URLs.');
    } finally {
      setLoading(false);
    }
  };

  const handleClear = () => {
    setUrlInput('');
    setScans([]);
    setSelectedIndex(0);
    setError(null);
    setNotice(null);
  };

  const handleAppendSample = (sample: string) => {
    setError(null);
    setUrlInput((prev) => {
      const existing = parseUrlList(prev);
      if (existing.includes(sample)) return prev;
      return prev.trim() ? `${prev.trim()}\n${sample}` : sample;
    });
  };

  const highCount = scans.filter((s) => s.riskLevel === 'critical' || s.riskLevel === 'high').length;
  const mediumCount = scans.filter((s) => s.riskLevel === 'medium').length;
  const lowCount = scans.filter((s) => s.riskLevel === 'low').length;

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-600">
        Inspect one or up to {MAX_URLS} URLs at once for structure anomalies, defanged display, entropy, and brand typosquatting without visiting external links.
      </p>

      <form onSubmit={handleScan} className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <label htmlFor="multi-url-input" className="text-slate-800 font-medium inline-flex items-center gap-1.5">
            <Link2 className="w-3.5 h-3.5 text-blue-700" aria-hidden="true" />
            URLs to check (one per line, comma, or space separated)
          </label>
          <span className="text-slate-500 tabular-nums">
            {parsedUrls.length} / {MAX_URLS} unique URL{parsedUrls.length === 1 ? '' : 's'}
          </span>
        </div>

        <textarea
          id="multi-url-input"
          rows={4}
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          placeholder={'http://micros0ft-verify.xyz/login/reset\nhttps://bit.ly/3xFakeVerify\nhttps://github.com/org/repo'}
          aria-label="URLs to scan"
          className="w-full px-3.5 py-2.5 text-xs font-mono glass-input rounded-xl text-slate-900 placeholder:text-slate-400 leading-relaxed"
        />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
            <button
              type="button"
              onClick={() => {
                setUrlInput(SAMPLE_URLS.join('\n'));
                setError(null);
              }}
              className="text-blue-700 hover:text-blue-800 font-medium hover:underline"
            >
              Load all 4 samples
            </button>
            {SAMPLE_URLS.map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => handleAppendSample(sample)}
                className="font-mono text-slate-500 hover:text-blue-700 hover:underline truncate max-w-[240px]"
              >
                + {sample.replace(/^https?:\/\//, '')}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {(urlInput || scans.length > 0) && (
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-full glass-btn-ghost text-slate-700 whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                Clear
              </button>
            )}
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 px-5 py-2 text-xs font-medium rounded-full glass-btn-primary disabled:opacity-50 whitespace-nowrap"
            >
              {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
              {parsedUrls.length > 1 ? `Scan ${Math.min(parsedUrls.length, MAX_URLS)} URLs` : 'Scan URL'}
            </button>
          </div>
        </div>
      </form>

      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg p-4 text-xs text-red-700">
          {error}
        </div>
      )}
      {notice && !error && <div className="text-xs text-slate-600">{notice}</div>}

      {scans.length > 1 && (
        <div className="space-y-4">
          <div className="grid grid-cols-3 divide-x divide-slate-300/40 glass-panel rounded-2xl overflow-hidden">
            <div className="px-5 py-4">
              <div className="text-xs text-slate-500 font-medium">High / Critical</div>
              <div className="text-2xl font-mono font-semibold text-red-700 tabular-nums mt-1">{highCount}</div>
            </div>
            <div className="px-5 py-4">
              <div className="text-xs text-slate-500 font-medium">Medium Risk</div>
              <div className="text-2xl font-mono font-semibold text-amber-700 tabular-nums mt-1">{mediumCount}</div>
            </div>
            <div className="px-5 py-4">
              <div className="text-xs text-slate-500 font-medium">Low Risk</div>
              <div className="text-2xl font-mono font-semibold text-emerald-700 tabular-nums mt-1">{lowCount}</div>
            </div>
          </div>

          <section className="glass-panel rounded-2xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="py-2.5 px-5 font-medium">Defanged URL</th>
                    <th className="py-2.5 px-4 font-medium">Domain</th>
                    <th className="py-2.5 px-4 font-medium">Brand Match</th>
                    <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                    <th className="py-2.5 px-5 font-medium text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {scans.map((row, idx) => {
                    const rm = riskLevelMeta(row.riskLevel);
                    const isSelected = idx === selectedIndex;
                    return (
                      <tr
                        key={`${row.rawUrl}-${idx}`}
                        onClick={() => setSelectedIndex(idx)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="py-2.5 px-5 font-mono text-slate-800 max-w-[300px] truncate">
                          {row.defangedUrl}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-600">{row.registeredDomain || '—'}</td>
                        <td className={`py-2.5 px-4 ${row.brandImpersonation ? 'text-red-700 font-medium' : 'text-slate-500'}`}>
                          {row.brandImpersonation ? `${row.brandImpersonation} (${pct(row.brandSimilarity)})` : '—'}
                        </td>
                        <td className={`py-2.5 px-4 text-right font-mono font-medium tabular-nums whitespace-nowrap ${rm.className}`}>
                          {Math.round(row.riskScore * 100)}/100 · {rm.text}
                        </td>
                        <td className="py-2.5 px-5 text-right">
                          <span className="text-blue-700 font-medium">{isSelected ? 'Viewing' : 'Inspect'}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {activeScan && (
        <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-200">
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs text-slate-500">
                {scans.length > 1 ? `Selected URL Details (${selectedIndex + 1}/${scans.length})` : 'Defanged URL (safe display)'}
              </div>
              <div className="font-mono text-sm text-slate-900 break-all">{activeScan.defangedUrl}</div>
            </div>
            <div className={`text-lg font-mono font-semibold tabular-nums shrink-0 ${riskLevelMeta(activeScan.riskLevel).className}`}>
              {Math.round(activeScan.riskScore * 100)}/100 · {riskLevelMeta(activeScan.riskLevel).text}
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
            <div>
              <div className="text-slate-500">Registered Domain</div>
              <div className="font-mono text-slate-900 mt-0.5 break-all">{activeScan.registeredDomain || 'N/A'}</div>
            </div>
            <div>
              <div className="text-slate-500">Subdomain Depth</div>
              <div className="font-mono tabular-nums text-slate-900 mt-0.5">{activeScan.subdomainDepth}</div>
            </div>
            <div>
              <div className="text-slate-500">Shannon Entropy</div>
              <div className="font-mono tabular-nums text-slate-900 mt-0.5">{activeScan.entropy}</div>
            </div>
            <div>
              <div className="text-slate-500">Brand Impersonation</div>
              <div className={`mt-0.5 font-medium ${activeScan.brandImpersonation ? 'text-red-700' : 'text-slate-700'}`}>
                {activeScan.brandImpersonation
                  ? `${activeScan.brandImpersonation} (${pct(activeScan.brandSimilarity)})`
                  : 'None detected'}
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-200 space-y-1.5">
            <div className="text-xs font-semibold text-slate-800">Detected Signals</div>
            <ul className="space-y-1 text-xs text-slate-700">
              {activeScan.signals.map((sig) => (
                <li key={sig}>· {sig}</li>
              ))}
            </ul>
          </div>
        </section>
      )}

      {/* History from PostgreSQL */}
      <section className="glass-panel rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b glass-divider">
          <h2 className="text-sm font-semibold text-slate-900">Extracted Email URL History (PostgreSQL)</h2>
        </div>
        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="py-2.5 px-5 font-medium">Defanged URL</th>
                  <th className="py-2.5 px-4 font-medium">Domain</th>
                  <th className="py-2.5 px-4 font-medium">Brand Match</th>
                  <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                  <th className="py-2.5 px-5 font-medium text-right">Scanned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {history.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-5 font-mono text-slate-800 max-w-[300px] truncate">
                      {row.defangedUrl}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600">{row.registeredDomain}</td>
                    <td className="py-2.5 px-4 text-slate-700">{row.brandImpersonation || '—'}</td>
                    <td className={`py-2.5 px-4 text-right font-mono font-medium tabular-nums ${riskLevelMeta(row.riskLevel as UrlScanResult['riskLevel']).className}`}>
                      {Math.round(row.riskScore * 100)}
                    </td>
                    <td className="py-2.5 px-5 text-right text-slate-500 tabular-nums whitespace-nowrap">
                      {formatShortDate(row.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="p-5 text-xs text-slate-600">
            {user
              ? 'No URLs extracted from saved email scans yet.'
              : 'Sign in with Google to view URL indicators persisted across your email analyses.'}
          </p>
        )}
      </section>
    </div>
  );
}
