import { useEffect, useState, type FormEvent } from 'react';
import { Loader2 } from 'lucide-react';
import type { User } from 'firebase/auth';
import type { AuthAnalysisResult, AuthCheckStatus } from '../types/analysis';
import { analyzeHeadersPreview, fetchAuthHistory } from '../services/api';
import { authStatusMeta, formatShortDate, pct } from '../utils/format';

interface AuthAnalysisProps {
  user: User | null;
}

const SAMPLE_HEADERS = `From: "Bank Security" <alerts@sbi-kyc-update.xyz>
Reply-To: support@fast-unlock.top
Return-Path: <bounce@mailer-relay.xyz>
Authentication-Results: mx.company.org; spf=fail smtp.mailfrom=mailer-relay.xyz; dkim=fail header.d=sbi-kyc-update.xyz; dmarc=fail p=reject
Received: from unknown [185.220.101.4] by mx.company.org with ESMTP`;

export function AuthAnalysis({ user }: AuthAnalysisProps) {
  const [rawHeaders, setRawHeaders] = useState('');
  const [result, setResult] = useState<AuthAnalysisResult | null>(null);
  const [hops, setHops] = useState<string[]>([]);
  const [history, setHistory] = useState<
    Array<{
      id: number;
      senderDomain: string;
      replyToDomain: string;
      spfStatus: string;
      dkimStatus: string;
      dmarcStatus: string;
      alignmentScore: number;
      createdAt: string;
    }>
  >([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!user) {
      setHistory([]);
      return;
    }
    fetchAuthHistory().then(setHistory).catch(() => setHistory([]));
  }, [user]);

  const handleAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    if (!rawHeaders.trim()) {
      setError('Paste raw RFC 5322 email headers to verify SPF, DKIM, DMARC, and domain alignment.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await analyzeHeadersPreview(rawHeaders);
      setResult(res.auth);
      setHops(res.receivedHops);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to parse headers.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-600">
        Check SPF, DKIM, DMARC, Reply-To, Return-Path alignment, and relay hops from raw email headers.
      </p>

      <form onSubmit={handleAnalyze} className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <label htmlFor="headers-input" className="text-xs font-medium text-slate-800">
            Raw Email Headers
          </label>
          <button
            type="button"
            onClick={() => setRawHeaders(SAMPLE_HEADERS)}
            className="text-xs font-medium text-blue-700 hover:text-blue-800 hover:underline"
          >
            Load spoofed header sample
          </button>
        </div>
        <textarea
          id="headers-input"
          rows={7}
          value={rawHeaders}
          onChange={(e) => setRawHeaders(e.target.value)}
          placeholder="Paste From, Reply-To, Return-Path, Authentication-Results, Received headers..."
          className="w-full px-3.5 py-2.5 text-xs font-mono glass-input rounded-xl text-slate-900 placeholder:text-slate-400"
        />
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 px-5 py-2 text-xs font-medium rounded-full glass-btn-primary disabled:opacity-50"
          >
            {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            Audit Headers
          </button>
        </div>
      </form>

      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg p-4 text-xs text-red-700">
          {error}
        </div>
      )}

      {result && (
        <section className="glass-panel rounded-2xl p-5 sm:p-6 space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs pb-4 border-b border-slate-200">
            <div>
              <div className="text-slate-500">SPF</div>
              <div className={`text-base font-semibold mt-0.5 ${authStatusMeta(result.spfStatus).className}`}>
                {authStatusMeta(result.spfStatus).text}
              </div>
            </div>
            <div>
              <div className="text-slate-500">DKIM</div>
              <div className={`text-base font-semibold mt-0.5 ${authStatusMeta(result.dkimStatus).className}`}>
                {authStatusMeta(result.dkimStatus).text}
              </div>
            </div>
            <div>
              <div className="text-slate-500">DMARC</div>
              <div className={`text-base font-semibold mt-0.5 ${authStatusMeta(result.dmarcStatus).className}`}>
                {authStatusMeta(result.dmarcStatus).text}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Alignment Score</div>
              <div className="text-base font-mono font-semibold tabular-nums text-slate-900 mt-0.5">
                {pct(result.alignmentScore)}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div>
              <div className="text-slate-500">From Domain</div>
              <div className="font-mono text-slate-900 mt-0.5">{result.senderDomain || 'Not parsed'}</div>
            </div>
            <div>
              <div className="text-slate-500">Reply-To Domain</div>
              <div className={`font-mono mt-0.5 ${result.replyToMismatch ? 'text-red-700 font-medium' : 'text-slate-900'}`}>
                {result.replyToDomain || 'Not present'}
                {result.replyToMismatch ? ' (mismatch)' : ''}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Return-Path Domain</div>
              <div className={`font-mono mt-0.5 ${result.returnPathMismatch ? 'text-amber-700 font-medium' : 'text-slate-900'}`}>
                {result.returnPathDomain || 'Not present'}
                {result.returnPathMismatch ? ' (mismatch)' : ''}
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-200 space-y-1.5 text-xs">
            <div className="font-semibold text-slate-900">{result.summary}</div>
            {result.anomalies.map((a) => (
              <div key={a} className="text-slate-600">· {a}</div>
            ))}
          </div>

          {hops.length > 0 && (
            <div className="pt-2 border-t border-slate-200 space-y-1.5">
              <div className="text-xs font-semibold text-slate-800">Received Relay Hops ({hops.length})</div>
              {hops.map((h, i) => (
                <div key={i} className="text-[11px] font-mono text-slate-600 break-all">
                  {i + 1}. {h}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      <section className="glass-panel rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b glass-divider">
          <h2 className="text-sm font-semibold text-slate-900">Authentication Check History (PostgreSQL)</h2>
        </div>
        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="py-2.5 px-5 font-medium">Sender Domain</th>
                  <th className="py-2.5 px-4 font-medium">SPF</th>
                  <th className="py-2.5 px-4 font-medium">DKIM</th>
                  <th className="py-2.5 px-4 font-medium">DMARC</th>
                  <th className="py-2.5 px-4 font-medium text-right">Alignment</th>
                  <th className="py-2.5 px-5 font-medium text-right">Checked</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {history.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-5 font-mono text-slate-800">{row.senderDomain || '—'}</td>
                    <td className={`py-2.5 px-4 font-medium ${authStatusMeta(row.spfStatus as AuthCheckStatus).className}`}>
                      {authStatusMeta(row.spfStatus as AuthCheckStatus).text}
                    </td>
                    <td className={`py-2.5 px-4 font-medium ${authStatusMeta(row.dkimStatus as AuthCheckStatus).className}`}>
                      {authStatusMeta(row.dkimStatus as AuthCheckStatus).text}
                    </td>
                    <td className={`py-2.5 px-4 font-medium ${authStatusMeta(row.dmarcStatus as AuthCheckStatus).className}`}>
                      {authStatusMeta(row.dmarcStatus as AuthCheckStatus).text}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-800">
                      {pct(row.alignmentScore)}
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
              ? 'No header audits recorded yet from saved email analyses.'
              : 'Sign in with Google to view persisted SPF/DKIM/DMARC records.'}
          </p>
        )}
      </section>
    </div>
  );
}
