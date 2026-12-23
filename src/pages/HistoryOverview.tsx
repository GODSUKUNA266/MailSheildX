import { useState } from 'react';
import { Download, LogIn, Search, Trash2 } from 'lucide-react';
import type { User } from 'firebase/auth';
import type { AnalysisHistoryItem, DashboardSummary } from '../types/analysis';
import {
  authorshipLabelMeta,
  buildCsvFromHistory,
  formatShortDate,
  pct,
  phishingLabelMeta,
  riskLevelMeta,
  triggerFileDownload,
} from '../utils/format';

interface HistoryOverviewProps {
  user: User | null;
  summary: DashboardSummary | null;
  items: AnalysisHistoryItem[];
  loading: boolean;
  onSignIn: () => void;
  onOpenItem: (id: number) => void;
  onDeleteItem: (id: number) => void;
}

export function HistoryOverview({
  user,
  summary,
  items,
  loading,
  onSignIn,
  onOpenItem,
  onDeleteItem,
}: HistoryOverviewProps) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('all');

  const filtered = items.filter((item) => {
    const matchesVerdict = filter === 'all' || item.phishingLabel === filter;
    const q = search.toLowerCase();
    const matchesSearch =
      !q ||
      item.subject.toLowerCase().includes(q) ||
      item.sender.toLowerCase().includes(q) ||
      item.senderDomain.toLowerCase().includes(q);
    return matchesVerdict && matchesSearch;
  });

  const handleExportCsv = () => {
    if (items.length === 0) return;
    triggerFileDownload(
      'mailsheildx-history.csv',
      buildCsvFromHistory(items),
      'text/csv;charset=utf-8',
    );
  };

  if (!user) {
    return (
      <div className="space-y-6">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[30px] font-display font-semibold tracking-tight text-slate-900">History</h1>
          <p className="text-sm text-slate-600">
            Saved email scans and summary counts are stored in PostgreSQL.
          </p>
        </div>
        <div className="glass-panel rounded-2xl p-12 text-center space-y-4">
          <p className="text-sm text-slate-600">
            Sign in with Google to save scans, view trends, and export CSV reports.
          </p>
          <button
            type="button"
            onClick={onSignIn}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium rounded-full glass-btn-dark"
          >
            <LogIn className="w-4 h-4" aria-hidden="true" />
            Sign in with Google
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[30px] font-display font-semibold tracking-tight text-slate-900">History</h1>
          <p className="text-sm text-slate-600">
            Summary stats and saved scans from your PostgreSQL workspace.
          </p>
        </div>
        {items.length > 0 && (
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-full glass-btn-ghost text-slate-700 self-start"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Export CSV
          </button>
        )}
      </div>

      {/* 4 Clean Summary Counts */}
      <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-300/40 glass-panel rounded-2xl overflow-hidden">
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Total Scanned</div>
          <div className="text-2xl font-mono font-semibold text-slate-900 tabular-nums mt-1">
            {loading ? '—' : (summary?.totalAnalyses ?? 0)}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Threat</div>
          <div className="text-2xl font-mono font-semibold text-red-700 tabular-nums mt-1">
            {loading ? '—' : (summary?.phishingCount ?? 0)}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Suspicious</div>
          <div className="text-2xl font-mono font-semibold text-amber-700 tabular-nums mt-1">
            {loading ? '—' : (summary?.suspiciousCount ?? 0)}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Secure</div>
          <div className="text-2xl font-mono font-semibold text-emerald-700 tabular-nums mt-1">
            {loading ? '—' : (summary?.legitimateCount ?? 0)}
          </div>
        </div>
      </div>

      {/* Search & Simple Verdict Filter */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search subject or sender…"
            className="w-full pl-10 pr-3.5 py-2 text-sm glass-input rounded-full text-slate-900 placeholder:text-slate-400"
          />
        </div>
        <div className="inline-flex items-center gap-1 p-1 glass-segmented rounded-full self-start">
          {([
            { id: 'all', label: 'All' },
            { id: 'phishing', label: 'Threat' },
            { id: 'suspicious', label: 'Suspicious' },
            { id: 'legitimate', label: 'Secure' },
          ]).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setFilter(opt.id)}
              className={`px-3.5 py-1.5 text-xs rounded-full transition-all whitespace-nowrap ${
                filter === opt.id
                  ? 'glass-tab-active font-semibold'
                  : 'text-slate-600 hover:text-slate-900 font-medium hover:bg-white/40'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      <section className="glass-panel rounded-2xl overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-500">Loading scans…</div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No saved scans yet. Run an analysis to populate your history.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="py-2.5 px-5 font-medium">Email</th>
                  <th className="py-2.5 px-4 font-medium">Threat</th>
                  <th className="py-2.5 px-4 font-medium">AI Writing</th>
                  <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                  <th className="py-2.5 px-5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filtered.map((item) => {
                  const pm = phishingLabelMeta(item.phishingLabel);
                  const am = authorshipLabelMeta(item.aiAuthorshipLabel);
                  const rm = riskLevelMeta(item.riskLevel);
                  return (
                    <tr key={item.id} className="hover:bg-slate-50">
                      <td className="py-3 px-5 max-w-[280px]">
                        <button
                          type="button"
                          onClick={() => onOpenItem(item.id)}
                          className="text-left block w-full hover:text-blue-700"
                        >
                          <div className="font-medium text-slate-900 truncate">{item.subject}</div>
                          <div className="text-[11px] text-slate-500 truncate">
                            {item.sender} · {formatShortDate(item.createdAt)}
                          </div>
                        </button>
                      </td>
                      <td className={`py-3 px-4 whitespace-nowrap ${pm.className}`}>
                        {pm.text} · {pct(item.phishingScore)}
                      </td>
                      <td className={`py-3 px-4 whitespace-nowrap ${am.className}`}>{am.text}</td>
                      <td className={`py-3 px-4 text-right font-mono tabular-nums ${rm.className}`}>
                        {item.riskScore}/100
                      </td>
                      <td className="py-3 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => onOpenItem(item.id)}
                            className="font-medium text-blue-700 hover:text-blue-800"
                          >
                            Open
                          </button>
                          <button
                            type="button"
                            aria-label={`Delete ${item.subject}`}
                            onClick={() => onDeleteItem(item.id)}
                            className="text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
