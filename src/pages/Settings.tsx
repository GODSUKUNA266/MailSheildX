import { useEffect, useState, type FormEvent } from 'react';
import { Loader2, LogIn, Save } from 'lucide-react';
import type { User } from 'firebase/auth';
import type { UserSettingsData } from '../types/analysis';
import { saveSettings } from '../services/api';

interface SettingsProps {
  user: User | null;
  settings: UserSettingsData | null;
  onSignIn: () => void;
  onSettingsUpdated: (next: UserSettingsData) => void;
}

const DEFAULT_SETTINGS: UserSettingsData = {
  phishingThreshold: 0.65,
  suspiciousThreshold: 0.4,
  enableGeminiByDefault: false,
  defaultLanguageFilter: 'all',
  retainEvidenceText: true,
};

export function Settings({ user, settings, onSignIn, onSettingsUpdated }: SettingsProps) {
  const [form, setForm] = useState<UserSettingsData>(settings ?? DEFAULT_SETTINGS);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (settings) setForm(settings);
  }, [settings]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (form.suspiciousThreshold >= form.phishingThreshold) {
      setError('Suspicious threshold must be lower than the threat threshold.');
      return;
    }
    if (!user) {
      setError('Sign in with Google to save preferences to PostgreSQL.');
      return;
    }
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      const updated = await saveSettings(form);
      onSettingsUpdated(updated);
      setMessage('Settings saved to PostgreSQL.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6 max-w-2xl">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-[28px] font-display font-semibold tracking-tight text-slate-900">
          Settings
        </h1>
        <p className="text-sm text-slate-600">
          Configure classification decision thresholds, evidence retention privacy, and default analysis behavior.
        </p>
      </div>

      {!user && (
        <div className="glass-panel rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <p className="text-xs text-slate-600">
            Sign in with Google to persist threshold and privacy settings to your PostgreSQL account.
          </p>
          <button
            type="button"
            onClick={onSignIn}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-full glass-btn-dark shrink-0"
          >
            <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
            Sign in
          </button>
        </div>
      )}

      <form onSubmit={handleSubmit} className="glass-panel rounded-2xl p-6 space-y-5">
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <label htmlFor="phish-th" className="text-slate-800 font-medium">
              Threat Classification Threshold
            </label>
            <span className="font-mono font-semibold tabular-nums text-red-700">
              {Math.round(form.phishingThreshold * 100)}%
            </span>
          </div>
          <input
            id="phish-th"
            type="range"
            min={0.45}
            max={0.95}
            step={0.05}
            value={form.phishingThreshold}
            onChange={(e) => setForm((f) => ({ ...f, phishingThreshold: Number(e.target.value) }))}
            className="w-full accent-blue-700"
          />
          <p className="text-[11px] text-slate-500">
            Emails scoring at or above this probability are classified as Threat.
          </p>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <label htmlFor="susp-th" className="text-slate-800 font-medium">
              Suspicious Review Threshold
            </label>
            <span className="font-mono font-semibold tabular-nums text-amber-700">
              {Math.round(form.suspiciousThreshold * 100)}%
            </span>
          </div>
          <input
            id="susp-th"
            type="range"
            min={0.15}
            max={0.75}
            step={0.05}
            value={form.suspiciousThreshold}
            onChange={(e) => setForm((f) => ({ ...f, suspiciousThreshold: Number(e.target.value) }))}
            className="w-full accent-blue-700"
          />
          <p className="text-[11px] text-slate-500">
            Emails between this threshold and the threat threshold are flagged Suspicious.
          </p>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="lang-filter" className="text-xs text-slate-800 font-medium">
            Default Language Filter
          </label>
          <select
            id="lang-filter"
            value={form.defaultLanguageFilter}
            onChange={(e) => setForm((f) => ({ ...f, defaultLanguageFilter: e.target.value }))}
            className="w-full px-3.5 py-2 text-xs glass-input rounded-xl text-slate-900"
          >
            <option value="all">All Languages</option>
            <option value="en">English</option>
            <option value="hi">Hindi</option>
            <option value="te">Telugu</option>
            <option value="mixed">Mixed Script</option>
          </select>
        </div>

        <label className="flex items-start gap-2.5 text-xs text-slate-600 cursor-pointer">
          <input
            type="checkbox"
            checked={form.enableGeminiByDefault}
            onChange={(e) => setForm((f) => ({ ...f, enableGeminiByDefault: e.target.checked }))}
            className="mt-0.5 accent-blue-700"
          />
          <span>
            <span className="font-medium text-slate-900 block">Enable Gemini deep semantic review by default</span>
            <span className="text-slate-500">Automatically appends server-side contextual review during email scans.</span>
          </span>
        </label>

        <label className="flex items-start gap-2.5 text-xs text-slate-600 cursor-pointer">
          <input
            type="checkbox"
            checked={form.retainEvidenceText}
            onChange={(e) => setForm((f) => ({ ...f, retainEvidenceText: e.target.checked }))}
            className="mt-0.5 accent-blue-700"
          />
          <span>
            <span className="font-medium text-slate-900 block">Retain email body preview in PostgreSQL</span>
            <span className="text-slate-500">Disable to store only cryptographic fingerprints, verdicts, and extracted indicators.</span>
          </span>
        </label>

        {error && <div role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2">{error}</div>}
        {message && <div className="text-xs text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-md px-3 py-2">{message}</div>}

        <div className="pt-2">
          <button
            type="submit"
            disabled={saving || !user}
            className="inline-flex items-center gap-2 px-5 py-2 text-xs font-medium rounded-full glass-btn-primary disabled:opacity-50"
          >
            {saving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}
            Save Settings
          </button>
        </div>
      </form>
    </div>
  );
}
