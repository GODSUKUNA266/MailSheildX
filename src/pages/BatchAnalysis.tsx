import { useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import { FileText, Link2, Loader2, Play, Trash2, Upload, X } from 'lucide-react';
import type { User } from 'firebase/auth';
import type { EmailAnalysisResult } from '../types/analysis';
import { batchAndSave, batchPreview, fetchSamples } from '../services/api';
import { authorshipLabelMeta, pct, phishingLabelMeta, riskLevelMeta } from '../utils/format';

const MAX_BATCH_FILES = 25;
const MAX_FILE_BYTES = 150_000;
const MAX_FILENAME_LEN = 120;
const ALLOWED_EXTENSIONS = ['.eml', '.txt', '.html', '.htm'];

interface QueuedEmail {
  id: string;
  sourceFilename: string;
  rawContent: string;
  sourceType: 'file' | 'text' | 'sample';
}

interface BatchAnalysisProps {
  user: User | null;
  onSelectResult: (result: EmailAnalysisResult) => void;
  onBatchSaved: () => void;
  onOpenUrlChecker?: () => void;
}

function hasAllowedExtension(filename: string): boolean {
  const lower = filename.toLowerCase();
  return ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function formatSizeLabel(charCount: number): string {
  if (charCount < 1024) return `${charCount} B`;
  return `${(charCount / 1024).toFixed(1)} KB`;
}

export function BatchAnalysis({
  user,
  onSelectResult,
  onBatchSaved,
  onOpenUrlChecker,
}: BatchAnalysisProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [batchName, setBatchName] = useState('Security Triage Batch');
  const [queue, setQueue] = useState<QueuedEmail[]>([]);
  const [results, setResults] = useState<EmailAnalysisResult[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [readingFiles, setReadingFiles] = useState(false);
  const [showTextInput, setShowTextInput] = useState(false);
  const [textLabel, setTextLabel] = useState('');
  const [pastedText, setPastedText] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const ingestFiles = async (incoming: File[]) => {
    if (incoming.length === 0) return;

    setError(null);
    setNotice(null);

    const remainingSlots = MAX_BATCH_FILES - queue.length;
    if (remainingSlots <= 0) {
      setError(`Batch queue is full (maximum ${MAX_BATCH_FILES} items). Remove an item or clear the queue to add more.`);
      return;
    }

    setReadingFiles(true);
    const added: QueuedEmail[] = [];
    const skipped: string[] = [];

    try {
      for (const file of incoming) {
        if (added.length >= remainingSlots) {
          skipped.push(`${file.name} (batch limit of ${MAX_BATCH_FILES} reached)`);
          continue;
        }
        if (!hasAllowedExtension(file.name)) {
          skipped.push(`${file.name} (use .eml, .txt, or .html)`);
          continue;
        }
        if (file.size === 0) {
          skipped.push(`${file.name} (file is empty)`);
          continue;
        }
        if (file.size > MAX_FILE_BYTES) {
          skipped.push(`${file.name} (exceeds 150 KB limit)`);
          continue;
        }

        let text: string;
        try {
          text = await file.text();
        } catch {
          skipped.push(`${file.name} (could not read file)`);
          continue;
        }

        if (text.includes('\u0000')) {
          skipped.push(`${file.name} (binary file not supported)`);
          continue;
        }
        if (!text.trim()) {
          skipped.push(`${file.name} (contains only whitespace)`);
          continue;
        }
        if (text.length > MAX_FILE_BYTES) {
          skipped.push(`${file.name} (exceeds 150,000 character limit)`);
          continue;
        }

        added.push({
          id: `${file.name}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          sourceFilename: file.name.slice(0, MAX_FILENAME_LEN),
          rawContent: text,
          sourceType: 'file',
        });
      }

      if (added.length > 0) {
        setQueue((prev) => [...prev, ...added].slice(0, MAX_BATCH_FILES));
        setNotice(
          `Added ${added.length} file${added.length === 1 ? '' : 's'} to the queue (${Math.min(
            MAX_BATCH_FILES,
            queue.length + added.length,
          )}/${MAX_BATCH_FILES}).`,
        );
      }

      if (skipped.length > 0) {
        const preview = skipped.slice(0, 4).join(', ');
        const extra = skipped.length > 4 ? ` and ${skipped.length - 4} more` : '';
        setError(`Skipped ${skipped.length} file${skipped.length === 1 ? '' : 's'}: ${preview}${extra}.`);
      }
    } finally {
      setReadingFiles(false);
    }
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files ? Array.from(e.target.files) : [];
    e.target.value = '';
    await ingestFiles(selected);
  };

  const handleAddText = () => {
    setError(null);
    setNotice(null);

    if (!pastedText.trim()) {
      setError('Paste email text (or multiple emails separated by a line with ---) first.');
      return;
    }

    const remainingSlots = MAX_BATCH_FILES - queue.length;
    if (remainingSlots <= 0) {
      setError(`Batch queue is full (maximum ${MAX_BATCH_FILES} items). Remove an item or clear the queue first.`);
      return;
    }

    // Split multiple pasted emails separated by a standalone "---" line
    const blocks = pastedText
      .split(/\r?\n\s*---+\s*\r?\n/)
      .map((b) => b.trim())
      .filter(Boolean);

    if (blocks.length === 0) {
      setError('No readable text found to add.');
      return;
    }

    const added: QueuedEmail[] = [];
    const skipped: string[] = [];
    const baseLabel = textLabel.trim();

    blocks.forEach((block, idx) => {
      if (added.length >= remainingSlots) {
        skipped.push(`Text #${idx + 1} (batch limit of ${MAX_BATCH_FILES} reached)`);
        return;
      }
      if (block.length > MAX_FILE_BYTES) {
        skipped.push(`Text #${idx + 1} (exceeds 150,000 character limit)`);
        return;
      }
      const indexNumber = queue.length + added.length + 1;
      const name = baseLabel
        ? blocks.length > 1
          ? `${baseLabel} #${idx + 1}`
          : baseLabel
        : `Pasted Email #${indexNumber}`;

      added.push({
        id: `text-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 8)}`,
        sourceFilename: name.slice(0, MAX_FILENAME_LEN),
        rawContent: block,
        sourceType: 'text',
      });
    });

    if (added.length > 0) {
      setQueue((prev) => [...prev, ...added].slice(0, MAX_BATCH_FILES));
      setPastedText('');
      setTextLabel('');
      setShowTextInput(false);
      setNotice(
        `Added ${added.length} text item${added.length === 1 ? '' : 's'} to the queue (${Math.min(
          MAX_BATCH_FILES,
          queue.length + added.length,
        )}/${MAX_BATCH_FILES}).`,
      );
    }

    if (skipped.length > 0) {
      setError(`Skipped ${skipped.length} item${skipped.length === 1 ? '' : 's'}: ${skipped.slice(0, 3).join(', ')}.`);
    }
  };

  const handleDragOver = (e: DragEvent<HTMLElement>) => {
    e.preventDefault();
    if (!isDragging) setIsDragging(true);
  };

  const handleDragLeave = (e: DragEvent<HTMLElement>) => {
    e.preventDefault();
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
      setIsDragging(false);
    }
  };

  const handleDrop = async (e: DragEvent<HTMLElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const dropped = Array.from(e.dataTransfer.files);
    await ingestFiles(dropped);
  };

  const handleLoadAllSamples = async () => {
    setError(null);
    setNotice(null);
    try {
      const samples = await fetchSamples();
      setQueue(
        samples.map((s) => ({
          id: s.id,
          sourceFilename: s.filename.slice(0, MAX_FILENAME_LEN),
          rawContent: s.rawContent,
          sourceType: 'sample',
        })),
      );
      setNotice(`Loaded ${samples.length} test emails into the batch queue.`);
    } catch {
      setError('Failed to load sample emails.');
    }
  };

  const handleClearQueue = () => {
    setQueue([]);
    setResults([]);
    setError(null);
    setNotice(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleRunBatch = async () => {
    if (queue.length === 0) {
      setError('Add files, paste email text, or load test samples first.');
      return;
    }
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const items = queue.map((q) => ({
        rawContent: q.rawContent,
        sourceFilename: q.sourceFilename.slice(0, MAX_FILENAME_LEN),
      }));
      if (user) {
        const res = await batchAndSave(batchName.trim() || 'Batch Scan', items);
        setResults(res.results);
        onBatchSaved();
        setNotice(`Processed and saved ${res.results.length} email(s) to PostgreSQL.`);
      } else {
        const res = await batchPreview(batchName.trim() || 'Batch Scan', items);
        setResults(res);
        setNotice(`Processed ${res.length} email(s) in preview mode. Sign in to save batches to History.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Batch analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  const phishingCount = results.filter((r) => r.phishing.label === 'phishing').length;
  const suspiciousCount = results.filter((r) => r.phishing.label === 'suspicious').length;
  const legitimateCount = results.filter((r) => r.phishing.label === 'legitimate').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[28px] font-display font-semibold tracking-tight text-slate-900">
            Batch Analysis
          </h1>
          <p className="text-sm text-slate-600">
            Upload files or paste email text to scan up to {MAX_BATCH_FILES} messages together.
          </p>
        </div>
        {onOpenUrlChecker && (
          <button
            type="button"
            onClick={onOpenUrlChecker}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:text-blue-800 hover:underline self-start sm:self-auto whitespace-nowrap"
          >
            <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
            Checking multiple URLs only?
          </button>
        )}
      </div>

      <section
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`glass-panel rounded-2xl p-5 sm:p-6 space-y-4 transition-all ${
          isDragging ? 'ring-2 ring-blue-500/60 bg-blue-50/50' : ''
        }`}
      >
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <label className="flex flex-col flex-1 gap-1.5 min-w-0">
            <span className="text-xs font-medium text-slate-800">Batch Label</span>
            <input
              type="text"
              value={batchName}
              onChange={(e) => setBatchName(e.target.value)}
              className="w-full max-w-md px-3.5 py-2 text-sm glass-input rounded-xl text-slate-900"
            />
          </label>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept=".eml,.txt,.html,.htm"
              onChange={handleFileChange}
              className="hidden"
              aria-hidden="true"
            />
            <button
              type="button"
              disabled={readingFiles || queue.length >= MAX_BATCH_FILES}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-full glass-btn-ghost text-slate-700 disabled:opacity-50 whitespace-nowrap"
            >
              {readingFiles ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              Add Files
            </button>
            <button
              type="button"
              onClick={() => setShowTextInput((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-full transition-all whitespace-nowrap ${
                showTextInput
                  ? 'glass-tab-active text-blue-700 font-semibold'
                  : 'glass-btn-ghost text-slate-700'
              }`}
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              Add Text
            </button>
            <button
              type="button"
              onClick={handleLoadAllSamples}
              className="px-3.5 py-2 text-xs font-medium rounded-full glass-btn-ghost text-slate-700 whitespace-nowrap"
            >
              Load Test Samples
            </button>
            <button
              type="button"
              disabled={loading || queue.length === 0}
              onClick={handleRunBatch}
              className="inline-flex items-center gap-1.5 px-5 py-2 text-xs font-medium rounded-full glass-btn-primary disabled:opacity-50 whitespace-nowrap"
            >
              {loading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              Run Batch ({queue.length})
            </button>
          </div>
        </div>

        {/* Inline Add Text panel */}
        {showTextInput && (
          <div className="border border-slate-200 bg-slate-50 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700">
                Paste email text (separate multiple emails with a line containing <code className="font-mono text-blue-700 bg-blue-50 px-1 rounded">---</code>)
              </span>
              <button
                type="button"
                onClick={() => setShowTextInput(false)}
                aria-label="Close text input"
                className="text-slate-500 hover:text-slate-800"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
            <input
              type="text"
              value={textLabel}
              onChange={(e) => setTextLabel(e.target.value)}
              placeholder="Optional label (e.g. Vendor Invoice)"
              className="w-full max-w-sm px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/15"
            />
            <textarea
              rows={6}
              value={pastedText}
              onChange={(e) => setPastedText(e.target.value)}
              placeholder={'From: alert@example-verify.xyz\nSubject: Urgent password reset\n\nVerify now at http://example-verify.xyz/login\n---\nFrom: colleague@company.org\nSubject: Weekly update\n\nHi team, here is our weekly summary.'}
              aria-label="Paste email text for batch"
              className="w-full px-3 py-2 text-xs font-mono bg-white border border-slate-300 rounded-md text-slate-800 placeholder:text-slate-400 focus:outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/15 leading-relaxed"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setPastedText('');
                  setTextLabel('');
                  setShowTextInput(false);
                }}
                className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleAddText}
                className="px-4 py-1.5 text-xs font-medium rounded-full glass-btn-primary"
              >
                Add to Queue
              </button>
            </div>
          </div>
        )}

        {queue.length === 0 ? (
          <div className="border border-dashed border-slate-300/80 bg-white/40 rounded-xl px-4 py-7 text-center text-xs text-slate-600">
            Drop <span className="font-mono text-slate-800 font-medium">.eml</span>,{' '}
            <span className="font-mono text-slate-800 font-medium">.txt</span>, or{' '}
            <span className="font-mono text-slate-800 font-medium">.html</span> files here, click{' '}
            <span className="text-slate-900 font-medium">Add Files</span>, click{' '}
            <span className="text-slate-900 font-medium">Add Text</span>, or load the test samples above.
            <div className="text-[11px] text-slate-500 mt-1">Max {MAX_BATCH_FILES} items · 150 KB each</div>
          </div>
        ) : (
          <div className="border-t border-slate-200 pt-3 space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-600">
              <span>
                Queued {queue.length} / {MAX_BATCH_FILES} item{queue.length === 1 ? '' : 's'}
              </span>
              <button
                type="button"
                onClick={handleClearQueue}
                className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
                Clear queue
              </button>
            </div>
            <div className="divide-y divide-slate-200 max-h-64 overflow-y-auto">
              {queue.map((item) => (
                <div key={item.id} className="py-2 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0 flex items-center gap-2">
                    <span className="font-mono text-slate-800 truncate">{item.sourceFilename}</span>
                    <span className="text-[11px] text-slate-500 shrink-0 capitalize">
                      {item.sourceType}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-slate-500 tabular-nums">
                      {formatSizeLabel(item.rawContent.length)}
                    </span>
                    <button
                      type="button"
                      aria-label={`Remove ${item.sourceFilename}`}
                      onClick={() => setQueue((prev) => prev.filter((q) => q.id !== item.id))}
                      className="text-slate-400 hover:text-red-600"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg p-4 text-xs text-red-700">
          {error}
        </div>
      )}
      {notice && <div className="text-xs text-slate-600">{notice}</div>}

      {results.length > 0 && (
        <div className="space-y-4">
          <div className="grid grid-cols-3 divide-x divide-slate-300/40 glass-panel rounded-2xl overflow-hidden">
            <div className="px-5 py-4">
              <div className="text-xs font-medium text-slate-500">Threat</div>
              <div className="text-2xl font-mono font-semibold text-red-700 tabular-nums mt-1">{phishingCount}</div>
            </div>
            <div className="px-5 py-4">
              <div className="text-xs font-medium text-slate-500">Suspicious</div>
              <div className="text-2xl font-mono font-semibold text-amber-700 tabular-nums mt-1">{suspiciousCount}</div>
            </div>
            <div className="px-5 py-4">
              <div className="text-xs font-medium text-slate-500">Secure</div>
              <div className="text-2xl font-mono font-semibold text-emerald-700 tabular-nums mt-1">{legitimateCount}</div>
            </div>
          </div>

          <section className="glass-panel rounded-2xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="py-2.5 px-5 font-medium">File / Subject</th>
                    <th className="py-2.5 px-4 font-medium">Language</th>
                    <th className="py-2.5 px-4 font-medium">Threat Verdict</th>
                    <th className="py-2.5 px-4 font-medium">AI Authorship</th>
                    <th className="py-2.5 px-4 font-medium text-right">Risk</th>
                    <th className="py-2.5 px-5 font-medium text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {results.map((r, idx) => {
                    const pm = phishingLabelMeta(r.phishing.label);
                    const am = authorshipLabelMeta(r.authorship.prediction);
                    const rm = riskLevelMeta(r.risk.level);
                    return (
                      <tr key={`${r.parsed.evidenceHash}-${idx}`} className="hover:bg-slate-50">
                        <td className="py-3 px-5 max-w-[280px]">
                          <div className="text-slate-900 font-medium truncate">{r.parsed.subject}</div>
                          <div className="text-[11px] font-mono text-slate-500 truncate">{r.parsed.sourceFilename}</div>
                        </td>
                        <td className="py-3 px-4 text-slate-700 whitespace-nowrap">{r.language.displayName}</td>
                        <td className={`py-3 px-4 whitespace-nowrap ${pm.className}`}>
                          {pm.text} · {pct(r.phishing.probability)}
                        </td>
                        <td className={`py-3 px-4 whitespace-nowrap ${am.className}`}>
                          {am.text} · {pct(r.authorship.ai_writing_likelihood)}
                        </td>
                        <td className={`py-3 px-4 text-right font-mono tabular-nums ${rm.className}`}>
                          {r.risk.score}/100
                        </td>
                        <td className="py-3 px-5 text-right">
                          <button
                            type="button"
                            onClick={() => onSelectResult(r)}
                            className="font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap"
                          >
                            Inspect
                          </button>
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
    </div>
  );
}
