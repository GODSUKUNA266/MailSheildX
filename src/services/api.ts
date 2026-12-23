import { authFetch } from '../lib/firebase';
import type {
  AnalysisHistoryItem,
  AuthAnalysisResult,
  AuthorshipResult,
  BenchmarkSummary,
  DashboardSummary,
  EmailAnalysisResult,
  LanguageDetectionResult,
  ReportRecord,
  ThreatPattern,
  UrlScanResult,
  UserSettingsData,
} from '../types/analysis';
import type { SampleEmail } from '../analysis/samples';

async function parseJsonOrThrow<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function fetchSamples(): Promise<SampleEmail[]> {
  const res = await fetch('/api/samples');
  const data = await parseJsonOrThrow<{ samples: SampleEmail[] }>(res);
  return data.samples;
}

export async function fetchThreatPatterns(): Promise<ThreatPattern[]> {
  const res = await fetch('/api/threat-patterns');
  const data = await parseJsonOrThrow<{ patterns: ThreatPattern[] }>(res);
  return data.patterns;
}

export async function fetchModelBenchmark(): Promise<BenchmarkSummary> {
  const res = await fetch('/api/models/metrics');
  const data = await parseJsonOrThrow<{ benchmark: BenchmarkSummary }>(res);
  return data.benchmark;
}

export async function analyzeEmailPreview(payload: {
  rawContent: string;
  sourceFilename?: string;
  subjectOverride?: string;
  senderOverride?: string;
  phishingThreshold?: number;
  suspiciousThreshold?: number;
  useGemini?: boolean;
}): Promise<EmailAnalysisResult> {
  const res = await fetch('/api/analyze/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await parseJsonOrThrow<{ result: EmailAnalysisResult }>(res);
  return data.result;
}

export async function analyzeEmailAndSave(payload: {
  rawContent: string;
  sourceFilename?: string;
  subjectOverride?: string;
  senderOverride?: string;
  phishingThreshold?: number;
  suspiciousThreshold?: number;
  useGemini?: boolean;
}): Promise<EmailAnalysisResult> {
  const res = await authFetch('/api/analyses', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const data = await parseJsonOrThrow<{ result: EmailAnalysisResult }>(res);
  return data.result;
}

export async function batchPreview(
  name: string,
  items: Array<{ rawContent: string; sourceFilename?: string }>,
): Promise<EmailAnalysisResult[]> {
  const res = await fetch('/api/batch/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, items }),
  });
  const data = await parseJsonOrThrow<{ results: EmailAnalysisResult[] }>(res);
  return data.results;
}

export async function batchAndSave(
  name: string,
  items: Array<{ rawContent: string; sourceFilename?: string }>,
): Promise<{ results: EmailAnalysisResult[] }> {
  const res = await authFetch('/api/batch', {
    method: 'POST',
    body: JSON.stringify({ name, items }),
  });
  return parseJsonOrThrow<{ results: EmailAnalysisResult[] }>(res);
}

export async function scanUrlPreview(url: string): Promise<UrlScanResult> {
  const res = await fetch('/api/urls/scan-preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });
  const data = await parseJsonOrThrow<{ scan: UrlScanResult }>(res);
  return data.scan;
}

export async function scanUrlsBatchPreview(urls: string[]): Promise<UrlScanResult[]> {
  const res = await fetch('/api/urls/scan-batch-preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ urls }),
  });
  const data = await parseJsonOrThrow<{ scans: UrlScanResult[] }>(res);
  return data.scans;
}

export async function analyzeHeadersPreview(rawHeaders: string): Promise<{
  auth: AuthAnalysisResult;
  headers: Record<string, string[]>;
  receivedHops: string[];
}> {
  const res = await fetch('/api/auth/analyze-preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rawHeaders }),
  });
  return parseJsonOrThrow(res);
}

export async function analyzeAiWritingPreview(text: string): Promise<{
  authorship: AuthorshipResult;
  language: LanguageDetectionResult;
}> {
  const res = await fetch('/api/ai-writing/preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  });
  return parseJsonOrThrow(res);
}

export async function fetchDashboardSummary(): Promise<DashboardSummary> {
  const res = await authFetch('/api/dashboard');
  const data = await parseJsonOrThrow<{ summary: DashboardSummary }>(res);
  return data.summary;
}

export async function fetchAnalysisHistory(): Promise<AnalysisHistoryItem[]> {
  const res = await authFetch('/api/analyses');
  const data = await parseJsonOrThrow<{ items: AnalysisHistoryItem[] }>(res);
  return data.items;
}

export async function fetchAnalysisDetail(id: number): Promise<EmailAnalysisResult> {
  const res = await authFetch(`/api/analyses/${id}`);
  const data = await parseJsonOrThrow<{ result: EmailAnalysisResult }>(res);
  return data.result;
}

export async function deleteAnalysisRecord(id: number): Promise<void> {
  const res = await authFetch(`/api/analyses/${id}`, { method: 'DELETE' });
  await parseJsonOrThrow(res);
}

export async function fetchUrlHistory(): Promise<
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
> {
  const res = await authFetch('/api/urls/history');
  const data = await parseJsonOrThrow<{
    items: Array<{
      id: number;
      defangedUrl: string;
      hostname: string;
      registeredDomain: string;
      riskScore: number;
      riskLevel: string;
      brandImpersonation: string;
      createdAt: string;
    }>;
  }>(res);
  return data.items;
}

export async function fetchAuthHistory(): Promise<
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
> {
  const res = await authFetch('/api/auth/history');
  const data = await parseJsonOrThrow<{
    items: Array<{
      id: number;
      senderDomain: string;
      replyToDomain: string;
      spfStatus: string;
      dkimStatus: string;
      dmarcStatus: string;
      alignmentScore: number;
      createdAt: string;
    }>;
  }>(res);
  return data.items;
}

export async function fetchReports(): Promise<ReportRecord[]> {
  const res = await authFetch('/api/reports');
  const data = await parseJsonOrThrow<{ items: ReportRecord[] }>(res);
  return data.items;
}

export async function createReport(payload: {
  analysisId?: number | null;
  batchId?: number | null;
  title: string;
  reportType: 'single_email' | 'batch_summary' | 'executive_brief';
  format: 'json' | 'csv' | 'markdown';
  summary: string;
}): Promise<ReportRecord> {
  const res = await authFetch('/api/reports', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const data = await parseJsonOrThrow<{ report: ReportRecord }>(res);
  return data.report;
}

export async function deleteReport(id: number): Promise<void> {
  const res = await authFetch(`/api/reports/${id}`, { method: 'DELETE' });
  await parseJsonOrThrow(res);
}

export async function fetchSettings(): Promise<UserSettingsData> {
  const res = await authFetch('/api/settings');
  const data = await parseJsonOrThrow<{ settings: UserSettingsData }>(res);
  return data.settings;
}

export async function saveSettings(settings: UserSettingsData): Promise<UserSettingsData> {
  const res = await authFetch('/api/settings', {
    method: 'PUT',
    body: JSON.stringify(settings),
  });
  const data = await parseJsonOrThrow<{ settings: UserSettingsData }>(res);
  return data.settings;
}
