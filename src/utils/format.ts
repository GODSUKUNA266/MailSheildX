import type {
  AuthCheckStatus,
  AuthorshipLabel,
  PhishingLabel,
  RiskLevel,
  EmailAnalysisResult,
  AnalysisHistoryItem,
  ParsedEmail,
} from '../types/analysis';

export function phishingLabelMeta(label: PhishingLabel): { text: string; className: string } {
  switch (label) {
    case 'phishing':
      return { text: 'Threat', className: 'text-red-700' };
    case 'suspicious':
      return { text: 'Suspicious', className: 'text-amber-700' };
    case 'legitimate':
      return { text: 'Secure', className: 'text-emerald-700' };
    default:
      return { text: 'Inconclusive', className: 'text-slate-600' };
  }
}

export function authorshipLabelMeta(label: AuthorshipLabel): { text: string; className: string } {
  switch (label) {
    case 'likely_ai':
      return { text: 'Likely AI-Generated', className: 'text-blue-700' };
    case 'likely_human':
      return { text: 'Likely Human-Written', className: 'text-emerald-700' };
    default:
      return { text: 'Uncertain', className: 'text-amber-700' };
  }
}

export function riskLevelMeta(level: RiskLevel): { text: string; className: string } {
  switch (level) {
    case 'critical':
      return { text: 'Critical', className: 'text-red-700' };
    case 'high':
      return { text: 'High', className: 'text-orange-700' };
    case 'medium':
      return { text: 'Medium', className: 'text-amber-700' };
    default:
      return { text: 'Low', className: 'text-emerald-700' };
  }
}

export function authStatusMeta(status: AuthCheckStatus): { text: string; className: string } {
  switch (status) {
    case 'pass':
      return { text: 'Pass', className: 'text-emerald-700' };
    case 'fail':
      return { text: 'Fail', className: 'text-red-700' };
    case 'softfail':
      return { text: 'Softfail', className: 'text-amber-700' };
    case 'neutral':
      return { text: 'Neutral', className: 'text-slate-700' };
    case 'none':
      return { text: 'None', className: 'text-slate-600' };
    default:
      return { text: 'Not Present', className: 'text-slate-500' };
  }
}

export function languageDisplayName(code: string): string {
  switch (code) {
    case 'en':
      return 'English';
    case 'hi':
      return 'Hindi';
    case 'te':
      return 'Telugu';
    case 'mixed':
      return 'Mixed Script';
    default:
      return 'Unknown';
  }
}

export function pct(value: number): string {
  return `${Math.round(value * 100)}%`;
}

export function formatShortDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function triggerFileDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/**
 * Returns the exact submitted email input text for an analysis record.
 * Falls back to reconstructing saved headers + raw body for older records
 * created before rawInput was persisted.
 */
export function getSubmittedInputText(parsed: ParsedEmail): string {
  if (typeof parsed.rawInput === 'string' && parsed.rawInput.trim().length > 0) {
    return parsed.rawInput;
  }

  const parts: string[] = [];
  if (parsed.hasHeaders && parsed.headers && typeof parsed.headers === 'object') {
    const headerLines: string[] = [];
    for (const [key, values] of Object.entries(parsed.headers)) {
      if (Array.isArray(values)) {
        for (const val of values) {
          if (val && String(val).trim()) {
            headerLines.push(`${key}: ${val}`);
          }
        }
      }
    }
    if (headerLines.length > 0) {
      parts.push(headerLines.join('\n'));
    }
  }

  const body = parsed.rawTextBody || parsed.cleanTextBody || '';
  if (body.trim().length > 0) {
    parts.push(body);
  }

  return parts.join('\n\n');
}

export function buildMarkdownReport(result: EmailAnalysisResult): string {
  const lines = [
    `# MailSheildX — Email Security Analysis Report`,
    ``,
    `- **Subject:** ${result.parsed.subject}`,
    `- **Sender:** ${result.parsed.from}`,
    `- **Detected Language:** ${result.language.displayName} (${pct(result.language.confidence)})`,
    `- **Evidence Fingerprint:** \`${result.parsed.evidenceHash}\``,
    ``,
    `## Task A: Threat Classification`,
    `- **Verdict:** ${phishingLabelMeta(result.phishing.label).text}`,
    `- **Threat Probability:** ${pct(result.phishing.probability)}`,
    `- **Confidence:** ${result.phishing.confidence}`,
    `- **Risk Score:** ${result.risk.score}/100 (${result.risk.level})`,
    ``,
    `## Task B: AI Authorship Estimation (Independent)`,
    `- **Assessment:** ${authorshipLabelMeta(result.authorship.prediction).text}`,
    `- **AI-Writing Likelihood:** ${pct(result.authorship.ai_writing_likelihood)}`,
    `- **Human-Writing Likelihood:** ${pct(result.authorship.human_writing_likelihood)}`,
    `- **Confidence:** ${result.authorship.confidence}`,
    ``,
    `## Joint Interpretation`,
    result.jointInterpretation,
    ``,
    `## Extracted URLs (${result.urls.length})`,
    ...(result.urls.length
      ? result.urls.map((u) => `- \`${u.defangedUrl}\` — Risk ${Math.round(u.riskScore * 100)}/100 (${u.riskLevel})${u.brandImpersonation ? ` · Brand: ${u.brandImpersonation}` : ''}`)
      : ['- None detected']),
    ``,
    `## Authentication Summary`,
    `- SPF: ${result.auth.spfStatus} | DKIM: ${result.auth.dkimStatus} | DMARC: ${result.auth.dmarcStatus}`,
    `- ${result.auth.summary}`,
    ``,
    `## Recommended Actions`,
    ...result.recommendations.map((r) => `- ${r}`),
    ``,
    `## Analytical Limitations`,
    ...result.limitations.map((l) => `- ${l}`),
  ];
  return lines.join('\n');
}

export function buildCsvFromHistory(items: AnalysisHistoryItem[]): string {
  const escape = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const headers = [
    'ID',
    'Timestamp',
    'Subject',
    'Sender',
    'Domain',
    'Language',
    'Threat Verdict',
    'Threat Score',
    'AI Authorship',
    'AI Likelihood',
    'Risk Score',
    'Risk Level',
    'Threat Categories',
    'Evidence Hash',
  ];
  const rows = items.map((item) =>
    [
      item.id,
      item.createdAt,
      item.subject,
      item.sender,
      item.senderDomain,
      item.language,
      item.phishingLabel,
      item.phishingScore,
      item.aiAuthorshipLabel,
      item.aiWritingLikelihood,
      item.riskScore,
      item.riskLevel,
      item.threatCategories.join('; '),
      item.evidenceHash,
    ]
      .map(escape)
      .join(','),
  );
  return [headers.join(','), ...rows].join('\n');
}
