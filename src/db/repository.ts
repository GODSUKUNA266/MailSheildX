import { and, desc, eq } from 'drizzle-orm';
import { db } from './index.ts';
import {
  authChecks,
  batchJobs,
  emailAnalyses,
  generatedReports,
  urlScans,
  users,
  userSettings,
} from './schema.ts';
import type {
  AnalysisHistoryItem,
  DashboardSummary,
  EmailAnalysisResult,
  ReportRecord,
  UserSettingsData,
} from '../types/analysis.ts';

function wrapDbError(label: string, error: unknown): never {
  console.error(`Database error (${label}):`, error);
  throw new Error('Database operation failed. Please try again later.', { cause: error });
}

export async function getOrCreateUser(uid: string, email: string, displayName = '') {
  try {
    const result = await db
      .insert(users)
      .values({ uid, email, displayName })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email,
          displayName: displayName || '',
          updatedAt: new Date(),
        },
      })
      .returning();
    return result[0];
  } catch (error) {
    wrapDbError('getOrCreateUser', error);
  }
}

export async function getUserSettings(userId: number): Promise<UserSettingsData> {
  try {
    const rows = await db
      .select()
      .from(userSettings)
      .where(eq(userSettings.userId, userId))
      .limit(1);
    if (rows.length === 0) {
      return {
        phishingThreshold: 0.65,
        suspiciousThreshold: 0.4,
        enableGeminiByDefault: false,
        defaultLanguageFilter: 'all',
        retainEvidenceText: true,
      };
    }
    return {
      phishingThreshold: rows[0].phishingThreshold,
      suspiciousThreshold: rows[0].suspiciousThreshold,
      enableGeminiByDefault: rows[0].enableGeminiByDefault,
      defaultLanguageFilter: rows[0].defaultLanguageFilter,
      retainEvidenceText: rows[0].retainEvidenceText,
    };
  } catch (error) {
    wrapDbError('getUserSettings', error);
  }
}

export async function upsertUserSettings(
  userId: number,
  data: UserSettingsData,
): Promise<UserSettingsData> {
  try {
    const rows = await db
      .insert(userSettings)
      .values({
        userId,
        phishingThreshold: data.phishingThreshold,
        suspiciousThreshold: data.suspiciousThreshold,
        enableGeminiByDefault: data.enableGeminiByDefault,
        defaultLanguageFilter: data.defaultLanguageFilter,
        retainEvidenceText: data.retainEvidenceText,
        updatedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: userSettings.userId,
        set: {
          phishingThreshold: data.phishingThreshold,
          suspiciousThreshold: data.suspiciousThreshold,
          enableGeminiByDefault: data.enableGeminiByDefault,
          defaultLanguageFilter: data.defaultLanguageFilter,
          retainEvidenceText: data.retainEvidenceText,
          updatedAt: new Date(),
        },
      })
      .returning();
    return {
      phishingThreshold: rows[0].phishingThreshold,
      suspiciousThreshold: rows[0].suspiciousThreshold,
      enableGeminiByDefault: rows[0].enableGeminiByDefault,
      defaultLanguageFilter: rows[0].defaultLanguageFilter,
      retainEvidenceText: rows[0].retainEvidenceText,
    };
  } catch (error) {
    wrapDbError('upsertUserSettings', error);
  }
}

export async function saveEmailAnalysis(params: {
  userId: number;
  result: EmailAnalysisResult;
  batchId?: number | null;
  retainEvidenceText?: boolean;
}): Promise<number> {
  const { userId, result, batchId = null, retainEvidenceText = true } = params;
  try {
    const preview = retainEvidenceText
      ? result.parsed.cleanTextBody.slice(0, 280)
      : '[Evidence preview omitted per privacy settings]';

    const storedResult: Record<string, unknown> = retainEvidenceText
      ? (result as unknown as Record<string, unknown>)
      : ({
          ...result,
          parsed: {
            ...result.parsed,
            rawInput: '[Redacted per privacy settings]',
            rawTextBody: '[Redacted per privacy settings]',
            cleanTextBody: '[Redacted per privacy settings]',
            normalizedText: '[Redacted per privacy settings]',
          },
        } as unknown as Record<string, unknown>);

    const [inserted] = await db
      .insert(emailAnalyses)
      .values({
        userId,
        batchId,
        sourceFilename: result.parsed.sourceFilename,
        inputType: result.parsed.inputType,
        subject: result.parsed.subject,
        sender: result.parsed.from,
        senderDomain: result.parsed.fromDomain,
        recipient: result.parsed.to,
        replyTo: result.parsed.replyTo,
        returnPath: result.parsed.returnPath,
        messageId: result.parsed.messageId,
        emailDate: result.parsed.date,
        language: result.language.language,
        languageConfidence: result.language.confidence,
        bodyPreview: preview,
        evidenceHash: result.parsed.evidenceHash,
        phishingLabel: result.phishing.label,
        phishingScore: result.phishing.probability,
        phishingConfidence: result.phishing.confidence,
        aiAuthorshipLabel: result.authorship.prediction,
        aiWritingLikelihood: result.authorship.ai_writing_likelihood,
        humanWritingLikelihood: result.authorship.human_writing_likelihood,
        aiAuthorshipConfidence: result.authorship.confidence,
        riskLevel: result.risk.level,
        riskScore: result.risk.score,
        threatCategories: result.risk.threatCategories,
        modelVersions: result.modelVersions,
        usedGemini: Boolean(result.gemini?.available),
        fullResultJson: storedResult,
      })
      .returning({ id: emailAnalyses.id });

    const analysisId = inserted.id;

    if (result.urls.length > 0) {
      await db.insert(urlScans).values(
        result.urls.slice(0, 25).map((u) => ({
          userId,
          analysisId,
          rawUrl: u.rawUrl,
          defangedUrl: u.defangedUrl,
          hostname: u.hostname,
          registeredDomain: u.registeredDomain,
          riskScore: u.riskScore,
          riskLevel: u.riskLevel,
          brandImpersonation: u.brandImpersonation,
          signalsJson: u.signals,
        })),
      );
    }

    await db.insert(authChecks).values({
      userId,
      analysisId,
      senderDomain: result.auth.senderDomain,
      replyToDomain: result.auth.replyToDomain,
      returnPathDomain: result.auth.returnPathDomain,
      spfStatus: result.auth.spfStatus,
      dkimStatus: result.auth.dkimStatus,
      dmarcStatus: result.auth.dmarcStatus,
      dmarcPolicy: result.auth.dmarcPolicy,
      alignmentScore: result.auth.alignmentScore,
      anomaliesJson: result.auth.anomalies,
    });

    return analysisId;
  } catch (error) {
    wrapDbError('saveEmailAnalysis', error);
  }
}

export async function createBatchJobRecord(params: {
  userId: number;
  name: string;
  results: EmailAnalysisResult[];
  retainEvidenceText: boolean;
}) {
  try {
    const counts = {
      phishing: params.results.filter((r) => r.phishing.label === 'phishing').length,
      suspicious: params.results.filter((r) => r.phishing.label === 'suspicious').length,
      legitimate: params.results.filter((r) => r.phishing.label === 'legitimate').length,
      inconclusive: params.results.filter((r) => r.phishing.label === 'inconclusive').length,
    };

    const [batch] = await db
      .insert(batchJobs)
      .values({
        userId: params.userId,
        name: params.name,
        totalCount: params.results.length,
        phishingCount: counts.phishing,
        suspiciousCount: counts.suspicious,
        legitimateCount: counts.legitimate,
        inconclusiveCount: counts.inconclusive,
      })
      .returning();

    const savedIds: number[] = [];
    for (const r of params.results) {
      const id = await saveEmailAnalysis({
        userId: params.userId,
        result: r,
        batchId: batch.id,
        retainEvidenceText: params.retainEvidenceText,
      });
      savedIds.push(id);
    }
    return { batch, savedIds };
  } catch (error) {
    wrapDbError('createBatchJobRecord', error);
  }
}

function mapRowToHistoryItem(row: typeof emailAnalyses.$inferSelect): AnalysisHistoryItem {
  return {
    id: row.id,
    sourceFilename: row.sourceFilename,
    inputType: row.inputType,
    subject: row.subject,
    sender: row.sender,
    senderDomain: row.senderDomain,
    language: row.language,
    phishingLabel: row.phishingLabel as AnalysisHistoryItem['phishingLabel'],
    phishingScore: row.phishingScore,
    phishingConfidence: row.phishingConfidence as AnalysisHistoryItem['phishingConfidence'],
    aiAuthorshipLabel: row.aiAuthorshipLabel as AnalysisHistoryItem['aiAuthorshipLabel'],
    aiWritingLikelihood: row.aiWritingLikelihood,
    humanWritingLikelihood: row.humanWritingLikelihood,
    aiAuthorshipConfidence: row.aiAuthorshipConfidence as AnalysisHistoryItem['aiAuthorshipConfidence'],
    riskLevel: row.riskLevel as AnalysisHistoryItem['riskLevel'],
    riskScore: row.riskScore,
    threatCategories: row.threatCategories ?? [],
    usedGemini: row.usedGemini,
    bodyPreview: row.bodyPreview,
    evidenceHash: row.evidenceHash,
    createdAt: row.createdAt.toISOString(),
  };
}

export async function listAnalysesForUser(userId: number, limit = 100): Promise<AnalysisHistoryItem[]> {
  try {
    const rows = await db
      .select()
      .from(emailAnalyses)
      .where(eq(emailAnalyses.userId, userId))
      .orderBy(desc(emailAnalyses.createdAt))
      .limit(limit);
    return rows.map(mapRowToHistoryItem);
  } catch (error) {
    wrapDbError('listAnalysesForUser', error);
  }
}

export async function getAnalysisById(userId: number, id: number): Promise<EmailAnalysisResult | null> {
  try {
    const rows = await db
      .select()
      .from(emailAnalyses)
      .where(and(eq(emailAnalyses.userId, userId), eq(emailAnalyses.id, id)))
      .limit(1);
    if (rows.length === 0) return null;
    const row = rows[0];
    return {
      ...(row.fullResultJson as unknown as EmailAnalysisResult),
      id: row.id,
      createdAt: row.createdAt.toISOString(),
    };
  } catch (error) {
    wrapDbError('getAnalysisById', error);
  }
}

export async function deleteAnalysisById(userId: number, id: number): Promise<boolean> {
  try {
    const deleted = await db
      .delete(emailAnalyses)
      .where(and(eq(emailAnalyses.userId, userId), eq(emailAnalyses.id, id)))
      .returning({ id: emailAnalyses.id });
    return deleted.length > 0;
  } catch (error) {
    wrapDbError('deleteAnalysisById', error);
  }
}

export async function getDashboardSummary(userId: number): Promise<DashboardSummary> {
  try {
    const rows = await db
      .select()
      .from(emailAnalyses)
      .where(eq(emailAnalyses.userId, userId))
      .orderBy(desc(emailAnalyses.createdAt))
      .limit(500);

    const totalAnalyses = rows.length;
    if (totalAnalyses === 0) {
      return {
        totalAnalyses: 0,
        phishingCount: 0,
        legitimateCount: 0,
        suspiciousCount: 0,
        inconclusiveCount: 0,
        highRiskCount: 0,
        aiLikelyCount: 0,
        humanLikelyCount: 0,
        uncertainAuthorshipCount: 0,
        avgRiskScore: 0,
        languageDistribution: [],
        threatCategories: [],
        authorshipDistribution: [],
        recentTrend: [],
        recentAnalyses: [],
      };
    }

    let phishingCount = 0;
    let legitimateCount = 0;
    let suspiciousCount = 0;
    let inconclusiveCount = 0;
    let highRiskCount = 0;
    let aiLikelyCount = 0;
    let humanLikelyCount = 0;
    let uncertainAuthorshipCount = 0;
    let riskSum = 0;

    const langMap = new Map<string, number>();
    const catMap = new Map<string, number>();
    const trendMap = new Map<string, { phishing: number; suspicious: number; legitimate: number; total: number }>();

    for (const r of rows) {
      riskSum += r.riskScore;
      if (r.phishingLabel === 'phishing') phishingCount++;
      else if (r.phishingLabel === 'legitimate') legitimateCount++;
      else if (r.phishingLabel === 'suspicious') suspiciousCount++;
      else inconclusiveCount++;

      if (r.riskLevel === 'high' || r.riskLevel === 'critical') highRiskCount++;

      if (r.aiAuthorshipLabel === 'likely_ai') aiLikelyCount++;
      else if (r.aiAuthorshipLabel === 'likely_human') humanLikelyCount++;
      else uncertainAuthorshipCount++;

      langMap.set(r.language, (langMap.get(r.language) ?? 0) + 1);
      for (const cat of r.threatCategories ?? []) {
        catMap.set(cat, (catMap.get(cat) ?? 0) + 1);
      }

      const day = r.createdAt.toISOString().slice(0, 10);
      const entry = trendMap.get(day) ?? { phishing: 0, suspicious: 0, legitimate: 0, total: 0 };
      entry.total++;
      if (r.phishingLabel === 'phishing') entry.phishing++;
      else if (r.phishingLabel === 'suspicious') entry.suspicious++;
      else if (r.phishingLabel === 'legitimate') entry.legitimate++;
      trendMap.set(day, entry);
    }

    return {
      totalAnalyses,
      phishingCount,
      legitimateCount,
      suspiciousCount,
      inconclusiveCount,
      highRiskCount,
      aiLikelyCount,
      humanLikelyCount,
      uncertainAuthorshipCount,
      avgRiskScore: Math.round(riskSum / totalAnalyses),
      languageDistribution: Array.from(langMap.entries())
        .map(([language, count]) => ({ language, count }))
        .sort((a, b) => b.count - a.count),
      threatCategories: Array.from(catMap.entries())
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8),
      authorshipDistribution: [
        { label: 'Likely AI-Generated', count: aiLikelyCount },
        { label: 'Likely Human-Written', count: humanLikelyCount },
        { label: 'Uncertain', count: uncertainAuthorshipCount },
      ],
      recentTrend: Array.from(trendMap.entries())
        .sort(([a], [b]) => a.localeCompare(b))
        .slice(-14)
        .map(([date, data]) => ({ date, ...data })),
      recentAnalyses: rows.slice(0, 8).map(mapRowToHistoryItem),
    };
  } catch (error) {
    wrapDbError('getDashboardSummary', error);
  }
}

export async function listUrlScanHistory(userId: number, limit = 100) {
  try {
    const rows = await db
      .select()
      .from(urlScans)
      .where(eq(urlScans.userId, userId))
      .orderBy(desc(urlScans.createdAt))
      .limit(limit);
    return rows.map((r) => ({
      ...r,
      createdAt: r.createdAt.toISOString(),
    }));
  } catch (error) {
    wrapDbError('listUrlScanHistory', error);
  }
}

export async function listAuthCheckHistory(userId: number, limit = 100) {
  try {
    const rows = await db
      .select()
      .from(authChecks)
      .where(eq(authChecks.userId, userId))
      .orderBy(desc(authChecks.createdAt))
      .limit(limit);
    return rows.map((r) => ({
      ...r,
      createdAt: r.createdAt.toISOString(),
    }));
  } catch (error) {
    wrapDbError('listAuthCheckHistory', error);
  }
}

export async function listReports(userId: number): Promise<ReportRecord[]> {
  try {
    const rows = await db
      .select()
      .from(generatedReports)
      .where(eq(generatedReports.userId, userId))
      .orderBy(desc(generatedReports.createdAt))
      .limit(100);
    return rows.map((r) => ({
      id: r.id,
      analysisId: r.analysisId,
      batchId: r.batchId,
      title: r.title,
      reportType: r.reportType,
      format: r.format,
      summary: r.summary,
      createdAt: r.createdAt.toISOString(),
    }));
  } catch (error) {
    wrapDbError('listReports', error);
  }
}

export async function createReportRecord(params: {
  userId: number;
  analysisId?: number | null;
  batchId?: number | null;
  title: string;
  reportType: string;
  format: string;
  summary: string;
}): Promise<ReportRecord> {
  try {
    const [row] = await db
      .insert(generatedReports)
      .values({
        userId: params.userId,
        analysisId: params.analysisId ?? null,
        batchId: params.batchId ?? null,
        title: params.title,
        reportType: params.reportType,
        format: params.format,
        summary: params.summary,
      })
      .returning();
    return {
      id: row.id,
      analysisId: row.analysisId,
      batchId: row.batchId,
      title: row.title,
      reportType: row.reportType,
      format: row.format,
      summary: row.summary,
      createdAt: row.createdAt.toISOString(),
    };
  } catch (error) {
    wrapDbError('createReportRecord', error);
  }
}

export async function deleteReportById(userId: number, id: number): Promise<boolean> {
  try {
    const deleted = await db
      .delete(generatedReports)
      .where(and(eq(generatedReports.userId, userId), eq(generatedReports.id, id)))
      .returning({ id: generatedReports.id });
    return deleted.length > 0;
  } catch (error) {
    wrapDbError('deleteReportById', error);
  }
}
