import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import { analyzeEmailFull } from './src/analysis/orchestrator.ts';
import { scanSingleUrl } from './src/analysis/urlScanner.ts';
import { analyzeEmailAuth } from './src/analysis/authAnalyzer.ts';
import { parseEmailInput } from './src/analysis/emailParser.ts';
import { estimateAiAuthorship } from './src/analysis/aiAuthorship.ts';
import { detectLanguage } from './src/analysis/language.ts';
import { CURATED_THREAT_PATTERNS, SAMPLE_EMAILS } from './src/analysis/samples.ts';
import { getTrainedBundle } from './src/ml/evaluation.ts';
import { runGeminiSemanticAnalysis } from './src/server/geminiAnalyzer.ts';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  createBatchJobRecord,
  createReportRecord,
  deleteAnalysisById,
  deleteReportById,
  getAnalysisById,
  getDashboardSummary,
  getOrCreateUser,
  getUserSettings,
  listAnalysesForUser,
  listAuthCheckHistory,
  listReports,
  listUrlScanHistory,
  saveEmailAnalysis,
  upsertUserSettings,
} from './src/db/repository.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '5mb' }));

// Simple per-IP in-memory rate limiter for analysis endpoints
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(req: Request, res: Response, maxPerMin = 60): boolean {
  const key = req.ip || 'unknown';
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || now > bucket.resetAt) {
    rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (bucket.count >= maxPerMin) {
    res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute before running more scans.' });
    return false;
  }
  bucket.count++;
  return true;
}

const analyzeSchema = z.object({
  rawContent: z.string().min(1, 'Email content is required.').max(200_000, 'Email content exceeds 200KB limit.'),
  sourceFilename: z.string().max(120).optional(),
  subjectOverride: z.string().max(300).optional(),
  senderOverride: z.string().max(300).optional(),
  phishingThreshold: z.number().min(0.2).max(0.95).optional(),
  suspiciousThreshold: z.number().min(0.1).max(0.8).optional(),
  useGemini: z.boolean().optional(),
});

const batchSchema = z.object({
  name: z.string().min(1).max(120).default('Batch Email Scan'),
  items: z
    .array(
      z.object({
        rawContent: z.string().trim().min(1, 'Email content cannot be empty.').max(150_000),
        sourceFilename: z.string().max(120).optional(),
      }),
    )
    .min(1, 'Add at least one email or text item to run a batch scan.')
    .max(25, 'Maximum 25 items per batch.'),
});

const urlSchema = z.object({
  url: z.string().trim().min(1, 'URL is required.').max(2048),
});

const urlsBatchSchema = z.object({
  urls: z
    .array(z.string().trim().min(1, 'URL cannot be empty.').max(2048))
    .min(1, 'Enter at least one URL to scan.')
    .max(50, 'Maximum 50 URLs per scan.'),
});

const settingsSchema = z.object({
  phishingThreshold: z.number().min(0.3).max(0.95),
  suspiciousThreshold: z.number().min(0.15).max(0.85),
  enableGeminiByDefault: z.boolean(),
  defaultLanguageFilter: z.enum(['all', 'en', 'hi', 'te', 'mixed']),
  retainEvidenceText: z.boolean(),
});

const reportCreateSchema = z.object({
  analysisId: z.number().int().positive().nullable().optional(),
  batchId: z.number().int().positive().nullable().optional(),
  title: z.string().min(1).max(180),
  reportType: z.enum(['single_email', 'batch_summary', 'executive_brief']),
  format: z.enum(['json', 'csv', 'markdown']),
  summary: z.string().min(1).max(2000),
});

// ---------------------------------------------------------------------------
// Stateless Public Analysis & Evaluation Endpoints (no DB reads/writes)
// ---------------------------------------------------------------------------

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'MailSheildX' });
});

app.get('/api/models/metrics', (_req, res) => {
  try {
    const { benchmark } = getTrainedBundle();
    res.json({ benchmark });
  } catch (error) {
    console.error('Model benchmark error:', error);
    res.status(500).json({ error: 'Failed to compute model benchmark metrics.' });
  }
});

app.get('/api/threat-patterns', (_req, res) => {
  res.json({ patterns: CURATED_THREAT_PATTERNS });
});

app.get('/api/samples', (_req, res) => {
  res.json({ samples: SAMPLE_EMAILS });
});

app.post('/api/analyze/preview', async (req, res) => {
  if (!checkRateLimit(req, res, 45)) return;
  const parsedBody = analyzeSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid request payload.' });
    return;
  }

  try {
    const result = analyzeEmailFull({
      rawContent: parsedBody.data.rawContent,
      sourceFilename: parsedBody.data.sourceFilename,
      subjectOverride: parsedBody.data.subjectOverride,
      senderOverride: parsedBody.data.senderOverride,
      phishingThreshold: parsedBody.data.phishingThreshold,
      suspiciousThreshold: parsedBody.data.suspiciousThreshold,
    });

    if (parsedBody.data.useGemini) {
      try {
        result.gemini = await runGeminiSemanticAnalysis({
          parsed: result.parsed,
          languageName: result.language.displayName,
        });
      } catch (gemErr) {
        result.geminiError =
          gemErr instanceof Error ? gemErr.message : 'Gemini semantic analysis failed.';
      }
    }

    res.json({ result });
  } catch (error) {
    console.error('Preview analysis error:', error);
    res.status(500).json({ error: 'Failed to analyze email.' });
  }
});

app.post('/api/batch/preview', (req, res) => {
  if (!checkRateLimit(req, res, 20)) return;
  const parsedBody = batchSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid batch payload.' });
    return;
  }
  try {
    const results = parsedBody.data.items.map((item) =>
      analyzeEmailFull({
        rawContent: item.rawContent,
        sourceFilename: item.sourceFilename,
      }),
    );
    res.json({ results });
  } catch (error) {
    console.error('Batch preview error:', error);
    res.status(500).json({ error: 'Failed to process batch emails.' });
  }
});

app.post('/api/urls/scan-preview', (req, res) => {
  if (!checkRateLimit(req, res, 60)) return;
  const parsedBody = urlSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid URL.' });
    return;
  }
  try {
    const scan = scanSingleUrl(parsedBody.data.url);
    res.json({ scan });
  } catch (error) {
    console.error('URL scan error:', error);
    res.status(500).json({ error: 'Failed to scan URL.' });
  }
});

app.post('/api/urls/scan-batch-preview', (req, res) => {
  if (!checkRateLimit(req, res, 30)) return;
  const parsedBody = urlsBatchSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid URL list.' });
    return;
  }
  try {
    const uniqueUrls = Array.from(new Set(parsedBody.data.urls));
    const scans = uniqueUrls.map((u) => scanSingleUrl(u));
    res.json({ scans });
  } catch (error) {
    console.error('Batch URL scan error:', error);
    res.status(500).json({ error: 'Failed to scan URLs.' });
  }
});

app.post('/api/auth/analyze-preview', (req, res) => {
  if (!checkRateLimit(req, res, 60)) return;
  const schema = z.object({ rawHeaders: z.string().min(1).max(100_000) });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please paste raw email headers or an .eml message.' });
    return;
  }
  try {
    const parsedEmail = parseEmailInput({ rawContent: `${parsedBody.data.rawHeaders.trim()}\n\n` });
    const auth = analyzeEmailAuth({
      headers: parsedEmail.headers,
      from: parsedEmail.from,
      replyTo: parsedEmail.replyTo,
      returnPath: parsedEmail.returnPath,
      hasHeaders: parsedEmail.hasHeaders,
    });
    res.json({
      auth,
      headers: parsedEmail.headers,
      receivedHops: parsedEmail.receivedHops,
    });
  } catch (error) {
    console.error('Auth analysis error:', error);
    res.status(500).json({ error: 'Failed to parse email headers.' });
  }
});

app.post('/api/ai-writing/preview', (req, res) => {
  if (!checkRateLimit(req, res, 60)) return;
  const schema = z.object({ text: z.string().min(1).max(100_000) });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please provide email text to analyze.' });
    return;
  }
  try {
    const language = detectLanguage(parsedBody.data.text);
    const authorship = estimateAiAuthorship(parsedBody.data.text, language.language);
    res.json({ authorship, language });
  } catch (error) {
    console.error('Authorship analysis error:', error);
    res.status(500).json({ error: 'Failed to run stylometric analysis.' });
  }
});

// ---------------------------------------------------------------------------
// Authenticated PostgreSQL Endpoints (Firebase Auth ID token verified)
// ---------------------------------------------------------------------------

async function resolveUser(req: AuthRequest) {
  const uid = req.user!.uid;
  const email = req.user!.email ?? '';
  const name = typeof req.user!.name === 'string' ? req.user!.name : '';
  return getOrCreateUser(uid, email, name);
}

app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const settings = await getUserSettings(user.id);
    res.json({
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
      },
      settings,
    });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load profile.' });
  }
});

app.get('/api/dashboard', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const summary = await getDashboardSummary(user.id);
    res.json({ summary });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load dashboard.' });
  }
});

app.get('/api/analyses', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const items = await listAnalysesForUser(user.id, 150);
    res.json({ items });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load analyses.' });
  }
});

app.get('/api/analyses/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid analysis ID.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const result = await getAnalysisById(user.id, id);
    if (!result) {
      res.status(404).json({ error: 'Analysis record not found.' });
      return;
    }
    res.json({ result });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load analysis.' });
  }
});

app.post('/api/analyses', requireAuth, async (req: AuthRequest, res) => {
  if (!checkRateLimit(req, res, 45)) return;
  const parsedBody = analyzeSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid email payload.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const settings = await getUserSettings(user.id);
    const result = analyzeEmailFull({
      rawContent: parsedBody.data.rawContent,
      sourceFilename: parsedBody.data.sourceFilename,
      subjectOverride: parsedBody.data.subjectOverride,
      senderOverride: parsedBody.data.senderOverride,
      phishingThreshold: parsedBody.data.phishingThreshold ?? settings.phishingThreshold,
      suspiciousThreshold: parsedBody.data.suspiciousThreshold ?? settings.suspiciousThreshold,
    });

    if (parsedBody.data.useGemini ?? settings.enableGeminiByDefault) {
      try {
        result.gemini = await runGeminiSemanticAnalysis({
          parsed: result.parsed,
          languageName: result.language.displayName,
        });
      } catch (gemErr) {
        result.geminiError =
          gemErr instanceof Error ? gemErr.message : 'Gemini semantic analysis failed.';
      }
    }

    const id = await saveEmailAnalysis({
      userId: user.id,
      result,
      retainEvidenceText: settings.retainEvidenceText,
    });

    result.id = id;
    result.createdAt = new Date().toISOString();
    res.status(201).json({ result });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to save analysis.' });
  }
});

app.delete('/api/analyses/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid analysis ID.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const deleted = await deleteAnalysisById(user.id, id);
    if (!deleted) {
      res.status(404).json({ error: 'Analysis record not found.' });
      return;
    }
    res.json({ deleted: true });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete analysis.' });
  }
});

app.post('/api/batch', requireAuth, async (req: AuthRequest, res) => {
  if (!checkRateLimit(req, res, 15)) return;
  const parsedBody = batchSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid batch payload.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const settings = await getUserSettings(user.id);
    const results = parsedBody.data.items.map((item) =>
      analyzeEmailFull({
        rawContent: item.rawContent,
        sourceFilename: item.sourceFilename,
        phishingThreshold: settings.phishingThreshold,
        suspiciousThreshold: settings.suspiciousThreshold,
      }),
    );

    const { batch, savedIds } = await createBatchJobRecord({
      userId: user.id,
      name: parsedBody.data.name,
      results,
      retainEvidenceText: settings.retainEvidenceText,
    });

    const withIds = results.map((r, i) => ({ ...r, id: savedIds[i], createdAt: new Date().toISOString() }));
    res.status(201).json({ batch, results: withIds });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to process batch.' });
  }
});

app.get('/api/urls/history', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const items = await listUrlScanHistory(user.id, 100);
    res.json({ items });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load URL history.' });
  }
});

app.get('/api/auth/history', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const items = await listAuthCheckHistory(user.id, 100);
    res.json({ items });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load auth history.' });
  }
});

app.get('/api/reports', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const items = await listReports(user.id);
    res.json({ items });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load reports.' });
  }
});

app.post('/api/reports', requireAuth, async (req: AuthRequest, res) => {
  const parsedBody = reportCreateSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid report payload.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const report = await createReportRecord({
      userId: user.id,
      analysisId: parsedBody.data.analysisId ?? null,
      batchId: parsedBody.data.batchId ?? null,
      title: parsedBody.data.title,
      reportType: parsedBody.data.reportType,
      format: parsedBody.data.format,
      summary: parsedBody.data.summary,
    });
    res.status(201).json({ report });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to save report.' });
  }
});

app.delete('/api/reports/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid report ID.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const deleted = await deleteReportById(user.id, id);
    if (!deleted) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    res.json({ deleted: true });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete report.' });
  }
});

app.get('/api/settings', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await resolveUser(req);
    const settings = await getUserSettings(user.id);
    res.json({ settings });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load settings.' });
  }
});

app.put('/api/settings', requireAuth, async (req: AuthRequest, res) => {
  const parsedBody = settingsSchema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid settings.' });
    return;
  }
  if (parsedBody.data.suspiciousThreshold >= parsedBody.data.phishingThreshold) {
    res.status(400).json({ error: 'Suspicious threshold must be lower than the threat threshold.' });
    return;
  }
  try {
    const user = await resolveUser(req);
    const settings = await upsertUserSettings(user.id, parsedBody.data);
    res.json({ settings });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update settings.' });
  }
});

async function startServer() {
  const isProd = process.env['NODE_ENV'] === 'production';
  const port = Number(process.env['PORT'] || 3000);

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });
    // Prevent Vite 8's client script from opening a dead WebSocket to :24678 behind
    // the preview proxy while preserving updateStyle/removeStyle/injectQuery exports.
    app.get('/@vite/client', async (_req, res, next) => {
      try {
        const result = await vite.transformRequest('/@vite/client');
        if (!result) return next();
        const patched = result.code.replace(
          'transport.connect(createHMRHandler(handleMessage));',
          '/* HMR WebSocket disabled */',
        );
        res.setHeader('Cache-Control', 'no-cache');
        res.type('application/javascript').send(patched);
      } catch (err) {
        next(err);
      }
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`MailSheildX server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
