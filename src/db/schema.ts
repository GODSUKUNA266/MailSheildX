import {
  boolean,
  doublePrecision,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const userSettings = pgTable('user_settings', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull()
    .unique(),
  phishingThreshold: doublePrecision('phishing_threshold').notNull().default(0.65),
  suspiciousThreshold: doublePrecision('suspicious_threshold').notNull().default(0.4),
  enableGeminiByDefault: boolean('enable_gemini_by_default').notNull().default(false),
  defaultLanguageFilter: text('default_language_filter').notNull().default('all'),
  retainEvidenceText: boolean('retain_evidence_text').notNull().default(true),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const batchJobs = pgTable('batch_jobs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  name: text('name').notNull(),
  totalCount: integer('total_count').notNull().default(0),
  phishingCount: integer('phishing_count').notNull().default(0),
  suspiciousCount: integer('suspicious_count').notNull().default(0),
  legitimateCount: integer('legitimate_count').notNull().default(0),
  inconclusiveCount: integer('inconclusive_count').notNull().default(0),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const emailAnalyses = pgTable('email_analyses', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  batchId: integer('batch_id').references(() => batchJobs.id, { onDelete: 'set null' }),
  sourceFilename: text('source_filename').notNull().default('pasted-email'),
  inputType: text('input_type').notNull().default('text'),
  subject: text('subject').notNull().default('(No Subject)'),
  sender: text('sender').notNull().default('Unknown'),
  senderDomain: text('sender_domain').notNull().default(''),
  recipient: text('recipient').notNull().default(''),
  replyTo: text('reply_to').notNull().default(''),
  returnPath: text('return_path').notNull().default(''),
  messageId: text('message_id').notNull().default(''),
  emailDate: text('email_date').notNull().default(''),
  language: text('language').notNull().default('en'),
  languageConfidence: doublePrecision('language_confidence').notNull().default(0),
  bodyPreview: text('body_preview').notNull().default(''),
  evidenceHash: text('evidence_hash').notNull(),
  phishingLabel: text('phishing_label').notNull(),
  phishingScore: doublePrecision('phishing_score').notNull(),
  phishingConfidence: text('phishing_confidence').notNull(),
  aiAuthorshipLabel: text('ai_authorship_label').notNull(),
  aiWritingLikelihood: doublePrecision('ai_writing_likelihood').notNull(),
  humanWritingLikelihood: doublePrecision('human_writing_likelihood').notNull(),
  aiAuthorshipConfidence: text('ai_authorship_confidence').notNull(),
  riskLevel: text('risk_level').notNull(),
  riskScore: doublePrecision('risk_score').notNull(),
  threatCategories: jsonb('threat_categories').$type<string[]>().notNull().default([]),
  modelVersions: jsonb('model_versions').$type<Record<string, string>>().notNull().default({}),
  usedGemini: boolean('used_gemini').notNull().default(false),
  fullResultJson: jsonb('full_result_json').$type<Record<string, unknown>>().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const urlScans = pgTable('url_scans', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  analysisId: integer('analysis_id').references(() => emailAnalyses.id, { onDelete: 'cascade' }),
  rawUrl: text('raw_url').notNull(),
  defangedUrl: text('defanged_url').notNull(),
  hostname: text('hostname').notNull(),
  registeredDomain: text('registered_domain').notNull().default(''),
  riskScore: doublePrecision('risk_score').notNull(),
  riskLevel: text('risk_level').notNull(),
  brandImpersonation: text('brand_impersonation').notNull().default(''),
  signalsJson: jsonb('signals_json').$type<string[]>().notNull().default([]),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const authChecks = pgTable('auth_checks', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  analysisId: integer('analysis_id').references(() => emailAnalyses.id, { onDelete: 'cascade' }),
  senderDomain: text('sender_domain').notNull().default(''),
  replyToDomain: text('reply_to_domain').notNull().default(''),
  returnPathDomain: text('return_path_domain').notNull().default(''),
  spfStatus: text('spf_status').notNull().default('not_present'),
  dkimStatus: text('dkim_status').notNull().default('not_present'),
  dmarcStatus: text('dmarc_status').notNull().default('not_present'),
  dmarcPolicy: text('dmarc_policy').notNull().default('none'),
  alignmentScore: doublePrecision('alignment_score').notNull().default(0),
  anomaliesJson: jsonb('anomalies_json').$type<string[]>().notNull().default([]),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const generatedReports = pgTable('generated_reports', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  analysisId: integer('analysis_id').references(() => emailAnalyses.id, { onDelete: 'set null' }),
  batchId: integer('batch_id').references(() => batchJobs.id, { onDelete: 'set null' }),
  title: text('title').notNull(),
  reportType: text('report_type').notNull(),
  format: text('format').notNull(),
  summary: text('summary').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});
