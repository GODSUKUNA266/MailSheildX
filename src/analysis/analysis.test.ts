import test from 'node:test';
import assert from 'node:assert/strict';
import { parseEmailInput } from './emailParser';
import { detectLanguage, normalizeUnicodeText } from './language';
import { defangUrl, scanSingleUrl } from './urlScanner';
import { analyzeEmailAuth } from './authAnalyzer';
import { estimateAiAuthorship } from './aiAuthorship';
import { analyzeEmailFull } from './orchestrator';
import { getTrainedBundle } from '../ml/evaluation';
import { SAMPLE_EMAILS } from './samples';

test('parseEmailInput extracts RFC 5322 headers, HTML anchor mismatches, and risky double-extension attachments', () => {
  const phishSample = SAMPLE_EMAILS[0].rawContent;
  const parsed = parseEmailInput({ rawContent: phishSample, sourceFilename: '../evil/test.eml' });

  assert.equal(parsed.hasHeaders, true);
  assert.equal(parsed.sourceFilename, 'test.eml');
  assert.equal(parsed.fromDomain, 'micros0ft-verify.xyz');
  assert.equal(parsed.replyToDomain, 'secure-ticket.top');
  assert.ok(parsed.anchorMismatches.length >= 1);
  assert.equal(parsed.anchorMismatches[0].displayDomain, 'microsoft.com');
  assert.equal(parsed.anchorMismatches[0].hrefDomain, 'micros0ft-verify.xyz');
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0].riskLevel, 'high');
  assert.ok(parsed.attachments[0].riskFlags.some((f) => f.includes('Double extension')));
});

test('detectLanguage identifies English, Hindi, and Telugu scripts', () => {
  assert.equal(detectLanguage('Please verify your quarterly report before Friday morning.').language, 'en');
  assert.equal(detectLanguage('कृपया अपना बैंक खाता और केवाईसी तुरंत सत्यापित करें।').language, 'hi');
  assert.equal(detectLanguage('మీ బ్యాంకు ఖాతా కేవైసీ వెంటనే ధృవీకరించండి లేకుంటే నిలిపివేయబడుతుంది.').language, 'te');
});

test('normalizeUnicodeText flags Cyrillic homoglyphs and zero-width chars', () => {
  const { normalized, anomalies } = normalizeUnicodeText('p\u0430ypal\u200B.com');
  assert.equal(normalized, 'paypal.com');
  assert.ok(anomalies.length >= 2);
});

test('scanSingleUrl defangs URLs and detects typosquatting, IP hosts, and shorteners', () => {
  assert.equal(defangUrl('https://evil.xyz/login'), 'hxxps://evil[.]xyz/login');

  const typo = scanSingleUrl('http://micros0ft-verify.xyz/login/reset');
  assert.equal(typo.brandImpersonation, 'Microsoft');
  assert.ok(typo.riskScore >= 0.7);

  const ipUrl = scanSingleUrl('http://192.168.1.50/verify/account');
  assert.equal(ipUrl.isIpAddress, true);
  assert.ok(ipUrl.riskScore >= 0.45);

  const safeUrl = scanSingleUrl('https://github.com/org/repo/pull/42');
  assert.equal(safeUrl.brandImpersonation, '');
  assert.equal(safeUrl.riskLevel, 'low');
});

test('analyzeEmailAuth detects SPF/DKIM/DMARC failures and honestly reports missing headers', () => {
  const missing = analyzeEmailAuth({
    headers: {},
    from: 'user@example.com',
    replyTo: '',
    returnPath: '',
    hasHeaders: false,
  });
  assert.equal(missing.headersPresent, false);
  assert.equal(missing.spfStatus, 'not_present');

  const failed = analyzeEmailAuth({
    headers: { 'authentication-results': ['mx.test; spf=fail; dkim=fail; dmarc=fail p=reject'] },
    from: 'alert@bank-fake.xyz',
    replyTo: 'reply@other.top',
    returnPath: '<bounce@third.xyz>',
    hasHeaders: true,
  });
  assert.equal(failed.spfStatus, 'fail');
  assert.equal(failed.dkimStatus, 'fail');
  assert.equal(failed.dmarcStatus, 'fail');
  assert.equal(failed.replyToMismatch, true);
  assert.equal(failed.returnPathMismatch, true);
  assert.equal(failed.riskLevel, 'critical');
});

test('Task A (Phishing) and Task B (AI Authorship) stay strictly independent', () => {
  // AI-generated legitimate email MUST be classified legitimate, even if likely_ai
  const aiLegit = analyzeEmailFull({ rawContent: SAMPLE_EMAILS[1].rawContent });
  assert.equal(aiLegit.phishing.label, 'legitimate');
  assert.equal(aiLegit.authorship.prediction, 'likely_ai');

  // Human-written phishing email MUST be classified phishing
  const humanPhish = analyzeEmailFull({ rawContent: SAMPLE_EMAILS[0].rawContent });
  assert.equal(humanPhish.phishing.label, 'phishing');
  assert.ok(humanPhish.explainability.featureContributions.length > 0);
  assert.ok(humanPhish.recommendations.length > 0);

  // Short text triggers honest uncertainty on AI authorship
  const shortEst = estimateAiAuthorship('Hey, lunch at noon?', 'en');
  assert.equal(shortEst.prediction, 'uncertain');
  assert.equal(shortEst.confidence, 'low');
});

test('ML evaluation pipeline runs non-leaky group split with real computed metrics', () => {
  const { benchmark } = getTrainedBundle();
  assert.equal(benchmark.leakageCheckPassed, true);
  assert.equal(benchmark.models.length, 4);
  for (const model of benchmark.models) {
    assert.ok(model.testSamples > 0);
    assert.ok(model.accuracy >= 0 && model.accuracy <= 1);
    assert.ok(model.rocAuc >= 0 && model.rocAuc <= 1);
    assert.ok(model.perLanguage.length === 3);
  }
});
