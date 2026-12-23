import type { AuthAnalysisResult, AuthCheckStatus, RiskLevel } from '../types/analysis.ts';
import { getRegisteredDomain } from './urlScanner.ts';

function parseStatusToken(raw: string): AuthCheckStatus {
  const token = raw.toLowerCase().trim();
  if (token.startsWith('pass')) return 'pass';
  if (token.startsWith('softfail')) return 'softfail';
  if (token.startsWith('fail') || token.startsWith('hardfail') || token.startsWith('temperror') || token.startsWith('permerror')) {
    return 'fail';
  }
  if (token.startsWith('neutral')) return 'neutral';
  if (token.startsWith('none')) return 'none';
  return 'not_present';
}

export function extractDomainFromAddress(addr: string): string {
  if (!addr) return '';
  const match = addr.match(/<([^>]+)>/);
  const email = (match ? match[1] : addr).trim();
  const atIndex = email.lastIndexOf('@');
  if (atIndex === -1) return '';
  const host = email.slice(atIndex + 1).replace(/[>;,)\s]+$/, '').toLowerCase();
  return getRegisteredDomain(host);
}

export function analyzeEmailAuth(params: {
  headers: Record<string, string[]>;
  from: string;
  replyTo: string;
  returnPath: string;
  hasHeaders: boolean;
}): AuthAnalysisResult {
  const { headers, from, replyTo, returnPath, hasHeaders } = params;
  const anomalies: string[] = [];

  const senderDomain = extractDomainFromAddress(from);
  const replyToDomain = extractDomainFromAddress(replyTo);
  const returnPathDomain = extractDomainFromAddress(returnPath);

  const authResults = (headers['authentication-results'] ?? []).join(' ; ');
  const receivedSpf = (headers['received-spf'] ?? []).join(' ; ');
  const hasDkimSig = (headers['dkim-signature'] ?? []).length > 0;
  const receivedHops = headers['received'] ?? [];

  let spfStatus: AuthCheckStatus = 'not_present';
  let dkimStatus: AuthCheckStatus = 'not_present';
  let dmarcStatus: AuthCheckStatus = 'not_present';
  let dmarcPolicy = 'not_present';

  if (authResults) {
    const spfMatch = authResults.match(/\bspf\s*=\s*([a-z]+)/i);
    if (spfMatch) spfStatus = parseStatusToken(spfMatch[1]);

    const dkimMatch = authResults.match(/\bdkim\s*=\s*([a-z]+)/i);
    if (dkimMatch) dkimStatus = parseStatusToken(dkimMatch[1]);

    const dmarcMatch = authResults.match(/\bdmarc\s*=\s*([a-z]+)/i);
    if (dmarcMatch) dmarcStatus = parseStatusToken(dmarcMatch[1]);

    const policyMatch = authResults.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
    if (policyMatch) dmarcPolicy = policyMatch[1].toLowerCase();
  }

  if (spfStatus === 'not_present' && receivedSpf) {
    const spfPrefix = receivedSpf.trim().split(/\s+/)[0] ?? '';
    spfStatus = parseStatusToken(spfPrefix);
  }

  if (dkimStatus === 'not_present' && hasDkimSig) {
    // DKIM-Signature exists, but no Authentication-Results verification verdict is present
    dkimStatus = 'neutral';
    anomalies.push('DKIM-Signature header is present, but no receiving-server verification result (Authentication-Results) was included.');
  }

  if (!hasHeaders) {
    return {
      headersPresent: false,
      spfStatus: 'not_present',
      dkimStatus: 'not_present',
      dmarcStatus: 'not_present',
      dmarcPolicy: 'not_present',
      senderDomain,
      replyToDomain,
      returnPathDomain,
      replyToMismatch: false,
      returnPathMismatch: false,
      receivedHopCount: 0,
      alignmentScore: 0.5,
      riskLevel: 'low',
      anomalies: ['Raw email headers were not supplied; SPF, DKIM, and DMARC checks could not be evaluated.'],
      summary: 'No RFC 5322 headers available for authentication auditing. Upload a full .eml file for header alignment verification.',
    };
  }

  let score = 0.7;

  if (spfStatus === 'fail') {
    score -= 0.35;
    anomalies.push('SPF check failed — sending IP is not authorized by the sender domain DNS policy.');
  } else if (spfStatus === 'softfail') {
    score -= 0.2;
    anomalies.push('SPF returned softfail — sending host is discouraged by the sender domain policy.');
  } else if (spfStatus === 'pass') {
    score += 0.1;
  } else {
    score -= 0.08;
    anomalies.push('SPF result is missing or none.');
  }

  if (dkimStatus === 'fail') {
    score -= 0.35;
    anomalies.push('DKIM signature verification failed — message headers or body may have been altered in transit.');
  } else if (dkimStatus === 'pass') {
    score += 0.1;
  } else if (dkimStatus === 'not_present') {
    score -= 0.1;
    anomalies.push('No DKIM signature or verification verdict found.');
  }

  if (dmarcStatus === 'fail') {
    score -= 0.35;
    anomalies.push(`DMARC verification failed (policy: ${dmarcPolicy}).`);
  } else if (dmarcStatus === 'pass') {
    score += 0.1;
  } else {
    score -= 0.06;
    anomalies.push('DMARC verification result not present in headers.');
  }

  const replyToMismatch = Boolean(senderDomain && replyToDomain && senderDomain !== replyToDomain);
  if (replyToMismatch) {
    score -= 0.25;
    anomalies.push(`Reply-To domain ("${replyToDomain}") does not match From domain ("${senderDomain}") — common reply hijacking tactic.`);
  }

  const returnPathMismatch = Boolean(senderDomain && returnPathDomain && senderDomain !== returnPathDomain);
  if (returnPathMismatch) {
    score -= 0.15;
    anomalies.push(`Return-Path domain ("${returnPathDomain}") differs from From domain ("${senderDomain}").`);
  }

  if (receivedHops.length >= 1) {
    const joinedHops = receivedHops.join(' ').toLowerCase();
    if (/(localhost|127\.0\.0\.1|unknown\s+\[)/.test(joinedHops)) {
      score -= 0.06;
      anomalies.push('Received headers reference an unresolved or loopback relay entry.');
    }
  }

  const clamped = Math.max(0, Math.min(1, Number(score.toFixed(3))));
  const riskLevel: RiskLevel =
    clamped < 0.3 ? 'critical' : clamped < 0.5 ? 'high' : clamped < 0.72 ? 'medium' : 'low';

  const summary =
    riskLevel === 'low'
      ? 'Available header authentication signals appear aligned.'
      : riskLevel === 'medium'
        ? 'Some authentication signals are missing or partially misaligned.'
        : 'Significant email authentication failures or domain mismatches detected.';

  return {
    headersPresent: true,
    spfStatus,
    dkimStatus,
    dmarcStatus,
    dmarcPolicy,
    senderDomain,
    replyToDomain,
    returnPathDomain,
    replyToMismatch,
    returnPathMismatch,
    receivedHopCount: receivedHops.length,
    alignmentScore: clamped,
    riskLevel,
    anomalies,
    summary,
  };
}
