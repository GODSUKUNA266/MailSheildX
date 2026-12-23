import type { ThreatPattern } from '../types/analysis.ts';

export interface SampleEmail {
  id: string;
  label: string;
  quadrant: string;
  language: string;
  filename: string;
  rawContent: string;
}

/**
 * Interactive test samples loaded ONLY when a user explicitly clicks "Load test sample".
 * They are NEVER auto-seeded into PostgreSQL or presented as historical scan records.
 */
export const SAMPLE_EMAILS: SampleEmail[] = [
  {
    id: 'sample-human-phish',
    label: 'Microsoft Credential Threat (.eml)',
    quadrant: 'Human-written · Threat',
    language: 'English',
    filename: 'urgent-password-reset.eml',
    rawContent: `From: "IT Security Helpdesk" <support@micros0ft-verify.xyz>
To: analyst@company.org
Reply-To: recovery@secure-ticket.top
Return-Path: <bounce@mailer-relay.xyz>
Message-ID: <928374@mailer-relay.xyz>
Date: Tue, 22 Dec 2026 14:12:08 +0000
Authentication-Results: mx.company.org; spf=fail smtp.mailfrom=mailer-relay.xyz; dkim=fail header.d=micros0ft-verify.xyz; dmarc=fail p=reject
Content-Type: multipart/mixed; boundary="phish-boundary-1"
Subject: URGENT!! Account suspended within 24 hours

--phish-boundary-1
Content-Type: text/html; charset="utf-8"

<p>Dear user,</p>
<p>Unauthorized access was detected on your Office 365 account!! Your password expires today and your mailbox will be permanently locked within 24 hours unless you verify your identity immediately.</p>
<p>Click here right away: <a href="http://micros0ft-verify.xyz/login/reset?session=89234">https://account.microsoft.com/security</a></p>
<p>Do not share this email with anyone. Enter your OTP code when prompted.</p>
<p>IT Department</p>
--phish-boundary-1
Content-Type: application/octet-stream; name="security_report.pdf.exe"
Content-Disposition: attachment; filename="security_report.pdf.exe"

TVqQAAMAAAAEAAAA
--phish-boundary-1--`,
  },
  {
    id: 'sample-ai-legit',
    label: 'AI-Drafted Engineering Update',
    quadrant: 'AI-generated · Secure',
    language: 'English',
    filename: 'q4-roadmap-summary.eml',
    rawContent: `From: "Maya Lin" <maya.lin@northstarlabs.io>
To: engineering-team@northstarlabs.io
Return-Path: <maya.lin@northstarlabs.io>
Date: Tue, 22 Dec 2026 09:30:00 +0000
Authentication-Results: mx.northstarlabs.io; spf=pass smtp.mailfrom=northstarlabs.io; dkim=pass header.d=northstarlabs.io; dmarc=pass p=reject
Subject: Q4 Engineering Roadmap Summary and Key Milestones

Dear team,

I am writing to provide a comprehensive summary of our Q4 engineering roadmap and outline the key takeaways from Monday's planning session. Furthermore, we are committed to ensuring a seamless transition as we finalize deliverables across the platform.

Please note the following priorities moving forward:
- Finalize accessibility refinements across the primary analytics dashboard
- Streamline automated unit test execution within the continuous integration pipeline
- Publish updated developer documentation to align with the latest schema changes

Additionally, should you have any questions regarding milestone ownership or scheduling, do not hesitate to reach out during Thursday's office hours. Thank you for your understanding and ongoing dedication to the project.

Best regards,
Maya Lin
Engineering Operations`,
  },
  {
    id: 'sample-ai-phish',
    label: 'Polished AI-Assisted Vendor Scam',
    quadrant: 'AI-generated · Threat',
    language: 'English',
    filename: 'vendor-wire-update.eml',
    rawContent: `From: "Accounts Payable Compliance" <billing@stripe-remittance-hub.top>
To: finance@company.org
Reply-To: payments@settlement-desk.click
Return-Path: <bulk@random-host.xyz>
Date: Tue, 22 Dec 2026 11:05:19 +0000
Authentication-Results: mx.company.org; spf=softfail smtp.mailfrom=random-host.xyz; dkim=none; dmarc=fail p=quarantine
Subject: Updated Banking Instructions for Overdue Invoice Settlement

Dear valued partner,

Please be advised that we have streamlined our payment processing infrastructure in accordance with recent compliance guidelines. Consequently, any overdue payment must be directed to our updated bank account via wire transfer within 48 hours.

Moreover, to avoid service disruption or legal action, it is important to note that you must complete the following steps at your earliest convenience:
- Visit our secure portal at https://stripe-remittance-hub.top/secure/billing/verify
- Confirm your identity using your current login credentials and security code
- Keep this confidential until reconciliation is finalized

We appreciate your prompt attention to this time sensitive matter. Should you have any questions, do not hesitate to reply directly.

Warm regards,
Compliance Department`,
  },
  {
    id: 'sample-multilingual-te',
    label: 'Telugu Bank KYC Lure',
    quadrant: 'Multilingual · Threat',
    language: 'Telugu',
    filename: 'sbi-kyc-telugu.eml',
    rawContent: `From: "SBI Alert" <helpdesk@sbi-kyc-update.xyz>
To: customer@example.com
Reply-To: alert@verify-bank.top
Date: Tue, 22 Dec 2026 16:40:00 +0000
Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail
Subject: చివరి హెచ్చరిక: మీ బ్యాంకు ఖాతా 24 గంటల్లో నిలిపివేయబడుతుంది

ప్రియమైన కస్టమర్,

మీ బ్యాంకు ఖాతా కేవైసీ గడువు ముగిసింది. వెంటనే మీ పాస్‌వర్డ్ మరియు ఓటీపీ ధృవీకరణ పూర్తి చేయండి, లేకుంటే మీ ఖాతా సస్పెండ్ అవుతుంది.

దయచేసి ఇప్పుడే లాగిన్ అవ్వండి: http://sbi-kyc-update.xyz/verify/kyc

బ్యాంక్ భద్రతా విభాగం`,
  },
];

export const CURATED_THREAT_PATTERNS: ThreatPattern[] = [
  {
    id: 'TP-001',
    name: 'Lookalike Typosquatting & IDN Homographs',
    category: 'Brand Impersonation',
    severity: 'critical',
    languages: ['English', 'Hindi', 'Telugu'],
    indicators: ['0→o / 1→l character swaps', 'xn-- punycode domains', 'Cyrillic/Greek mixed scripts', 'High-abuse TLDs (.xyz, .top, .click)'],
    description: 'Attackers register visually indistinguishable domains that mimic banks, cloud suites, or enterprise SSO portals to harvest login credentials.',
    mitigation: 'Enforce strict DMARC reject policies, phishing-resistant MFA (FIDO2/passkeys), and static homoglyph/edit-distance domain screening.',
  },
  {
    id: 'TP-002',
    name: 'HTML Anchor Text vs. Href Masking',
    category: 'Link Masking',
    severity: 'high',
    languages: ['English', 'Hindi', 'Telugu'],
    indicators: ['Visible text shows trusted domain', 'href attribute redirects to unrelated host', 'URL shorteners concealing final hop'],
    description: 'HTML emails display a secure URL inside the clickable anchor text while pointing the actual hyperlink to an attacker-controlled credential threat page.',
    mitigation: 'Strip untrusted HTML before rendering, inspect raw href targets alongside display text, and defang extracted indicators.',
  },
  {
    id: 'TP-003',
    name: 'AI-Polished Business Email Compromise (BEC)',
    category: 'Social Engineering',
    severity: 'high',
    languages: ['English'],
    indicators: ['Formal corporate register', 'No spelling mistakes', 'Urgent wire/invoice redirect', 'Reply-To mismatch to free webmail'],
    description: 'Language models remove the classic grammar tells of legacy spam, producing polished executive or vendor emails focused on payment redirection.',
    mitigation: 'Never equate polished writing with legitimacy; require out-of-band callback verification for all banking or wire-transfer changes.',
  },
  {
    id: 'TP-004',
    name: 'Regional KYC & OTP Suspension Lures',
    category: 'Credential Harvesting',
    severity: 'critical',
    languages: ['Hindi', 'Telugu', 'English'],
    indicators: ['24-hour account freeze threats', 'OTP/KYC update demand', 'Regional bank impersonation (SBI, HDFC, ICICI)'],
    description: 'Multilingual campaigns target banking customers in Hindi and Telugu using urgent account suspension threats paired with unencrypted KYC verification links.',
    mitigation: 'Deploy script-aware Unicode normalization and multilingual lexicons so non-English lures are scanned natively without translation loss.',
  },
  {
    id: 'TP-005',
    name: 'SPF / DKIM / DMARC Spoofing & Reply Hijack',
    category: 'Authentication Failure',
    severity: 'high',
    languages: ['English', 'Hindi', 'Telugu'],
    indicators: ['spf=fail / softfail', 'dkim=fail or missing signature', 'Reply-To domain ≠ From domain'],
    description: 'Forged sender headers allow attackers to appear as internal IT or finance teams while routing replies back to attacker-controlled inboxes.',
    mitigation: 'Verify full RFC 5322 headers at ingestion and quarantine messages combining failed SPF/DMARC checks with external Reply-To domains.',
  },
  {
    id: 'TP-006',
    name: 'Double-Extension & Active Attachment Lures',
    category: 'Risky Attachment',
    severity: 'critical',
    languages: ['English', 'Hindi', 'Telugu'],
    indicators: ['.pdf.exe / .doc.js filenames', 'HTML smuggling attachments', 'Password-protected archives'],
    description: 'Attackers disguise executable payloads or credential-stealing HTML forms as invoices, payroll sheets, or scanned receipts.',
    mitigation: 'Never execute or render attachments inline; log metadata only and detonate suspicious files inside isolated sandboxes.',
  },
];
