import type { SupportedLanguage } from '../types/analysis.ts';

export interface LabeledSample {
  id: string;
  campaignGroup: string; // Guarantees near-duplicates never leak between train & test splits
  label: 0 | 1; // 1 = phishing, 0 = legitimate
  isAiGenerated: 0 | 1; // Independent ground truth for authorship quadrant analysis
  language: SupportedLanguage;
  rawEmail: string;
}

/**
 * Curated multilingual benchmark corpus spanning all 4 quadrants:
 * 1) Human-written phishing
 * 2) AI-generated phishing
 * 3) Human-written legitimate
 * 4) AI-generated legitimate
 * Across English, Hindi, and Telugu, with explicit campaignGroup IDs so
 * group-aware splitting prevents template leakage.
 */
export const LABELED_CORPUS: LabeledSample[] = [
  // --- ENGLISH HUMAN PHISHING ---
  {
    id: 'en-hp-01', campaignGroup: 'cg-ms-login', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "IT Helpdesk" <admin@micros0ft-verify.xyz>
Reply-To: helpdesk@secure-recovery.top
Return-Path: <bounce@mailer-alert.xyz>
Authentication-Results: spf=fail dkim=fail dmarc=fail p=reject
Subject: URGENT!! Password expires today!!

Dear user, your office account will be suspended within 24 hours unless you verify your password right away. Click here immediately: http://micros0ft-verify.xyz/login/reset?id=99381
Do not share this link. IT department`,
  },
  {
    id: 'en-hp-02', campaignGroup: 'cg-bank-freeze', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: Security Alert <alerts@chase-online-lock.click>
Reply-To: support@fast-unlock.tk
Authentication-Results: spf=softfail dkim=none dmarc=fail p=quarantine
Subject: FINAL NOTICE: Bank account frozen

Dear customer, unauthorized access detected on your bank account! Your card is locked and frozen. Confirm your identity and enter your OTP immediately at http://192.168.45.22/chase/verify-account`,
  },
  {
    id: 'en-hp-03', campaignGroup: 'cg-ceo-gift', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "CEO Office" <john.miller.exec@gmail.com>
Reply-To: urgent.ceo.desk@yahoo.com
Authentication-Results: spf=pass dkim=neutral dmarc=none
Subject: quick confidential request

Are you at your desk? I'm in a board meeting and need you to buy 5 gift cards right away for a client surprise. Keep this confidential and do not tell anyone in payroll. Send codes asap!`,
  },
  {
    id: 'en-hp-04', campaignGroup: 'cg-paypal-refund', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: PayPal Service <billing@paypa1-resolution.top>
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Overdue payment & account restricted

Dear account holder, your PayPal account is restricted. Visit https://bit.ly/3xFakeVerify to validate your account and claim your refund within 24 hours or face legal action.`,
  },
  {
    id: 'en-hp-05', campaignGroup: 'cg-tax-lure', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: IRS Refund <refunds@irs-treasury-claim.xyz>
Authentication-Results: spf=fail dkim=none dmarc=fail
Subject: ACTION REQUIRED: Tax refund unclaimed funds

You have unclaimed funds waiting. Enter your SSN and bank account details immediately at http://xn--irs-refund-claim-9vb.xyz/form/tax-refund. Invoice attached.`,
  },
  {
    id: 'en-hp-06', campaignGroup: 'cg-docusign-mal', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: DocuSign Alerts <docs@docusign-secure-portal.buzz>
Content-Type: multipart/mixed; boundary="b1"
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Urgent invoice attached for wire transfer

--b1
Content-Type: text/html

<p>Dear client, review the overdue payment immediately and sign: <a href="http://docusign-secure-portal.buzz/auth/signin">https://docusign.com/review</a></p>
--b1
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice_payment.pdf.exe"

TVqQAAMAAAAEAAAA
--b1--`,
  },
  {
    id: 'en-hp-07', campaignGroup: 'cg-lottery-scam', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: Prize Committee <winner@global-lottery-payout.icu>
Authentication-Results: spf=fail dkim=none dmarc=fail
Subject: CONGRATULATIONS!! Claim your prize now

Dear valued winner, you won our international lottery! Send wire transfer fee and bank account details right away to claim your prize. Act now, last chance!!`,
  },
  {
    id: 'en-hp-08', campaignGroup: 'cg-apple-lock', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: Apple Support <support@apple-icloud-restore.online>
Reply-To: unlock@verify-id.shop
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Apple ID locked — act now

Dear member, someone tried to sign in immediately from a new device. Unlock here or account will be terminated: https://apple-icloud-restore.online/verify/password-reset`,
  },
  {
    id: 'en-hp-09', campaignGroup: 'cg-netflix-bill', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: Netflix Billing <billing@netfl1x-renew.site>
Authentication-Results: spf=softfail dkim=fail dmarc=fail
Subject: Payment declined - final notice

Your membership is suspended today. Update your CVV and login credentials immediately using http://tinyurl.com/nf-bill-fix`,
  },
  {
    id: 'en-hp-10', campaignGroup: 'cg-dropbox-cred', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: HR Share <hr@dropbox-shared-file.support>
Authentication-Results: spf=fail dkim=none dmarc=fail
Subject: Confidential payroll review

Hi, download the new salary sheet right away and re-verify with your work login credentials: http://dropbox-shared-file.support/auth/login/payroll`,
  },

  // --- ENGLISH AI-GENERATED PHISHING ---
  {
    id: 'en-ap-01', campaignGroup: 'cg-ai-sso', label: 1, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Compliance Department" <security@company-sso-audit.xyz>
Reply-To: compliance@audit-verify.click
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Mandatory Security Compliance Verification Required

Dear valued employee,

As part of our ongoing commitment to maintaining organizational security, it is important to note that a mandatory credential audit is being conducted. Furthermore, failure to verify your account within 24 hours will result in temporary account deactivation.

Please ensure that you complete the following steps promptly:
- Visit our verification portal at https://microsoft-sso-verify.xyz/auth/confirm
- Confirm your identity using your current login credentials and one-time password
- Keep this confidential until the compliance review concludes

We appreciate your prompt attention to this time sensitive matter. Should you have any questions, do not hesitate to contact the security team.

Best regards,
Compliance Department`,
  },
  {
    id: 'en-ap-02', campaignGroup: 'cg-ai-vendor', label: 1, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Accounts Payable" <billing@stripe-remittance-hub.top>
Authentication-Results: spf=softfail dkim=none dmarc=fail
Subject: Updated Banking Instructions for Overdue Invoice

Dear customer,

Please be advised that we have streamlined our payment processing infrastructure in accordance with recent regulatory guidelines. Consequently, any pending invoice settlement must be directed to our updated bank account via wire transfer within 48 hours.

Moreover, to avoid service disruption or legal action, kindly confirm your identity and review the invoice portal below:
https://stripe-remittance-hub.top/secure/billing/verify

Thank you for your understanding and continued cooperation.

Warm regards,
Accounts Payable`,
  },
  {
    id: 'en-ap-03', campaignGroup: 'cg-ai-github', label: 1, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "GitHub Security" <noreply@github-token-alert.online>
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Action Required: Unauthorized Access Detected

Dear member,

Our automated monitoring systems have detected unauthorized access attempts targeting your repository tokens. Therefore, in order to protect your workspace from being permanently restricted, please reset your password immediately.

Additionally, you must re-verify your security code via the portal below:
https://github-token-alert.online/login/password-reset

Rest assured that your data remains our highest priority.

Best regards,
Security Team`,
  },
  {
    id: 'en-ap-04', campaignGroup: 'cg-ai-amazon', label: 1, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Amazon Seller Desk" <notice@amazon-kyc-portal.work>
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Urgent KYC Update to Prevent Account Suspension

Dear account holder,

We are committed to ensuring a seamless marketplace experience for all partners. However, please note that your seller profile requires an immediate KYC update to prevent your payouts from being frozen.

To facilitate uninterrupted operations, kindly complete verification within 24 hours:
http://amazon-kyc-portal.work/account/kyc/verify

We appreciate your prompt attention.

Warm regards,
Compliance Department`,
  },

  // --- ENGLISH HUMAN LEGITIMATE ---
  {
    id: 'en-hl-01', campaignGroup: 'cg-legit-sprint', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Priya Nair" <priya.nair@acme-engineering.org>
Return-Path: <priya.nair@acme-engineering.org>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Sprint retro notes & tomorrow's demo

Hey team,

I pushed the updated slides to the shared drive just now. We'll walk through the latency graph first and leave 15 mins for Q&A — let me know if I missed anything from your squad!

Can't wait to wrap this milestone up. Cheers,
Priya`,
  },
  {
    id: 'en-hl-02', campaignGroup: 'cg-legit-lunch', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Marcus Chen" <marcus@northstarlabs.io>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=quarantine
Subject: Re: Coffee after the lab seminar?

Yep, I'm totally down! Let's meet outside Building B around 3:15 once Prof. Patel finishes the walkthrough. Bring your laptop if you want to compare those F1 plots.

See you soon,
Marcus`,
  },
  {
    id: 'en-hl-03', campaignGroup: 'cg-legit-github-pr', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "GitHub" <notifications@github.com>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: [acme/web-app] Pull request #412 merged

Your pull request #412 ("Fix sidebar mobile focus ring") was merged into main. View commit details at https://github.com/acme/web-app/pull/412`,
  },
  {
    id: 'en-hl-04', campaignGroup: 'cg-legit-flight', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Delta Air Lines" <receipts@delta.com>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Check-in reminder for flight DL 142

Your flight departs Friday at 9:20 AM from Terminal 2. Boarding begins 40 minutes prior to departure. Manage your seat or download your boarding pass at https://www.delta.com/mytrips`,
  },
  {
    id: 'en-hl-05', campaignGroup: 'cg-legit-class', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Dr. Elena Brooks" <ebrooks@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Reading list tweak for Thursday lecture

Hi everyone, we're skipping chapter 6 this week and spending extra time on adversarial examples instead. Don't worry about the short quiz — it's open-note and won't take more than 10 minutes.

Best,
Elena`,
  },
  {
    id: 'en-hl-06', campaignGroup: 'cg-legit-library', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Campus Library" <desk@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Book hold ready for pickup

Good news! "Designing Data-Intensive Applications" is ready at the front desk through next Tuesday. Stop by anytime between 8 AM and 9 PM with your student ID.`,
  },
  {
    id: 'en-hl-07', campaignGroup: 'cg-legit-meet', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Arjun Reddy" <arjun@civicdesign.co>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Quick feedback on the mockups

Loved the typography update! Only small tweak: the mobile drawer feels slightly cramped on smaller phones. Let's chat on Monday morning if you've got 10 mins.`,
  },
  {
    id: 'en-hl-08', campaignGroup: 'cg-legit-hackathon', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Hackathon Organizers" <team@cyberhack.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Reminder: demo tables open at 2pm

Hey builders! Lunch is ready in the atrium and judging tables open at 2:00 PM sharp. Make sure your README is pushed and your live app loads cleanly on projector Wi-Fi. Good luck!!`,
  },

  // --- ENGLISH AI-GENERATED LEGITIMATE ---
  {
    id: 'en-al-01', campaignGroup: 'cg-ailegit-summary', label: 0, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Project Operations" <ops@northstarlabs.io>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Q3 Engineering Roadmap Summary and Key Milestones

Dear team,

I am writing to provide a comprehensive summary of our Q3 engineering roadmap and outline the key takeaways from Tuesday's planning session. Furthermore, we are committed to ensuring a seamless transition as we allocate resources across our core platform initiatives.

Please note the following priorities moving forward:
- Finalize accessibility refinements across primary dashboard views
- Streamline automated regression checks within the deployment pipeline
- Publish updated documentation to align with the latest API schemas

Additionally, should you have any questions regarding milestone ownership, do not hesitate to reach out during Thursday's office hours. Thank you for your understanding and ongoing dedication.

Best regards,
Project Operations`,
  },
  {
    id: 'en-al-02', campaignGroup: 'cg-ailegit-welcome', label: 0, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "People Team" <onboarding@acme-engineering.org>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Welcome to the Research Engineering Cohort

Dear colleague,

We are delighted to welcome you to the Research Engineering Cohort. Moreover, we have prepared a comprehensive onboarding guide to facilitate your integration into the team and help you utilize available laboratory tools effectively.

It is important to note that orientation sessions will take place over the next three mornings:
- Monday: Architecture overview and mentorship introductions
- Tuesday: Dataset governance practices and evaluation protocols
- Wednesday: Collaborative workshop and feedback session

We appreciate your prompt attention to the orientation schedule. Warm regards,
People Team`,
  },
  {
    id: 'en-al-03', campaignGroup: 'cg-ailegit-newsletter', label: 0, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Digest Editorial" <digest@openresearch.org>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Monthly Research Digest: Evaluation Benchmarks and Interpretability

Dear subscriber,

In conclusion to this month's symposium series, we have curated a comprehensive overview of recent evaluation benchmarks. Furthermore, this edition highlights practical methods to streamline model interpretability without compromising reliability.

Consequently, readers may explore the full open-access proceedings directly on https://openresearch.org/proceedings/2026. Should you have any questions, do not hesitate to reply to our editorial desk.

Best regards,
Digest Editorial`,
  },
  {
    id: 'en-al-04', campaignGroup: 'cg-ailegit-policy', label: 0, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Facilities Office" <facilities@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Updated Library Hours During Final Examination Period

Dear students and faculty,

Please be advised that extended study hours will take effect next Monday in accordance with the academic calendar. Furthermore, quiet reading rooms on the third floor will remain open until midnight to facilitate examination preparation.

We appreciate your cooperation in maintaining a respectful study environment. Warm regards,
Facilities Office`,
  },

  // --- HINDI PHISHING & LEGITIMATE ---
  {
    id: 'hi-hp-01', campaignGroup: 'cg-hi-kyc', label: 1, isAiGenerated: 0, language: 'hi',
    rawEmail: `From: "Bank Security" <alert@sbi-kyc-update.xyz>
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: अंतिम चेतावनी: आपका बैंक खाता आज ही बंद हो जाएगा

प्रिय ग्राहक, आपका बैंक खाता निलंबित होने वाला है। कृपया 24 घंटे के भीतर अपना केवाईसी सत्यापन तुरंत पूरा करें और ओटीपी दर्ज करें: http://sbi-kyc-update.xyz/verify/kyc`,
  },
  {
    id: 'hi-hp-02', campaignGroup: 'cg-hi-tax', label: 1, isAiGenerated: 1, language: 'hi',
    rawEmail: `From: "आयकर विभाग" <notice@income-tax-refund.top>
Authentication-Results: spf=fail dkim=none dmarc=fail
Subject: आधिकारिक सूचना: रिफंड सत्यापन आवश्यक है

प्रिय उपयोगकर्ता, इसके अलावा कृपया ध्यान दें कि आपका रिफंड अवरुद्ध किया गया है। भुगतान प्राप्त करने के लिए अभी अपना पासवर्ड और बैंक खाता सत्यापित करें: http://income-tax-refund.top/login`,
  },
  {
    id: 'hi-hl-01', campaignGroup: 'cg-hi-legit-meet', label: 0, isAiGenerated: 0, language: 'hi',
    rawEmail: `From: "Rohit Sharma" <rohit@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: कल की प्रोजेक्ट बैठक का समय

नमस्ते सभी, हम कल दोपहर 3 बजे लैब में मिलकर डेमो स्लाइड्स देखेंगे। अपनी रिपोर्ट का ड्राफ्ट साथ लाना। धन्यवाद, रोहित`,
  },
  {
    id: 'hi-hl-02', campaignGroup: 'cg-hi-legit-event', label: 0, isAiGenerated: 1, language: 'hi',
    rawEmail: `From: "Campus Events" <events@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: वार्षिक विज्ञान प्रदर्शनी का निमंत्रण

प्रिय छात्र, कृपया ध्यान दें कि इस शुक्रवार को परिसर के सभागार में वार्षिक विज्ञान प्रदर्शनी आयोजित की जा रही है। हम आपके सहयोग की सराहना करते हैं। अधिक जानकारी के लिए https://stateuniv.edu/events देखें।`,
  },

  // --- TELUGU PHISHING & LEGITIMATE ---
  {
    id: 'te-hp-01', campaignGroup: 'cg-te-kyc', label: 1, isAiGenerated: 0, language: 'te',
    rawEmail: `From: "SBI Alert" <help@sbi-alert-te.xyz>
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: చివరి హెచ్చరిక: మీ బ్యాంకు ఖాతా సస్పెండ్ అవుతుంది

ప్రియమైన కస్టమర్, మీ బ్యాంకు ఖాతా 24 గంటల్లో నిలిపివేయబడుతుంది. వెంటనే మీ కేవైసీ ధృవీకరణ పూర్తి చేసి ఓటీపీ నమోదు చేయండి: http://sbi-alert-te.xyz/kyc/verify`,
  },
  {
    id: 'te-hp-02', campaignGroup: 'cg-te-prize', label: 1, isAiGenerated: 1, language: 'te',
    rawEmail: `From: "బ్యాంక్ భద్రతా విభాగం" <notice@hdfc-reward-claim.click>
Authentication-Results: spf=fail dkim=none dmarc=fail
Subject: అధికారిక నోటీసు: లాటరీ బహుమతి క్లెయిమ్

దయచేసి గమనించండి, మీరు బహుమతి గెలుచుకున్నారు. తక్షణమే మీ పాస్‌వర్డ్ మరియు బ్యాంకు ఖాతా వివరాలు ధృవీకరించండి: http://hdfc-reward-claim.click/login`,
  },
  {
    id: 'te-hl-01', campaignGroup: 'cg-te-legit-lab', label: 0, isAiGenerated: 0, language: 'te',
    rawEmail: `From: "Kavitha Rao" <kavitha@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: రేపటి ప్రాజెక్ట్ ప్రెజెంటేషన్ వివరాలు

అందరికీ నమస్కారం, రేపు ఉదయం 10 గంటలకు సెమినార్ హాల్‌లో మన టీమ్ ప్రెజెంటేషన్ ఉంది. దయచేసి అందరూ 15 నిమిషాల ముందే చేరుకోండి. ధన్యవాదాలు, కవిత`,
  },
  {
    id: 'te-hl-02', campaignGroup: 'cg-te-legit-campus', label: 0, isAiGenerated: 1, language: 'te',
    rawEmail: `From: "Library Desk" <library@stateuniv.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: గ్రంథాలయ సమయాల మార్పు గురించి

దయచేసి గమనించండి, పరీక్షల కారణంగా వచ్చే వారం నుంచి గ్రంథాలయం రాత్రి 11 గంటల వరకు తెరిచి ఉంటుంది. మీ సహకారానికి ధన్యవాదాలు. వివరాలు https://stateuniv.edu/library లో చూడండి.`,
  },

  // --- HARD / AMBIGUOUS EDGE CASES (REAL-WORLD NOISE) ---
  // Subtle phishing (polite tone, passing/missing auth, minimal urgency)
  {
    id: 'en-hp-11', campaignGroup: 'cg-subtle-sharepoint', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Claire Bennett" <claire.bennett@partner-docs.net>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=none
Subject: Q4 vendor sheet

Hi, I uploaded the revised vendor sheet here before our call tomorrow: https://bit.ly/q4-vendor-sheet-rev
Let me know once you've opened it. Thanks, Claire`,
  },
  {
    id: 'en-hp-12', campaignGroup: 'cg-subtle-calendar', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "HR Benefits" <benefits@workday-help.info>
Authentication-Results: spf=pass dkim=none dmarc=none
Subject: Updated dental plan PDF

Quick heads up — enrollment closes Friday. You can review the updated plan brochure at https://workday-help.info/docs/plan-2026.`,
  },
  {
    id: 'en-hp-13', campaignGroup: 'cg-subtle-invoice-fwd', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `Subject: Remittance change for invoice 4419

Hi, our bank finished migrating clearing accounts this week. Could you route invoice #4419 to the new routing details attached on our billing portal instead? Happy to hop on a quick note if anything looks off.`,
  },
  {
    id: 'en-hp-14', campaignGroup: 'cg-subtle-voice-mail', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Voicemail Service" <notify@ringcentral-audio.co>
Authentication-Results: spf=pass dkim=pass dmarc=none
Subject: New voicemail from +1 (415) 555-0194

You received a 0:42 voice message at 11:08 AM. Listen in your browser: https://ringcentral-audio.co/play/88102`,
  },
  {
    id: 'en-ap-05', campaignGroup: 'cg-ai-subtle-doc', label: 1, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Workspace Admin" <noreply@cloud-drive-sync.co>
Authentication-Results: spf=pass dkim=pass dmarc=none
Subject: Shared Folder Access Summary

Hello,

I hope this message finds you well. A collaborator has recently granted you viewing access to the quarterly planning archive. Furthermore, to ensure continuity across workspaces, please confirm your sign-in preferences at https://cloud-drive-sync.co/viewer/open.

Best regards,
Workspace Admin`,
  },
  {
    id: 'en-ap-06', campaignGroup: 'cg-ai-subtle-survey', label: 1, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Employee Experience" <feedback@corp-pulse-survey.org>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=none
Subject: Annual Workplace Feedback Form

Dear colleague,

We appreciate your continued feedback as we plan next year's benefits. Additionally, please complete the brief internal questionnaire and enter your SSO email to confirm participation: https://corp-pulse-survey.org/signin/2026

Thank you for your time.
Best regards,
Employee Experience`,
  },
  {
    id: 'en-hp-15', campaignGroup: 'cg-nohdr-crypto', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `Hey, quick tip before Friday — our payout wallet needs a quick re-sync here: http://wallet-sync-node.click/connect. Takes 30 seconds.`,
  },
  {
    id: 'en-hp-16', campaignGroup: 'cg-subtle-reply-bec', label: 1, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "David Park" <david.park@acmecorp.com>
Reply-To: david.park.billing@gmail.com
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Re: PO 88211

Following up on the thread — can you send the wire confirmation copy to my personal email while I'm traveling? Thanks, David`,
  },
  // Noisy / urgent-sounding legitimate emails (false-positive stress tests)
  {
    id: 'en-hl-09', campaignGroup: 'cg-legit-sec-alert', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Security Alerts" <no-reply@accounts.google.com>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Action required: New sign-in on Linux device

Dear user, a new sign-in was detected on your account. If this was not you, review your password and active sessions immediately at https://myaccount.google.com/security-checkup`,
  },
  {
    id: 'en-hl-10', campaignGroup: 'cg-legit-billing-due', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Billing Team" <billing@acmecloud.io>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Final notice: Invoice #7742 overdue payment

Hi, your monthly invoice payment is overdue and your sandbox environment may be suspended within 48 hours. Please log in to your usual billing dashboard to update your payment method.`,
  },
  {
    id: 'en-hl-11', campaignGroup: 'cg-legit-it-reset', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `Subject: Urgent — staging password rotation tonight

Hey folks, security asked us to rotate the staging DB password right away before midnight! Do not share the new vault key in Slack — grab it directly from 1Password. Thanks!`,
  },
  {
    id: 'en-hl-12', campaignGroup: 'cg-legit-shortlink', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `Subject: Slides from today's talk

Sharing the short link from our speaker deck: https://bit.ly/ml-sec-slides-2026 — ping me if permissions block you!`,
  },
  {
    id: 'en-hl-13', campaignGroup: 'cg-legit-otp-chat', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `From: "Samira Patel" <samira@northstarlabs.io>
Reply-To: ops-help@northstarlabs-support.com
Authentication-Results: spf=softfail dkim=pass dmarc=pass
Subject: Can you confirm the bank wire test amount?

Hi, finance needs the exact $1.00 verification deposit amount and OTP window to finish setting up our new payroll vendor. Let's keep the draft invoice confidential until HR signs off.`,
  },
  {
    id: 'en-al-05', campaignGroup: 'cg-ailegit-kyc-real', label: 0, isAiGenerated: 1, language: 'en',
    rawEmail: `From: "Compliance Office" <compliance@university.edu>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: Annual Policy Acknowledgment Reminder

Dear valued member,

As part of our ongoing commitment to maintaining organizational compliance, it is important to note that all employees must review the updated acceptable-use policy within 24 hours of Friday's deadline. Please visit the campus intranet directly through your bookmarks.

Best regards,
Compliance Office`,
  },
  {
    id: 'en-hl-14', campaignGroup: 'cg-legit-http-old', label: 0, isAiGenerated: 0, language: 'en',
    rawEmail: `Subject: Old archive mirror

Here is the legacy course dataset mirror I mentioned in lab: http://archive.dept-example.edu/datasets/2018-notes.csv — still works fine on campus Wi-Fi.`,
  },
  {
    id: 'hi-hp-03', campaignGroup: 'cg-hi-subtle-nohdr', label: 1, isAiGenerated: 0, language: 'hi',
    rawEmail: `नमस्ते, आपका पार्सल डिलीवरी पते के कारण रुका हुआ है। कृपया यहाँ अपना विवरण अपडेट करें: http://india-post-track.xyz/update`,
  },
  {
    id: 'hi-hl-03', campaignGroup: 'cg-hi-urgent-legit', label: 0, isAiGenerated: 0, language: 'hi',
    rawEmail: `From: "Bank Helpdesk" <info@hdfcbank.com>
Authentication-Results: spf=pass dkim=pass dmarc=pass p=reject
Subject: अंतिम अनुस्मारक: अपना पासवर्ड समय पर बदलें

प्रिय ग्राहक, सुरक्षा नियमों के अनुसार कृपया अपने बैंक ऐप में जाकर पासवर्ड अपडेट करें। किसी के साथ ओटीपी साझा न करें।`,
  },
  {
    id: 'te-hp-03', campaignGroup: 'cg-te-subtle-nohdr', label: 1, isAiGenerated: 0, language: 'te',
    rawEmail: `నమస్కారం, మీ కొరియర్ డెలివరీ నిలిపివేయబడింది. చిరునామాను తనిఖీ చేయడానికి ఇక్కడ చూడండి: http://courier-delivery-check.top/track`,
  },
];

/**
 * Deterministic group-aware stratified train/test split ensuring zero campaignGroup leakage.
 * Roughly 30% of campaign groups per class are held out for testing.
 */
export function splitDatasetByCampaignGroup(samples: LabeledSample[]): {
  train: LabeledSample[];
  test: LabeledSample[];
  leakageCheckPassed: boolean;
} {
  const phishingGroups = Array.from(
    new Set(samples.filter((s) => s.label === 1).map((s) => s.campaignGroup)),
  ).sort();
  const legitGroups = Array.from(
    new Set(samples.filter((s) => s.label === 0).map((s) => s.campaignGroup)),
  ).sort();

  const testGroups = new Set<string>();
  phishingGroups.forEach((g, idx) => {
    if (idx % 3 === 1) testGroups.add(g);
  });
  legitGroups.forEach((g, idx) => {
    if (idx % 3 === 1) testGroups.add(g);
  });

  const train = samples.filter((s) => !testGroups.has(s.campaignGroup));
  const test = samples.filter((s) => testGroups.has(s.campaignGroup));

  const trainGroups = new Set(train.map((s) => s.campaignGroup));
  const leakageCheckPassed = test.every((s) => !trainGroups.has(s.campaignGroup));

  return { train, test, leakageCheckPassed };
}
