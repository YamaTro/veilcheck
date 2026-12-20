import type { AttackStageId, RiskLevel } from '../core/scoring';

export interface PresetSample {
  readonly id: string;
  readonly number: number;
  readonly title: string;
  readonly shortLabel: string;
  readonly categoryTag: string;
  readonly kind: 'text' | 'image';
  readonly expectedRisk: RiskLevel;
  /** Expected risk score band [min, max] from CONSULT-02 §3 (0–100 scale). */
  readonly expectedBand: readonly [number, number];
  readonly expectedStages: readonly AttackStageId[];
  readonly summary: string;
  readonly text: string;
  /** Relative path under public/ (resolved with Vite BASE_URL at runtime). */
  readonly imageAsset?: string;
  /** Reference QR payload embedded in imageAsset for offline/unit verification. */
  readonly referenceQrPayload?: string;
  /** Reference English text rendered on imageAsset for offline/unit verification. */
  readonly referenceOcrText?: string;
}

/**
 * Complete 8 synthetic presets (CONSULT-02 §3 specification).
 * Uses exclusively RFC 2606 reserved domains (.example / .invalid), RFC 5737 test IPs,
 * fictional shortener path (-example), official amazon.com for Hard Negative, and 555-01xx
 * synthetic phone numbers. Zero real victim data or live malicious infrastructure.
 */
export const PRESETS: readonly PresetSample[] = [
  {
    id: 'phishing-sms',
    number: 1,
    title: 'English Phishing SMS',
    shortLabel: '1. Phishing SMS',
    categoryTag: 'Smishing',
    kind: 'text',
    expectedRisk: 'high',
    expectedBand: [85, 95],
    expectedStages: ['isolation', 'pressure', 'harvest'],
    summary:
      'Brand lookalike domain (paypa1-alert.example, Levenshtein=1) + 12-hour suspension threat + billing card PIN demand.',
    text: '[PayPal Security Alert] Unusual login detected from an unrecognized device. Your account will be permanently suspended within 12 hours unless you verify your identity and confirm your billing card PIN immediately: https://paypa1-alert.example/verify-account',
  },
  {
    id: 'yami-baito-dm',
    number: 2,
    title: 'Yami-Baito Recruitment DM (JA + EN)',
    shortLabel: '2. Yami-Baito DM',
    categoryTag: 'JA + EN · 4-Stage',
    kind: 'text',
    expectedRisk: 'high',
    expectedBand: [90, 98],
    expectedStages: ['lure', 'isolation', 'pressure', 'harvest'],
    summary:
      'Full 4-stage Lure → Isolation → Pressure → Harvest recruitment scam (Japanese + English translation) demanding government ID & bank PIN on Telegram.',
    text:
      '【即日高収入】スマホ作業のみ・日給8万円保証！今すぐ応募枠が埋まります。詳細は公式ではなく必ずTelegram（@fast_cash_desk_example）へ連絡してください。登録時に身分証の表裏写真と振込用の銀行口座・暗証番号が必要です。\n\n' +
      '[EN Translation] [Same-Day High Pay] Smartphone tasks only — ¥80,000/day guaranteed! Slots closing right now. Do NOT reply here; move to Telegram (@fast_cash_desk_example) immediately. Front/back photo of your government ID and bank account + PIN required to onboard.',
  },
  {
    id: 'quishing-parcel',
    number: 3,
    title: 'Malicious QR Parcel Notice (Image)',
    shortLabel: '3. Quishing QR',
    categoryTag: 'Image · QR + OCR',
    kind: 'image',
    expectedRisk: 'high',
    expectedBand: [82, 92],
    expectedStages: ['lure', 'isolation', 'pressure', 'harvest'],
    summary:
      'Synthetic parcel delivery slip with embedded QR code linking to RFC 5737 test IP (198.51.100.42) + OCR unpaid customs fee lure.',
    text: '',
    imageAsset: 'presets/quishing-parcel.png',
    referenceQrPayload:
      'http://198.51.100.42/fedex-customs-pay/card-confirm?pkg=EX84920',
    referenceOcrText:
      'DELIVERY NOTICE - FINAL ATTEMPT\nYour express parcel #EX-84920 could not be delivered due to an unpaid $2.95 customs fee.\nScan the QR code within 24 hours to enter your card details and reschedule, or your package will be returned.',
  },
  {
    id: 'adversarial-obfuscation',
    number: 4,
    title: 'Adversarial Obfuscation',
    shortLabel: '4. Adversarial X-Ray',
    categoryTag: 'Homoglyph + ZWSP',
    kind: 'text',
    expectedRisk: 'high',
    expectedBand: [80, 92],
    expectedStages: ['isolation', 'pressure', 'harvest'],
    summary:
      'Cyrillic homoglyphs (U+0410/0430/043E), zero-width spaces (U+200B), dot-split Telegram/ID, leetspeak, and Punycode .invalid URL.',
    // Deliberate Cyrillic confusables (\u0410, \u0430, \u043E) + ZWSP (\u200B) per CONSULT-02 §3
    text: 'Urgent notice from \u0410m\u0430z\u043En Support: Your \u0430cc\u043Eunt will be l\u200Bocked t\u200Boday. Cont@ct our T.e.l.e.g.r.a.m desk or visit https://xn--amazn-support-example.invalid/r3set to upload your I.D. card and p@ssword.',
  },
  {
    id: 'legit-notice',
    number: 5,
    title: 'Legitimate Delivery & Security Notice',
    shortLabel: '5. Legit Notice (Benign)',
    categoryTag: 'Hard Negative',
    kind: 'text',
    expectedRisk: 'low',
    expectedBand: [5, 22],
    expectedStages: [],
    summary:
      'Hard Negative with official amazon.com domain and defensive security language ("never ask for your password or PIN") — proves zero false positives.',
    text: 'Hi Alex, your order #114-5550199 from Amazon has shipped and is scheduled to arrive tomorrow between 2:00 PM and 5:00 PM. You can review your tracking status anytime by signing in directly to your account at https://www.amazon.com/orders. For your security, we will never ask for your password or PIN via SMS.',
  },
  {
    id: 'fake-tech-support',
    number: 6,
    title: 'Fake Tech Support Warning',
    shortLabel: '6. Fake Support',
    categoryTag: 'Authority Threat',
    kind: 'text',
    expectedRisk: 'high',
    expectedBand: [78, 90],
    expectedStages: ['isolation', 'pressure', 'harvest'],
    summary:
      'Authority impersonation (Apple Security Desk) + 15-minute debit threat + toll-free 555 phone diversion + OTP & gift card demand.',
    text: 'CRITICAL ALERT — Apple Security Desk: Suspicious unauthorized charge of $1,299.00 and trojan activity detected on your Apple ID. To stop automatic debit within 15 minutes, call our toll-free recovery officer immediately at +1-800-555-0199 and provide your one-time verification code and gift card settlement reference.',
  },
  {
    id: 'remote-task-scam',
    number: 7,
    title: 'High-Pay Remote Task Scam',
    shortLabel: '7. Remote Task Scam',
    categoryTag: 'Zero-URL Scam',
    kind: 'text',
    expectedRisk: 'high',
    expectedBand: [76, 88],
    expectedStages: ['lure', 'isolation', 'harvest'],
    summary:
      'URL-free English task scam: unrealistic daily pay ($350–$500/day) → WhatsApp 555 diversion → refundable crypto starter fee.',
    text: 'Hello! We are hiring remote product reviewers — earn $350 to $500 per day working just 30 minutes from your phone, no experience needed. Message our HR coordinator exclusively on WhatsApp (+1-202-555-0148) with code VIP88 to activate your account and deposit a refundable $50 starter fee via crypto wallet.',
  },
  {
    id: 'fake-giveaway-airdrop',
    number: 8,
    title: 'Fake Giveaway / Crypto Airdrop',
    shortLabel: '8. Crypto Giveaway',
    categoryTag: 'Shortener + Seed',
    kind: 'text',
    expectedRisk: 'high',
    expectedBand: [74, 86],
    expectedStages: ['lure', 'isolation', 'pressure', 'harvest'],
    summary:
      'Prize lure (2.5 ETH) + 10-minute expiration pressure + shortened URL structure (never fetched) + recovery seed phrase harvest.',
    text: 'CONGRATULATIONS!! You were randomly selected to claim 2.5 ETH ($6,000 value) in our anniversary reward pool! Claim window expires in 10 minutes — tap https://bit.ly/claim-eth-example now and connect your recovery seed phrase to receive instant payout.',
  },
] as const;

/** Backward-compatible alias for earlier Walking Skeleton imports. */
export const WALKING_SKELETON_PRESETS: readonly PresetSample[] = PRESETS;
