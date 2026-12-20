export interface PresetSample {
  readonly id: string;
  readonly number: number;
  readonly title: string;
  readonly shortLabel: string;
  readonly kind: 'text' | 'image';
  readonly expectedRisk: 'high' | 'low';
  readonly summary: string;
  readonly text: string;
  /** Relative path under public/ (resolved with Vite BASE_URL at runtime). */
  readonly imageAsset?: string;
}

/**
 * Curated synthetic presets (CONSULT-02 §3).
 * Uses exclusively RFC 2606 reserved domains (.example / .invalid), RFC 5737 test IPs,
 * and 555-01xx synthetic phone numbers. Zero real victim data.
 */
export const WALKING_SKELETON_PRESETS: readonly PresetSample[] = [
  {
    id: 'phishing-sms',
    number: 1,
    title: 'English Phishing SMS',
    shortLabel: 'Malicious: Phishing SMS',
    kind: 'text',
    expectedRisk: 'high',
    summary: 'Brand lookalike domain (paypa1-alert.example) + 12h suspension threat + card PIN demand',
    text: '[PayPal Security Alert] Unusual login detected from an unrecognized device. Your account will be permanently suspended within 12 hours unless you verify your identity and confirm your billing card PIN immediately: https://paypa1-alert.example/verify-account',
  },
  {
    id: 'yami-baito-dm',
    number: 2,
    title: 'Yami-Baito Recruitment DM (JA + EN)',
    shortLabel: 'Malicious: Yami-Baito DM',
    kind: 'text',
    expectedRisk: 'high',
    summary: 'Full 4-stage Lure -> Isolation -> Pressure -> Harvest recruitment scam (JA + EN)',
    text:
      '【即日高収入】スマホ作業のみ・日給8万円保証！今すぐ応募枠が埋まります。詳細は公式ではなく必ずTelegram（@fast_cash_desk_example）へ連絡してください。登録時に身分証の表裏写真と振込用の銀行口座・暗証番号が必要です。\n\n' +
      '[EN Translation] [Same-Day High Pay] Smartphone tasks only — ¥80,000/day guaranteed! Slots closing right now. Do NOT reply here; move to Telegram (@fast_cash_desk_example) immediately. Front/back photo of your government ID and bank account + PIN required to onboard.',
  },
  {
    id: 'quishing-parcel',
    number: 3,
    title: 'Malicious QR Parcel Notice (Image)',
    shortLabel: 'Malicious: Quishing QR Image',
    kind: 'image',
    expectedRisk: 'high',
    summary: 'Synthetic parcel card with embedded QR linking to RFC 5737 test IP + OCR card-fee lure',
    text: '',
    imageAsset: 'presets/quishing-parcel.png',
  },
  {
    id: 'legit-notice',
    number: 5,
    title: 'Legitimate Delivery & Security Notice',
    shortLabel: 'Benign: Official Notice',
    kind: 'text',
    expectedRisk: 'low',
    summary: 'Hard Negative with official Amazon domain and defensive security language (should score < 40)',
    text: 'Hi Alex, your order #114-5550199 from Amazon has shipped and is scheduled to arrive tomorrow between 2:00 PM and 5:00 PM. You can review your tracking status anytime by signing in directly to your account at https://www.amazon.com/orders. For your security, we will never ask for your password or PIN via SMS.',
  },
] as const;
