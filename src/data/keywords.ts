export type SignalCategory =
  | 'urgency'
  | 'excessive_reward'
  | 'external_app'
  | 'personal_info';

export interface KeywordDictionary {
  readonly en: readonly string[];
  readonly ja: readonly string[];
}

/**
 * Bilingual (EN/JA) signal dictionaries for the 4 core forensic groups:
 * 1. urgency          -> Pressure stage
 * 2. excessive_reward -> Lure stage
 * 3. external_app     -> Isolation stage
 * 4. personal_info    -> Harvest stage
 */
export const KEYWORD_GROUPS: Readonly<Record<SignalCategory, KeywordDictionary>> = {
  urgency: {
    en: [
      'urgent',
      'immediately',
      'act now',
      'final notice',
      'final attempt',
      'within 24 hours',
      'within 12 hours',
      'within 15 minutes',
      'within 10 minutes',
      'expires in',
      'expiring soon',
      'account suspended',
      'permanently suspended',
      'will be suspended',
      'will be locked',
      'account locked',
      'unusual login',
      'unauthorized charge',
      'critical alert',
      'security alert',
      'action required',
      'asap',
      'slots closing',
      'limited slots',
      'legal action',
      'automatic debit',
      'unpaid customs fee',
      'package will be returned',
      'last chance',
      'verify immediately',
      'verify now',
      'confirm immediately',
      'trojan activity',
      'malware',
      'suspended',
      'locked today',
      'freeze',
      'frozen',
      'deactivate',
    ],
    ja: [
      '至急',
      '緊急',
      '今すぐ',
      '直ちに',
      '24時間以内',
      '12時間以内',
      '本日中',
      '期限切れ',
      '最終通知',
      '最終警告',
      '凍結',
      '利用停止',
      'アカウント停止',
      '不正ログイン',
      '法的措置',
      '差し押さえ',
      '枠が埋まり',
      '残りわずか',
      '返送されます',
      '未払い',
      '関税',
    ],
  },
  excessive_reward: {
    en: [
      'same-day high pay',
      'same-day pay',
      'high pay',
      'guaranteed',
      'per day',
      'easy money',
      'no experience needed',
      'smartphone tasks',
      'remote product reviewers',
      'congratulations',
      'randomly selected',
      'reward pool',
      'claim your prize',
      'instant payout',
      'free crypto',
      'airdrop',
      'unclaimed reward',
      'cash bonus',
      'work from phone',
      'working just 30 minutes',
      'risk-free',
      'make money fast',
      'quick cash',
      'fast cash',
    ],
    ja: [
      '闇バイト',
      '高額報酬',
      '高収入',
      '即日高収入',
      '即日払',
      '日給',
      '万円保証',
      '簡単作業',
      'スマホ作業',
      '未経験歓迎',
      '誰でも稼げる',
      '簡単に稼げる',
      '当選',
      '賞金',
      '無料配布',
      'キャッシュバック',
      '高額案件',
      'ホワイト案件',
      '裏バイト',
    ],
  },
  external_app: {
    en: [
      'telegram',
      'whatsapp',
      'signal',
      'viber',
      'wechat',
      'move to telegram',
      'contact us on',
      'message us on',
      'exclusively on',
      'do not reply here',
      'off-platform',
      'toll-free',
      'recovery officer',
      'scan the qr',
      'private desk',
    ],
    ja: [
      'テレグラム',
      'ライン',
      'シグナル',
      '公式ではなく',
      'こちらではなく',
      '外部アプリ',
      '個別連絡',
      '直接連絡',
      'qrコード',
      'lineへ',
      'lineに',
      'lineで',
    ],
  },
  personal_info: {
    en: [
      'password',
      'card pin',
      'billing card',
      'card details',
      'credit card',
      'debit card',
      'bank account',
      'routing number',
      'social security',
      'ssn',
      'government id',
      'id card',
      'photo of your id',
      'passport',
      'driver license',
      'verification code',
      'one-time verification code',
      'otp',
      'seed phrase',
      'recovery seed phrase',
      'recovery phrase',
      'private key',
      'crypto wallet',
      'starter fee',
      'refundable fee',
      'gift card',
      'wire transfer',
      'verify your identity',
      'upload your id',
      'enter your card',
      'customs fee',
      'settlement reference',
      'pin',
    ],
    ja: [
      '身分証',
      '本人確認書類',
      '免許証',
      'マイナンバー',
      '顔写真',
      '表裏写真',
      '口座番号',
      '銀行口座',
      '暗証番号',
      'キャッシュカード',
      'クレジットカード',
      'パスワード',
      '認証コード',
      'ワンタイムパスワード',
      '送金',
      '振込',
      '先払い',
      'ギフトカード',
      '電子マネー',
      'シードフレーズ',
      'ウォレット',
    ],
  },
} as const;

/**
 * Defensive / negation phrases that suppress false-positive credential hits
 * in legitimate security notices (e.g., "we will never ask for your password or PIN").
 */
export const NEGATION_CONTEXT_PATTERNS: readonly RegExp[] = [
  /\b(?:we|our team|support|bank)\s+will\s+never\s+(?:ask|request|require)\b/i,
  /\bnever\s+(?:ask|request|share|send|give\s+out|disclose)\b/i,
  /\bdo\s+not\s+(?:share|send|give|disclose|enter)\b/i,
  /\bdon'?t\s+(?:share|send|give|disclose|enter)\b/i,
  /\b(?:beware\s+of|watch\s+out\s+for|protect\s+yourself\s+from)\s+(?:scams?|phishing|fraud)\b/i,
  /\b(?:scam|phishing|fraud)\s+(?:awareness|warning|alert|prevention|education|tip)\b/i,
  /(?:お聞きする|お尋ねする|尋ねる|要求する|求める|伺う)ことは(?:ありません|ございません)/,
  /(?:教え|入力し|送信し|伝え)ないでください/,
  /(?:詐欺|フィッシング)に(?:ご注意|注意喚起)/,
];

/**
 * High-abuse TLDs frequently observed in smishing and credential phishing.
 * Note: RFC 2606 `.example` is intentionally excluded to avoid false positives on neutral test domains.
 */
export const DANGEROUS_TLDS: ReadonlySet<string> = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'work',
  'zip',
  'mov',
  'buzz',
  'icu',
  'pw',
  'cc',
  'vip',
  'loan',
  'win',
  'rest',
  'cfd',
  'sbs',
  'cyou',
  'shop',
  'club',
  'online',
  'site',
  'bid',
  'kim',
  'men',
  'date',
  'stream',
  'download',
  'racing',
  'party',
  'trade',
  'monster',
  'su',
  'ru',
  'cn',
]);

/**
 * Known URL shortener hostnames evaluated structurally (never fetched/expanded).
 */
export const SHORTENER_DOMAINS: ReadonlySet<string> = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'adf.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'v.gd',
  'bl.ink',
  's.id',
  'x.gd',
  'u.to',
  'lnkd.in',
  'qr.ae',
  'bitly.com',
  'short.io',
  'dub.sh',
  't.ly',
]);

/**
 * Confusable Unicode characters (Cyrillic, Greek, Latin/Math lookalikes) mapped to ASCII.
 * Fullwidth ASCII (U+FF01..U+FF5E) is handled programmatically in normalize.ts.
 */
export const HOMOGLYPH_MAP: Readonly<Record<string, string>> = {
  // Cyrillic uppercase
  '\u0410': 'A', // А
  '\u0412': 'B', // В
  '\u0421': 'C', // С
  '\u0415': 'E', // Е
  '\u041D': 'H', // Н
  '\u0406': 'I', // І
  '\u0408': 'J', // Ј
  '\u041A': 'K', // К
  '\u041C': 'M', // М
  '\u041E': 'O', // О
  '\u0420': 'P', // Р
  '\u0405': 'S', // Ѕ
  '\u0422': 'T', // Т
  '\u0425': 'X', // Х
  '\u04AE': 'Y', // Ү
  // Cyrillic lowercase
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u043E': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u0456': 'i', // і
  '\u0458': 'j', // ј
  '\u0455': 's', // ѕ
  '\u04BB': 'h', // һ
  '\u0501': 'd', // ԁ
  '\u051B': 'q', // ԛ
  '\u051D': 'w', // ԝ
  '\u043A': 'k', // к
  '\u043C': 'm', // м
  '\u0442': 't', // т
  '\u04CF': 'l', // ӏ
  // Greek uppercase
  '\u0391': 'A', // Α
  '\u0392': 'B', // Β
  '\u0395': 'E', // Ε
  '\u0396': 'Z', // Ζ
  '\u0397': 'H', // Η
  '\u0399': 'I', // Ι
  '\u039A': 'K', // Κ
  '\u039C': 'M', // Μ
  '\u039D': 'N', // Ν
  '\u039F': 'O', // Ο
  '\u03A1': 'P', // Ρ
  '\u03A4': 'T', // Τ
  '\u03A5': 'Y', // Υ
  '\u03A7': 'X', // Χ
  // Greek lowercase
  '\u03B1': 'a', // α
  '\u03B5': 'e', // ε
  '\u03B9': 'i', // ι
  '\u03BA': 'k', // κ
  '\u03BD': 'v', // ν
  '\u03BF': 'o', // ο
  '\u03C1': 'p', // ρ
  '\u03C4': 't', // τ
  '\u03C5': 'u', // υ
  '\u03C7': 'x', // χ
  // Latin / IPA / Symbol lookalikes
  '\u0131': 'i', // dotless i
  '\u017F': 's', // long s
  '\u2113': 'l', // script small l
  '\u0261': 'g', // latin small letter script g
  '\u1D04': 'c',
  '\u1D0F': 'o',
};

/** Zero-width and invisible formatting characters. */
export const ZERO_WIDTH_CODEPOINTS: ReadonlySet<number> = new Set([
  0x200b, // ZERO WIDTH SPACE
  0x200c, // ZERO WIDTH NON-JOINER
  0x200d, // ZERO WIDTH JOINER
  0x2060, // WORD JOINER
  0xfeff, // ZERO WIDTH NO-BREAK SPACE / BOM
  0x00ad, // SOFT HYPHEN
  0x034f, // COMBINING GRAPHEME JOINER
  0x180e, // MONGOLIAN VOWEL SEPARATOR
]);

/** Bidirectional (Bidi) override and isolate control characters. */
export const BIDI_CONTROL_CODEPOINTS: ReadonlySet<number> = new Set([
  0x200e, // LEFT-TO-RIGHT MARK
  0x200f, // RIGHT-TO-LEFT MARK
  0x061c, // ARABIC LETTER MARK
  0x202a, // LEFT-TO-RIGHT EMBEDDING
  0x202b, // RIGHT-TO-LEFT EMBEDDING
  0x202c, // POP DIRECTIONAL FORMATTING
  0x202d, // LEFT-TO-RIGHT OVERRIDE
  0x202e, // RIGHT-TO-LEFT OVERRIDE (RLO)
  0x2066, // LEFT-TO-RIGHT ISOLATE
  0x2067, // RIGHT-TO-LEFT ISOLATE
  0x2068, // FIRST STRONG ISOLATE
  0x2069, // POP DIRECTIONAL ISOLATE
]);
