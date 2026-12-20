export type BrandCategory =
  | 'ecommerce'
  | 'finance'
  | 'delivery'
  | 'tech'
  | 'media'
  | 'telecom';

export interface BrandEntry {
  readonly id: string;
  readonly name: string;
  readonly category: BrandCategory;
  readonly aliases: readonly string[];
  readonly officialDomains: readonly string[];
  /** Lowercase ASCII tokens used for Levenshtein domain similarity checks. */
  readonly brandTokens: readonly string[];
  /**
   * Holdout flag for Session 2 dataset generation (Brand Disjointness).
   * Layer 1 feature extraction evaluates all 20 brands uniformly.
   */
  readonly holdoutOnly: boolean;
}

export const BRANDS: readonly BrandEntry[] = [
  {
    id: 'paypal',
    name: 'PayPal',
    category: 'finance',
    aliases: ['PayPal', 'ペイパル'],
    officialDomains: ['paypal.com', 'paypal.me'],
    brandTokens: ['paypal'],
    holdoutOnly: false,
  },
  {
    id: 'amazon',
    name: 'Amazon',
    category: 'ecommerce',
    aliases: ['Amazon', 'アマゾン'],
    officialDomains: ['amazon.com', 'amazon.co.jp', 'amazon.co.uk'],
    brandTokens: ['amazon'],
    holdoutOnly: false,
  },
  {
    id: 'apple',
    name: 'Apple',
    category: 'tech',
    aliases: ['Apple', 'Apple ID', 'iCloud', 'アップル'],
    officialDomains: ['apple.com', 'icloud.com'],
    brandTokens: ['apple', 'icloud'],
    holdoutOnly: false,
  },
  {
    id: 'google',
    name: 'Google',
    category: 'tech',
    aliases: ['Google', 'Gmail', 'グーグル'],
    officialDomains: ['google.com', 'gmail.com', 'google.co.jp'],
    brandTokens: ['google', 'gmail'],
    holdoutOnly: false,
  },
  {
    id: 'microsoft',
    name: 'Microsoft',
    category: 'tech',
    aliases: ['Microsoft', 'Outlook', 'マイクロソフト'],
    officialDomains: ['microsoft.com', 'live.com', 'outlook.com'],
    brandTokens: ['microsoft', 'outlook'],
    holdoutOnly: false,
  },
  {
    id: 'meta',
    name: 'Meta',
    category: 'tech',
    aliases: ['Meta', 'Facebook', 'Instagram', 'フェイスブック', 'インスタグラム'],
    officialDomains: ['meta.com', 'facebook.com', 'instagram.com'],
    brandTokens: ['facebook', 'instagram'],
    holdoutOnly: false,
  },
  {
    id: 'chase',
    name: 'Chase',
    category: 'finance',
    aliases: ['Chase', 'JPMorgan Chase'],
    officialDomains: ['chase.com'],
    brandTokens: ['chase'],
    holdoutOnly: false,
  },
  {
    id: 'bofa',
    name: 'Bank of America',
    category: 'finance',
    aliases: ['Bank of America', 'BofA'],
    officialDomains: ['bankofamerica.com'],
    brandTokens: ['bankofamerica'],
    holdoutOnly: false,
  },
  {
    id: 'usps',
    name: 'USPS',
    category: 'delivery',
    aliases: ['USPS', 'U.S. Postal Service'],
    officialDomains: ['usps.com'],
    brandTokens: ['usps'],
    holdoutOnly: false,
  },
  {
    id: 'ups',
    name: 'UPS',
    category: 'delivery',
    aliases: ['UPS', 'United Parcel Service'],
    officialDomains: ['ups.com'],
    brandTokens: ['ups'],
    holdoutOnly: false,
  },
  {
    id: 'sagawa',
    name: 'Sagawa Express',
    category: 'delivery',
    aliases: ['Sagawa', 'Sagawa Express', '佐川急便', '佐川'],
    officialDomains: ['sagawa-exp.co.jp'],
    brandTokens: ['sagawa', 'sagawa-exp'],
    holdoutOnly: false,
  },
  {
    id: 'yamato',
    name: 'Yamato Transport',
    category: 'delivery',
    aliases: ['Yamato', 'Kuroneko Yamato', 'ヤマト運輸', 'クロネコヤマト'],
    officialDomains: ['kuronekoyamato.co.jp', 'yamato-hd.co.jp'],
    brandTokens: ['yamato', 'kuronekoyamato'],
    holdoutOnly: false,
  },
  {
    id: 'japanpost',
    name: 'Japan Post',
    category: 'delivery',
    aliases: ['Japan Post', '日本郵便', 'ゆうパック'],
    officialDomains: ['japanpost.jp'],
    brandTokens: ['japanpost'],
    holdoutOnly: false,
  },
  {
    id: 'smbc',
    name: 'SMBC',
    category: 'finance',
    aliases: ['SMBC', 'Sumitomo Mitsui', '三井住友銀行', '三井住友'],
    officialDomains: ['smbc.co.jp'],
    brandTokens: ['smbc'],
    holdoutOnly: false,
  },
  {
    id: 'mufg',
    name: 'MUFG',
    category: 'finance',
    aliases: ['MUFG', 'Mitsubishi UFJ', '三菱UFJ銀行', '三菱UFJ'],
    officialDomains: ['mufg.jp'],
    brandTokens: ['mufg'],
    holdoutOnly: false,
  },
  {
    id: 'docomo',
    name: 'NTT Docomo',
    category: 'telecom',
    aliases: ['NTT Docomo', 'Docomo', 'ドコモ', 'dアカウント'],
    officialDomains: ['docomo.ne.jp', 'nttdocomo.co.jp'],
    brandTokens: ['docomo', 'nttdocomo'],
    holdoutOnly: false,
  },
  // --- Holdout-only brands (4 brands for Brand Disjointness evaluation) ---
  {
    id: 'dhl',
    name: 'DHL',
    category: 'delivery',
    aliases: ['DHL', 'DHL Express'],
    officialDomains: ['dhl.com'],
    brandTokens: ['dhl'],
    holdoutOnly: true,
  },
  {
    id: 'netflix',
    name: 'Netflix',
    category: 'media',
    aliases: ['Netflix', 'ネットフリックス'],
    officialDomains: ['netflix.com'],
    brandTokens: ['netflix'],
    holdoutOnly: true,
  },
  {
    id: 'rakuten',
    name: 'Rakuten',
    category: 'ecommerce',
    aliases: ['Rakuten', '楽天', '楽天市場', '楽天カード'],
    officialDomains: ['rakuten.co.jp', 'rakuten.com'],
    brandTokens: ['rakuten'],
    holdoutOnly: true,
  },
  {
    id: 'fedex',
    name: 'FedEx',
    category: 'delivery',
    aliases: ['FedEx', 'Federal Express', 'フェデックス'],
    officialDomains: ['fedex.com'],
    brandTokens: ['fedex'],
    holdoutOnly: true,
  },
] as const;

export const HOLDOUT_BRAND_IDS: readonly string[] = BRANDS.filter(
  (b) => b.holdoutOnly,
).map((b) => b.id);

export const OFFICIAL_DOMAINS: ReadonlySet<string> = new Set(
  BRANDS.flatMap((b) => b.officialDomains),
);
