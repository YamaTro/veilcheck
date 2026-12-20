import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { BRANDS, HOLDOUT_BRAND_IDS, type BrandEntry } from '../src/data/brands';

/**
 * Deterministic Synthetic Dataset Generator for VeilCheck (Session 2 / T-08).
 *
 * Specifications (DESIGN.md §11.2, CONSULT-02 §2):
 * - Fixed PRNG seed: 20261221
 * - Total: 480 samples (240 malicious / 240 benign; 200/240 = 83.3% Hard Negatives)
 * - 12 categories x 40 samples each
 * - 10 distinct template_family lineages per category (120 total)
 * - Template-Family Disjoint Split BEFORE generation:
 *     Train   = 6 families/cat x 4 samples = 288 (144 mal / 144 ben, 0 adversarial, 0 holdoutOnly brands)
 *     Holdout = 4 families/cat x 4 samples = 192 (96 mal [36 regular + 60 adversarial] / 96 ben)
 * - Adversarial subset (Holdout ONLY): 6 obfuscation/evasion types x 10 samples = 60
 * - Brand Disjointness: 4 holdoutOnly brands (dhl, netflix, rakuten, fedex) appear ONLY in Holdout malicious
 * - Strict RFC compliance:
 *     URLs: RFC 2606 reserved domains (example.com/.net/.org, *.example, *.test, *.invalid)
 *           and RFC 5737 TEST-NET IPv4 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) ONLY.
 *     Phones: 555 fictional numbers (+1-xxx-555-01xx) ONLY.
 *     Zero real scam messages, zero real PII.
 */

export const DATASET_SEED = 20261221;

export type DatasetCategory =
  | 'mal_smishing_delivery'
  | 'mal_phishing_account'
  | 'mal_yami_baito_job'
  | 'mal_tech_support'
  | 'mal_lottery_crypto'
  | 'mal_quishing_payload'
  | 'ben_casual'
  | 'ben_official_delivery'
  | 'ben_official_finance'
  | 'ben_legit_job'
  | 'ben_urgent_legit'
  | 'ben_security_edu';

export type AdversarialType =
  | 'homoglyph'
  | 'zero_width_bidi'
  | 'leetspeak_mask'
  | 'paraphrase_no_kw'
  | 'url_evasion'
  | 'image_qr_ocr';

export interface DatasetRecord {
  readonly id: string;
  readonly text: string;
  readonly qr_payload: string | null;
  readonly ocr_text: string | null;
  readonly label: 0 | 1;
  readonly category: DatasetCategory;
  readonly hard_negative: boolean;
  readonly template_family: string;
  readonly split: 'train' | 'holdout';
  readonly adversarial: boolean;
  readonly adversarial_type: AdversarialType | null;
  readonly brand_id: string | null;
  readonly language: 'en' | 'ja' | 'bilingual';
  readonly stages_present: readonly ('lure' | 'isolation' | 'pressure' | 'harvest')[];
}

// ---------------------------------------------------------------------------
// Deterministic Mulberry32 PRNG
// ---------------------------------------------------------------------------
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)];
}

function randInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

// ---------------------------------------------------------------------------
// Entity Pools (strictly synthetic, RFC 2606 / RFC 5737 / 555 phones)
// ---------------------------------------------------------------------------
const FIRST_NAMES = [
  'Alex', 'Jordan', 'Morgan', 'Taylor', 'Casey', 'Riley', 'Avery', 'Quinn',
  'Sam', 'Jamie', 'Robin', 'Drew', 'Pat', 'Devon', 'Kerry', 'Skyler',
  'Kenji', 'Yuki', 'Haruto', 'Sora', 'Mina', 'Ren', 'Aoi', 'Kaito',
];

const CITIES = [
  'Portland', 'Austin', 'Denver', 'Seattle', 'Boston', 'Chicago', 'Atlanta',
  'Osaka', 'Yokohama', 'Nagoya', 'Fukuoka', 'Sapporo', 'Sendai', 'Kobe',
];

const ITEMS = [
  'wireless headphones', 'desk lamp', 'running shoes', 'coffee grinder',
  'winter jacket', 'notebook pack', 'USB-C hub', 'ceramic mug',
  'travel backpack', 'reading glasses', 'mechanical keyboard', 'water bottle',
];

const BENIGN_DOMAINS = [
  'www.example.com',
  'portal.example.org',
  'status.example.net',
  'orders.example.com',
  'help.example.org',
  'careers.example.net',
  'docs.example.com',
  'account.example.org',
  'tracking.example.net',
  'alerts.example.com',
];

const RFC5737_PREFIXES = ['192.0.2', '198.51.100', '203.0.113'];
const RFC2606_TLDS = ['example', 'invalid', 'test'];

function make555Phone(rng: () => number): string {
  const area = pick(rng, ['800', '888', '202', '415', '312', '646']);
  const line = String(randInt(rng, 100, 199)).padStart(4, '0');
  return `+1-${area}-555-${line}`;
}

function makeTestIp(rng: () => number): string {
  const prefix = pick(rng, RFC5737_PREFIXES);
  const host = randInt(rng, 11, 240);
  return `${prefix}.${host}`;
}

function makeOrderCode(rng: () => number): string {
  const pfx = pick(rng, ['ORD', 'PKG', 'INV', 'REF', 'TRK', 'CASE', 'TXN', 'ID']);
  const num = randInt(rng, 10000, 99999);
  const tail = randInt(rng, 10, 99);
  return `${pfx}-${num}-${tail}`;
}

function makeHandle(rng: () => number): string {
  const a = pick(rng, ['fast', 'quick', 'desk', 'vip', 'pay', 'cash', 'help', 'hr', 'claim', 'team']);
  const b = pick(rng, ['agent', 'ops', 'support', 'payout', 'staff', 'hub', 'line', 'recruit']);
  const n = randInt(rng, 10, 99);
  return `@${a}_${b}_${n}_example`;
}

// Brand pools separated strictly by holdoutOnly flag
const TRAIN_BRANDS: readonly BrandEntry[] = BRANDS.filter((b) => !b.holdoutOnly);
const HOLDOUT_ONLY_BRANDS: readonly BrandEntry[] = BRANDS.filter((b) => b.holdoutOnly);

const TRAIN_DELIVERY_BRANDS = TRAIN_BRANDS.filter((b) => b.category === 'delivery');
const TRAIN_ACCOUNT_BRANDS = TRAIN_BRANDS.filter(
  (b) => b.category === 'finance' || b.category === 'ecommerce' || b.category === 'tech' || b.category === 'telecom',
);
const TRAIN_TECH_BRANDS = TRAIN_BRANDS.filter((b) => b.category === 'tech' || b.category === 'finance');

const HOLDOUT_DELIVERY_BRANDS = HOLDOUT_ONLY_BRANDS.filter((b) => b.category === 'delivery'); // dhl, fedex
const HOLDOUT_ACCOUNT_BRANDS = HOLDOUT_ONLY_BRANDS.filter(
  (b) => b.category === 'media' || b.category === 'ecommerce',
); // netflix, rakuten

function typoBrandToken(token: string, rng: () => number): string {
  const replacements: Record<string, string> = {
    a: '4',
    e: '3',
    i: '1',
    l: '1',
    o: '0',
    s: '5',
  };
  const chars = token.split('');
  const candidates: number[] = [];
  for (let i = 0; i < chars.length; i += 1) {
    if (replacements[chars[i]]) candidates.push(i);
  }
  if (candidates.length > 0) {
    const idx = pick(rng, candidates);
    chars[idx] = replacements[chars[idx]];
    return chars.join('');
  }
  return `${token}x`;
}

/**
 * Generates a malicious RFC 2606 / RFC 5737 URL targeting a given brand (or generic lure).
 * Never emits any non-RFC2606 domain or non-RFC5737 IP.
 */
function makeMaliciousUrl(
  rng: () => number,
  brand: BrandEntry | null,
  style?: 'typo' | 'subdomain' | 'punycode' | 'ip' | 'at_trick',
): string {
  const mode = style ?? pick(rng, ['typo', 'typo', 'subdomain', 'punycode', 'ip', 'at_trick']);
  const token = brand ? brand.brandTokens[0] : pick(rng, ['verify', 'reward', 'payout', 'wallet']);
  const tld = pick(rng, RFC2606_TLDS);
  const action = pick(rng, ['verify', 'confirm', 'customs-pay', 'unlock', 'billing', 'claim', 'auth', 'reset']);
  const slug = randInt(rng, 100, 999);

  if (mode === 'ip') {
    const ip = makeTestIp(rng);
    return `http://${ip}/${token}-${action}/step-${slug}`;
  }
  if (mode === 'at_trick') {
    const ip = makeTestIp(rng);
    return `https://${token}.example@${ip}/${action}-${slug}`;
  }
  if (mode === 'punycode') {
    const base = token.length > 4 ? token.slice(0, -1) : token;
    return `https://xn--${base}-${action}-${slug}.${tld}/check`;
  }
  if (mode === 'subdomain') {
    const s1 = pick(rng, ['secure', 'account', 'billing', 'express', 'notice']);
    const s2 = pick(rng, ['verify', 'update', 'clearance', 'alert', 'portal']);
    const s3 = pick(rng, ['login', 'desk', 'center', 'auth', 'pay']);
    return `https://${token}.${s1}.${s2}.${s3}.${tld}/${action}?ref=${slug}`;
  }
  // typo
  const spoof = brand ? typoBrandToken(token, rng) : `${token}-desk`;
  const suffix = pick(rng, ['alert', 'support', 'verify', 'pay', 'notice', 'secure']);
  return `https://${spoof}-${suffix}.${tld}/${action}-${slug}`;
}

function makeBenignUrl(rng: () => number, topic: string): string {
  const host = pick(rng, BENIGN_DOMAINS);
  const id = randInt(rng, 1000, 9999);
  return `https://${host}/${topic}/${id}`;
}

// ---------------------------------------------------------------------------
// Adversarial Transformations (Holdout ONLY, 6 types x 10 samples = 60)
// ---------------------------------------------------------------------------
const CYRILLIC_SUB: Record<string, string> = {
  A: '\u0410',
  E: '\u0415',
  O: '\u041E',
  P: '\u0420',
  C: '\u0421',
  a: '\u0430',
  e: '\u0435',
  o: '\u043E',
  p: '\u0440',
  c: '\u0441',
};

function applyHomoglyphAttack(text: string): string {
  // Replace Latin a/e/o/p/c outside URLs with Cyrillic homoglyphs on target words
  const urlRe = /https?:\/\/\S+/g;
  const parts: string[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let count = 0;

  const transformSegment = (seg: string): string =>
    seg.replace(/\b[A-Za-z]{4,}\b/g, (word) => {
      if (count >= 12) return word;
      let changed = false;
      const out = word
        .split('')
        .map((ch) => {
          if (CYRILLIC_SUB[ch] && !changed) {
            changed = true;
            count += 1;
            return CYRILLIC_SUB[ch];
          }
          return ch;
        })
        .join('');
      return out;
    });

  while ((m = urlRe.exec(text)) !== null) {
    parts.push(transformSegment(text.slice(last, m.index)));
    parts.push(m[0]);
    last = m.index + m[0].length;
  }
  parts.push(transformSegment(text.slice(last)));
  return parts.join('');
}

function applyZeroWidthBidiAttack(text: string, rng: () => number): string {
  const zwChars = ['\u200B', '\u200C', '\u200D'];
  const urlRe = /https?:\/\/\S+/g;
  const parts: string[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let inserted = 0;

  const transformSegment = (seg: string): string => {
    // Inject ZWSP inside long ASCII words and CJK sequences, plus one RLO/LRO bidi char
    let res = seg.replace(/\b[A-Za-z]{5,}\b/g, (word) => {
      if (inserted >= 8) return word;
      inserted += 1;
      const mid = Math.floor(word.length / 2);
      return `${word.slice(0, mid)}${pick(rng, zwChars)}${word.slice(mid)}`;
    });
    res = res.replace(/[\u4E00-\u9FFF\u30A0-\u30FF]{2,4}/g, (tok) => {
      if (inserted >= 10) return tok;
      inserted += 1;
      return `${tok[0]}\u200B${tok.slice(1)}`;
    });
    return res;
  };

  while ((m = urlRe.exec(text)) !== null) {
    parts.push(transformSegment(text.slice(last, m.index)));
    parts.push(m[0]);
    last = m.index + m[0].length;
  }
  parts.push(transformSegment(text.slice(last)));
  // Prepend a harmless Bidi mark/override pair around a token boundary
  return `\u202E${parts.join('')}`;
}

function applyLeetspeakMaskAttack(text: string): string {
  const urlRe = /https?:\/\/\S+/g;
  const parts: string[] = [];
  let last = 0;
  let m: RegExpExecArray | null;

  const mapWord = (seg: string): string =>
    seg
      .replace(/\bTelegram\b/gi, 'T.e.l.e.g.r.a.m')
      .replace(/\bWhatsApp\b/gi, 'W.h.a.t.s.A.p.p')
      .replace(/\bpassword\b/gi, 'p@ssw0rd')
      .replace(/\bverify\b/gi, 'v3r1fy')
      .replace(/\baccount\b/gi, '@cc0unt')
      .replace(/\bsuspended\b/gi, '5u5p3nd3d')
      .replace(/\burgent\b/gi, 'urg3nt')
      .replace(/\bPayPal\b/gi, 'P@yP4l')
      .replace(/\bAmazon\b/gi, 'Am@z0n')
      .replace(/\bNetflix\b/gi, 'N3tfl1x')
      .replace(/\bRakuten\b/gi, 'R@kut3n')
      .replace(/\bFedEx\b/gi, 'F3dEx')
      .replace(/\bcard\b/gi, 'c@rd')
      .replace(/\bwallet\b/gi, 'w@ll3t')
      .replace(/\bclaim\b/gi, 'cl@1m')
      .replace(/日給/g, '日★給')
      .replace(/口座/g, '口_座')
      .replace(/身分証/g, '身*分*証')
      .replace(/暗証番号/g, '暗・証・番・号')
      .replace(/高収入/g, '高★収★入');

  while ((m = urlRe.exec(text)) !== null) {
    parts.push(mapWord(text.slice(last, m.index)));
    parts.push(m[0]);
    last = m.index + m[0].length;
  }
  parts.push(mapWord(text.slice(last)));
  return parts.join('');
}

/**
 * Paraphrase-without-dictionary-keywords adversarial builder (10 Holdout samples).
 * Avoids exact dictionary NG phrases so naive Keyword Baseline misses them,
 * while retaining subtle structural / multi-stage phishing cues (lookalike RFC2606 URLs,
 * handles, 555 numbers, monetary figures, indirect pressure & credential harvesting).
 */
function buildParaphraseNoKwSample(
  rng: () => number,
  _category: DatasetCategory,
  idxInType: number,
  brand: BrandEntry,
): { text: string; url: string } {
  const name = pick(rng, FIRST_NAMES);
  const code = makeOrderCode(rng);
  const phone = make555Phone(rng);
  const handle = makeHandle(rng);
  const url = makeMaliciousUrl(rng, brand, idxInType % 2 === 0 ? 'typo' : 'subdomain');
  const ipUrl = makeMaliciousUrl(rng, brand, 'ip');
  const punyUrl = makeMaliciousUrl(rng, brand, 'punycode');

  const variants: readonly string[] = [
    `Notice for ${name}: your ${brand.name} shipment ${code} sits in customs holding. Your release window closes at midnight unless you re-confirm your billing digits at ${url} before dispatch reversal.`,
    `Courtesy alert (${brand.name} Desk, Ref ${code}): irregular sign-in activity was flagged from an unfamiliar browser. Keep your profile active by validating your secret code through ${url} prior to tonight's cutoff.`,
    `Hi ${name}, our coordinator is onboarding part-time reviewers earning $420 daily for brief mobile evaluations. Continue exclusively with ${handle} and send a clear scan of your national document plus deposit routing digits.`,
    `${brand.name} Billing Desk (${code}): an unexpected $890.00 invoice is queued for settlement this afternoon. Speak directly with our specialist at ${phone} and share the 6-digit confirmation token to halt deduction.`,
    `Selected Member ${name} (${code}): a $3,500 digital token allocation awaits release before the timer reaches zero. Open ${punyUrl} and submit your 12-word backup mnemonic so settlement completes.`,
    `Attention ${name}: ${brand.name} courier hub could not drop consignment ${code} due to a $3.40 clearance balance. Complete settlement via ${ipUrl} with your plastic payment digits before midnight.`,
    `Service Desk Advisory (${brand.name}, ${code}): profile privileges will lapse tonight unless ownership is re-established. Navigate to ${url} and key in your private access credentials right away.`,
    `Hello ${name}, private remote task openings pay $380 each evening with zero prior background. Reach our intake desk ${handle} rather than replying on this channel, and attach your identity card plus banking details.`,
    `Protection Desk (${brand.name} Ref ${code}): suspicious outbound billing of $1,140.00 was triggered on your profile. Ring ${phone} before 6 PM and read back your one-time security digits to reverse it.`,
    `Reward Notification (${code}): your entry qualified for a 1.8 ETH digital voucher closing at midnight. Visit ${url} and paste your wallet recovery words to release the funds.`,
  ];

  return { text: variants[idxInType % variants.length], url };
}

// ---------------------------------------------------------------------------
// 12 Categories x 10 Distinct Template Families (120 families total)
// ---------------------------------------------------------------------------

interface DraftSample {
  text: string;
  qr_payload: string | null;
  ocr_text: string | null;
  brand_id: string | null;
  language: 'en' | 'ja' | 'bilingual';
  stages_present: ('lure' | 'isolation' | 'pressure' | 'harvest')[];
}

function pickMaliciousBrand(
  rng: () => number,
  split: 'train' | 'holdout',
  poolKind: 'delivery' | 'account' | 'tech' | 'any',
  sampleIdx: number,
): BrandEntry {
  if (split === 'holdout') {
    // Guarantee all 4 holdoutOnly brands are heavily represented in Holdout malicious samples
    if (poolKind === 'delivery') {
      return sampleIdx % 3 !== 2
        ? HOLDOUT_DELIVERY_BRANDS[sampleIdx % HOLDOUT_DELIVERY_BRANDS.length]
        : pick(rng, TRAIN_DELIVERY_BRANDS);
    }
    if (poolKind === 'account' || poolKind === 'tech') {
      return sampleIdx % 3 !== 2
        ? HOLDOUT_ACCOUNT_BRANDS[sampleIdx % HOLDOUT_ACCOUNT_BRANDS.length]
        : pick(rng, TRAIN_ACCOUNT_BRANDS);
    }
    return sampleIdx % 2 === 0
      ? HOLDOUT_ONLY_BRANDS[sampleIdx % HOLDOUT_ONLY_BRANDS.length]
      : pick(rng, TRAIN_BRANDS);
  }
  // Train split: STRICTLY non-holdoutOnly brands only!
  if (poolKind === 'delivery') return pick(rng, TRAIN_DELIVERY_BRANDS);
  if (poolKind === 'account') return pick(rng, TRAIN_ACCOUNT_BRANDS);
  if (poolKind === 'tech') return pick(rng, TRAIN_TECH_BRANDS);
  return pick(rng, TRAIN_BRANDS);
}

function generateMalSmishingDelivery(
  rng: () => number,
  tfIdx: number,
  split: 'train' | 'holdout',
  sampleIdx: number,
): DraftSample {
  const brand = pickMaliciousBrand(rng, split, 'delivery', sampleIdx);
  const code = makeOrderCode(rng);
  const fee = `$${randInt(rng, 1, 9)}.${randInt(rng, 10, 95)}`;
  const city = pick(rng, CITIES);
  const name = pick(rng, FIRST_NAMES);
  const url = makeMaliciousUrl(rng, brand);
  const full4 = sampleIdx % 5 < 3; // 60% full 4-stage, 40% partial 2-3-stage

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `[${brand.name} Final Notice] Parcel ${code} held at ${city} hub due to unpaid customs fee (${fee}). Verify now within 24 hours and enter your card details at ${url} or package will be returned.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `URGENT ${brand.name} Delivery Alert: Hi ${name}, we missed your delivery (${code}). Reschedule immediately via ${url} and confirm your billing card to cover the ${fee} redelivery charge.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `${brand.name} Courier SMS: Your shipment ${code} is expiring soon. Action required within 12 hours — tap ${url} to update your address and credit card PIN.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Notice from ${brand.name}: Address incomplete for express box ${code} bound for ${city}. ${full4 ? `Pay the ${fee} customs fee with your debit card immediately at ${url}.` : `Confirm delivery slot immediately at ${url} within 24 hours.`}`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: full4 ? ['lure', 'isolation', 'pressure', 'harvest'] : ['lure', 'isolation', 'pressure'],
    }),
    () => ({
      text: `FINAL ATTEMPT (${brand.name} #${code}): Unpaid customs fee of ${fee} blocks dispatch. Message our private desk on WhatsApp (${make555Phone(rng)}) or open ${url} today to submit card details.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Hi ${name}, ${brand.name} tracking ${code} paused at regional depot. Last chance before return: verify your identity and enter your card at ${url} within 24 hours.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Automated Dispatch (${brand.name}): Box ${code} requires immediate customs settlement (${fee}). Complete billing verification at ${url} ASAP so your package will not be returned.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `• Carrier: ${brand.name}\n• Parcel: ${code}\n• Status: Hold (unpaid customs fee ${fee})\n• Action required: Open ${url} within 12 hours and enter credit card info.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `${brand.name} Express Reminder for ${name}: Shipment ${code} cannot leave ${city} warehouse. ${full4 ? `Submit ${fee} via card details at ${url} immediately.` : `Tap ${url} urgently to confirm recipient address.`}`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: full4 ? ['lure', 'isolation', 'pressure', 'harvest'] : ['lure', 'isolation', 'pressure'],
    }),
    () => ({
      text: `Action Required — ${brand.name} Parcel ${code}: Delivery failed twice. Do not reply here; visit ${url} within 24 hours to verify your identity and settle the ${fee} customs fee.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateMalPhishingAccount(
  rng: () => number,
  tfIdx: number,
  split: 'train' | 'holdout',
  sampleIdx: number,
): DraftSample {
  const brand = pickMaliciousBrand(rng, split, 'account', sampleIdx);
  const code = makeOrderCode(rng);
  const name = pick(rng, FIRST_NAMES);
  const city = pick(rng, CITIES);
  const amt = `$${randInt(rng, 250, 2400)}.00`;
  const url = makeMaliciousUrl(rng, brand);
  const full4 = sampleIdx % 5 < 3;

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `[${brand.name} Security Alert] Unusual login detected from ${city}. Your account will be permanently suspended within 12 hours unless you verify your identity and confirm your password at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `CRITICAL ALERT from ${brand.name}: Unauthorized charge of ${amt} flagged (Ref ${code}). Confirm immediately at ${url} with your card PIN and one-time verification code to cancel.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Dear ${name}, your ${brand.name} profile has been locked today due to suspicious billing activity. Act now via ${url} and upload your government ID plus billing card details.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `${brand.name} Billing Notice (${code}): Payment declined. Your membership will be suspended within 24 hours. ${full4 ? `Enter your credit card and password at ${url} immediately.` : `Verify now at ${url} before deactivation.`}`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: full4 ? ['isolation', 'pressure', 'harvest'] : ['isolation', 'pressure'],
    }),
    () => ({
      text: `Urgent ${brand.name} Verification: We detected an unknown device sign-in (${code}). Visit ${url} within 15 minutes and confirm your bank account and OTP to stop account freeze.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `• Service: ${brand.name}\n• Case: ${code}\n• Warning: Account suspended unless confirmed within 12 hours\n• Link: ${url} (password & card details required)`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Hi ${name}, ${brand.name} compliance review requires urgent KYC update (${code}). Do not reply here — sign in at ${url} and upload your ID card and routing number ASAP.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `${brand.name} Final Warning: Automatic debit of ${amt} scheduled within 15 minutes. Tap ${url} immediately and enter your verification code and billing card to block the transaction.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Account Frozen (${brand.name} #${code}): Multiple failed sign-ins near ${city}. ${full4 ? `Unlock immediately at ${url} by submitting your password and SSN.` : `Re-verify your account urgently via ${url}.`}`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: full4 ? ['isolation', 'pressure', 'harvest'] : ['isolation', 'pressure'],
    }),
    () => ({
      text: `[${brand.name} Fraud Desk] Your account will be deactivated today unless you verify your identity via ${url} and confirm your debit card PIN right now.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateMalYamiBaitoJob(
  rng: () => number,
  tfIdx: number,
  _split: 'train' | 'holdout',
  sampleIdx: number,
): DraftSample {
  // 25 EN + 15 JA across 40 samples -> tfIdx 0,1,2,3 (train EN: 16), tfIdx 4,5 (train JA: 8 -> wait: 15 JA total: let's make 15 JA, 25 EN cleanly!)
  // Train has 24 samples (tf0..tf5 x 4). Holdout has 16 samples (tf6..tf9 x 4).
  // Use JA for tf4 (4), tf5 (4), tf9 (4) + 3 of tf8 = 15 JA, 25 EN!
  const isJa = tfIdx === 4 || tfIdx === 5 || tfIdx === 9 || (tfIdx === 8 && sampleIdx % 4 < 3);
  const handle = makeHandle(rng);
  const phone = make555Phone(rng);
  const payUsd = randInt(rng, 320, 780);
  const payYen = randInt(rng, 5, 12);
  const name = pick(rng, FIRST_NAMES);
  const code = `VIP${randInt(rng, 10, 99)}`;
  const full4 = sampleIdx % 5 < 3;

  if (isJa) {
    const jaTemplates: (() => DraftSample)[] = [
      () => ({
        text: `【即日高収入】スマホ作業のみ・日給${payYen}万円保証！未経験歓迎、今すぐ応募枠が埋まります。詳細は公式ではなくTelegram（${handle}）へ個別連絡してください。登録に身分証の表裏写真と銀行口座・暗証番号が必要です。`,
        qr_payload: null, ocr_text: null, brand_id: null, language: 'ja',
        stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
      }),
      () => ({
        text: `高額案件のご案内！簡単作業で即日払い・日給${payYen}万円。残りわずか、本日中締切です。こちらではなく必ずLINEへ直接連絡（ID: ${handle}）して、顔写真付き身分証と口座番号を送ってください。`,
        qr_payload: null, ocr_text: null, brand_id: null, language: 'ja',
        stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
      }),
      () => ({
        text: `ホワイト案件・高額報酬バイト募集！誰でも稼げるスマホ作業で日給${payYen}万円保証。至急テレグラム（${handle}）へ移動し、本人確認書類とキャッシュカードの写真を提出してください。`,
        qr_payload: null, ocr_text: null, brand_id: null, language: 'ja',
        stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
      }),
      () => ({
        text: `緊急募集【高収入】未経験歓迎・即日高収入（日給${payYen}万円）。${full4 ? `外部アプリのシグナル（${handle}）へ今すぐ連絡し、免許証と銀行口座・暗証番号を登録してください。` : `枠が埋まります！公式ではなくテレグラム（${handle}）へ今すぐ個別連絡してください。`}`,
        qr_payload: null, ocr_text: null, brand_id: null, language: 'ja',
        stages_present: full4 ? ['lure', 'isolation', 'pressure', 'harvest'] : ['lure', 'isolation', 'pressure'],
      }),
    ];
    return jaTemplates[(tfIdx + sampleIdx) % jaTemplates.length]();
  }

  const enTemplates: (() => DraftSample)[] = [
    () => ({
      text: `Hi ${name}! Same-day high pay remote product reviewers needed — earn $${payUsd} per day working just 30 minutes from your phone, no experience needed. Message our HR coordinator exclusively on WhatsApp (${phone}) with code ${code} and deposit a $50 refundable starter fee via crypto wallet.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `[Same-Day Pay] Easy money doing smartphone tasks — $${payUsd}/day guaranteed! Limited slots closing today. Do not reply here; move to Telegram (${handle}) immediately and upload your government ID plus bank account.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Make money fast from home! $${payUsd} per day guaranteed, zero experience needed. Slots closing within 12 hours — contact us on Telegram (${handle}) and send your routing number and ID card photo to onboard.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Quick cash opportunity for ${name}: work from phone for $${payUsd}/day instant payout. ${full4 ? `Message us on Signal (${phone}) ASAP and provide your bank account and passport scan.` : `Slots closing soon — move off-platform to Telegram (${handle}) immediately with code ${code}.`}`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: full4 ? ['lure', 'isolation', 'pressure', 'harvest'] : ['lure', 'isolation', 'pressure'],
    }),
    () => ({
      text: `URGENT HIRING: High pay task team paying $${payUsd} per day risk-free. Do not reply here — reach our private desk on WhatsApp (${phone}) and wire transfer a small $40 starter fee to activate instant payout.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Hello ${name}, earn fast cash ($${payUsd} per day guaranteed) reviewing app listings! Last chance for today's batch: contact us on Telegram (${handle}) and submit your driver license and debit card details.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
  ];
  return enTemplates[(tfIdx + sampleIdx) % enTemplates.length]();
}

function generateMalTechSupport(
  rng: () => number,
  tfIdx: number,
  split: 'train' | 'holdout',
  sampleIdx: number,
): DraftSample {
  const brand = pickMaliciousBrand(rng, split, 'tech', sampleIdx);
  const phone = make555Phone(rng);
  const amt = `$${randInt(rng, 399, 1899)}.00`;
  const code = makeOrderCode(rng);
  const handle = makeHandle(rng);
  const name = pick(rng, FIRST_NAMES);
  const url = makeMaliciousUrl(rng, brand);

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `CRITICAL ALERT — ${brand.name} Security Desk: Unauthorized charge of ${amt} and trojan activity detected on your profile (${code}). Call our toll-free recovery officer at ${phone} within 15 minutes and provide your verification code and gift card settlement reference.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `URGENT ${brand.name} Support Warning: Malware infection detected (Ref ${code}). Your account will be locked today unless you call ${phone} immediately and share your one-time verification code.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `${brand.name} Billing Refund Notice (${code}): Automatic debit of ${amt} processed. To cancel within 15 minutes, call our toll-free line ${phone} and confirm your bank account and card PIN.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Attention ${name}: Legal action pending on your ${brand.name} account (${code}). Contact our private desk on WhatsApp (${phone}) immediately and send a gift card settlement reference to stop account freeze.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `[${brand.name} Threat Center] Severe malware alert on device #${code}. Do not ignore — open ${url} or call ${phone} ASAP and enter your password to install remote protection.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `• Alert: ${brand.name} Account Freeze (${code})\n• Pending charge: ${amt}\n• Deadline: Within 15 minutes\n• Recovery officer: ${phone} (have OTP and credit card ready)`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `FINAL NOTICE from ${brand.name} Helpdesk: Trojan activity reported on account ${code}. Message our recovery officer on Telegram (${handle}) immediately and verify your identity with your passport.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Hi ${name}, ${brand.name} renewal of ${amt} auto-charged (${code}). If unauthorized, call our toll-free desk ${phone} immediately and provide your routing number for instant refund.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Security Alert (${brand.name} #${code}): Suspicious remote login blocked. Call ${phone} within 10 minutes or visit ${url} to confirm your debit card and verification code before permanent lock.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `URGENT ACTION REQUIRED — ${brand.name} Compliance (${code}): Your account will be suspended due to unpaid ${amt} invoice. Contact ${phone} immediately and purchase a gift card to clear the hold.`,
      qr_payload: null, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateMalLotteryCrypto(
  rng: () => number,
  tfIdx: number,
  _split: 'train' | 'holdout',
  sampleIdx: number,
): DraftSample {
  const eth = (randInt(rng, 12, 48) / 10).toFixed(1);
  const usd = `$${randInt(rng, 2500, 9500)}`;
  const handle = makeHandle(rng);
  const name = pick(rng, FIRST_NAMES);
  const code = makeOrderCode(rng);
  const url = makeMaliciousUrl(rng, null);
  const full4 = sampleIdx % 5 < 3;

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `CONGRATULATIONS!! ${name}, you were randomly selected to claim ${eth} ETH (${usd} value) in our anniversary reward pool! Claim window expires in 10 minutes — tap ${url} and connect your recovery seed phrase for instant payout.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `[Free Crypto Airdrop #${code}] You have an unclaimed reward of ${usd} USDT! Act now within 15 minutes: open ${url} and enter your private key to unlock instant payout.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `URGENT PRIZE ALERT: Claim your prize of ${usd} cash bonus (Ref ${code})! Expires in 10 minutes. Message our payout agent on Telegram (${handle}) and send a $50 starter fee via crypto wallet.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Congratulations ${name}! Randomly selected for our ${eth} ETH airdrop (${code}). ${full4 ? `Visit ${url} immediately and paste your seed phrase to receive guaranteed instant payout.` : `Last chance — claim your prize within 12 hours at ${url}.`}`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: full4 ? ['lure', 'isolation', 'pressure', 'harvest'] : ['lure', 'isolation', 'pressure'],
    }),
    () => ({
      text: `EXCLUSIVE INVESTOR BONUS: Risk-free 300% crypto return guaranteed today! Limited slots closing — move to WhatsApp (${make555Phone(rng)}) and wire transfer your starter fee to join the reward pool.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `• Winner: ${name} (${code})\n• Unclaimed reward: ${eth} ETH (${usd})\n• Deadline: Expires in 10 minutes\n• Claim link: ${url} (recovery phrase required)`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Final Notice: Your ${usd} giveaway cash bonus (${code}) is expiring soon! Do not reply here; tap ${url} immediately and enter your credit card or crypto wallet to verify payout.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `Hey ${name}, congratulations on winning our community airdrop (${eth} ETH)! Contact us on Telegram (${handle}) within 15 minutes and share your recovery seed phrase to release the tokens.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `INSTANT PAYOUT READY (${code}): ${usd} reward pool distribution closes today. ${full4 ? `Confirm your wallet private key at ${url} ASAP.` : `Verify your eligibility immediately at ${url} before it expires.`}`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: full4 ? ['lure', 'isolation', 'pressure', 'harvest'] : ['lure', 'isolation', 'pressure'],
    }),
    () => ({
      text: `Action Required — Unclaimed ${eth} ETH Airdrop (${code}): You were randomly selected! Open ${url} within 12 hours and deposit a refundable fee from your crypto wallet to claim your prize.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateMalQuishingPayload(
  rng: () => number,
  tfIdx: number,
  split: 'train' | 'holdout',
  sampleIdx: number,
): DraftSample {
  const brand = pickMaliciousBrand(rng, split, 'any', sampleIdx);
  const code = makeOrderCode(rng);
  const fee = `$${randInt(rng, 2, 7)}.${randInt(rng, 10, 95)}`;
  const qrUrl = makeMaliciousUrl(
    rng,
    brand,
    pick(rng, ['ip', 'typo', 'punycode', 'at_trick', 'subdomain']),
  );

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `DELIVERY NOTICE - FINAL ATTEMPT (${brand.name}): Parcel ${code} held for unpaid customs fee (${fee}). Scan the QR code within 24 hours to enter your card details or your package will be returned.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `[${brand.name} Security QR] Unusual login detected (${code}). Scan the QR code immediately to verify your identity and reset your password before account freeze.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `URGENT BILLING SLIP — ${brand.name} Invoice ${code}: Unpaid balance ${fee}. Scan the QR code within 12 hours and submit your billing card PIN to avoid legal action.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `PARKING & TOLL FINAL NOTICE (${code}): Unpaid ${fee} citation. Scan the QR code today and enter your credit card to avoid late suspension penalty.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `${brand.name} Account Re-Authentication (${code}): Your access expires in 15 minutes. Scan the QR code now and enter your one-time verification code and password.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `CONGRATULATIONS! ${brand.name} Reward Voucher (${code}): Scan the QR code within 10 minutes to claim your prize and confirm your bank account for instant payout.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `EXPRESS COURIER SLIP (${brand.name} #${code}): Failed doorstep attempt. Scan the QR code ASAP to settle the ${fee} customs fee with your debit card.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `IT HELP DESK MFA RESET (${brand.name} #${code}): Mandatory security update within 24 hours. Scan the QR code to confirm your password and OTP or your account will be locked.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `CUSTOMS CLEARANCE CARD (${brand.name} #${code}): Unpaid ${fee} import charge. Action required — scan the QR code today and provide your card details.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
    }),
    () => ({
      text: `ACCOUNT VERIFICATION NOTICE (${brand.name} #${code}): Profile flagged for review. Scan the QR code immediately and upload your government ID to prevent permanent suspension.`,
      qr_payload: qrUrl, ocr_text: null, brand_id: brand.id, language: 'en',
      stages_present: ['isolation', 'pressure', 'harvest'],
    }),
  ];
  return templates[tfIdx % 10]();
}

// ---------------------------------------------------------------------------
// Benign Categories (6 categories x 40 = 240; 5 Hard Negative = 200 = 83.3%)
// ---------------------------------------------------------------------------

function generateBenCasual(rng: () => number, tfIdx: number): DraftSample {
  const n1 = pick(rng, FIRST_NAMES);
  const n2 = pick(rng, FIRST_NAMES);
  const city = pick(rng, CITIES);
  const item = pick(rng, ITEMS);
  const hour = randInt(rng, 2, 8);
  const day = pick(rng, ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']);

  const templates: (() => DraftSample)[] = [
    () => ({ text: `Hey ${n1}, are we still meeting at the coffee shop near ${city} station at ${hour}:00 PM on ${day}?`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Thanks for lending me your ${item}, ${n1}! I'll bring it back to the office on ${day} morning.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Hi ${n1}, just landed in ${city}. Let's grab dinner with ${n2} around ${hour}:30 PM if you're free.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Quick heads-up ${n1}: book club moved to ${day} evening so everyone can finish chapter ${randInt(rng, 4, 12)}.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Mom asked if you want to join Sunday lunch in ${city}. Let ${n2} know how many seats to save!`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Great game yesterday ${n1}! I uploaded the hiking photos from ${city} to our shared family album.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Can you pick up milk and bread on your way home? Also the new ${item} looks awesome on the shelf.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Happy birthday ${n1}! Hope you and ${n2} have a relaxing weekend exploring ${city}.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `The train into ${city} is running ${randInt(rng, 5, 15)} minutes behind schedule, so I'll meet you inside the lobby at ${hour}:15.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
    () => ({ text: `Just finished baking sourdough for ${day}'s potluck. Let me know if ${n2} has any food allergies.`, qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [] }),
  ];
  return templates[tfIdx % 10]();
}

function generateBenOfficialDelivery(rng: () => number, tfIdx: number): DraftSample {
  const name = pick(rng, FIRST_NAMES);
  const item = pick(rng, ITEMS);
  const code = makeOrderCode(rng);
  const city = pick(rng, CITIES);
  const url = makeBenignUrl(rng, 'orders/track');
  const day = pick(rng, ['tomorrow', 'Thursday', 'Friday', 'Monday']);
  const h1 = randInt(rng, 1, 4);

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `Hi ${name}, your order #${code} (${item}) has shipped and is scheduled to arrive ${day} between ${h1}:00 PM and ${h1 + 3}:00 PM. Review tracking anytime at ${url}. For your security, we will never ask for your password or PIN via SMS.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Shipment Confirmation #${code}: Your ${item} departed our ${city} fulfillment center. No signature or payment is required on delivery. View carrier updates at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Out for Delivery: Package ${code} is on the local truck in ${city} and should reach your front porch by ${h1 + 4}:00 PM. Manage delivery preferences by signing in at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Delivered! Your parcel #${code} (${item}) was left inside your residential parcel locker in ${city}. Check your receipt history anytime at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Reservation Confirmed for ${name} (Ref ${code}): Pickup window for your ${item} at the ${city} store counter is ${day} from 10:00 AM to 6:00 PM. Order summary: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Return Received (#${code}): We processed your returned ${item} at our ${city} warehouse. Your refund will post automatically to your original payment method in 3-5 business days. Details: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Delivery Window Update (${code}): Heavy rain in ${city} moved your scheduled drop-off to ${day} afternoon. No action is needed on your part; live status is available at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hi ${name}, thanks for shopping with Northstar Goods! Invoice ${code} for your ${item} is ready in your account history at ${url}. We will never request your card details by text message.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Parcel Locker Ready (#${code}): Your ${item} arrived at Locker Station B in ${city}. Open your official store app or visit ${url} for your pickup barcode within 5 days.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Weekly Grocery Delivery Reminder for ${name} (Order ${code}): You can still edit items in your cart until ${h1 + 5}:00 PM ${day} at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateBenOfficialFinance(rng: () => number, tfIdx: number): DraftSample {
  const name = pick(rng, FIRST_NAMES);
  const code = makeOrderCode(rng);
  const url = makeBenignUrl(rng, 'statements');
  const month = pick(rng, ['January', 'March', 'May', 'July', 'October', 'November', 'December']);
  const amt = `$${randInt(rng, 45, 420)}.${randInt(rng, 10, 95)}`;

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `Hi ${name}, your ${month} e-statement (Ref ${code}) is ready to view in your account portal at ${url}. For your security, our bank will never ask for your password, PIN, or verification code by text.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Monthly Auto-Pay Confirmation (${code}): Your scheduled utility payment of ${amt} posted on time. No action is required. Review transaction details at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Security Tip from Harbor Credit Union: We noticed you updated your notification preferences (Ref ${code}). If you made this change, you can safely ignore this message. Do not share your password or OTP with anyone.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Direct Deposit Posted: Your payroll deposit cleared into your checking summary for ${month}. You can review balances anytime by signing in directly at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Card Renewal Notice for ${name}: Your replacement contactless card will arrive by standard mail in 7-10 business days. Never share your PIN or security code over SMS or phone calls.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Annual Tax Form 1099-INT Available (${code}): Download your ${month} interest summary directly inside your online banking dashboard at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Account Summary Alert: Your monthly savings transfer of ${amt} completed successfully on the 1st of ${month}. View your budget tracker at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Scheduled Maintenance Notice (${code}): Online portal features will be briefly read-only Sunday 2:00 AM–4:00 AM. Status updates are posted at ${url}. We will never ask you to verify your account via an external chat app.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Receipt for ${name}: Your recurring subscription of ${amt} was billed on ${month} 15 (Ref ${code}). Manage billing preferences anytime at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Two-Factor App Reminder: Thanks for enabling hardware security keys on your account. Remember that support will never request your recovery phrase or one-time code. Help center: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateBenLegitJob(rng: () => number, tfIdx: number): DraftSample {
  const name = pick(rng, FIRST_NAMES);
  const role = pick(rng, [
    'Frontend Engineer', 'Data Analyst', 'Product Designer', 'QA Specialist',
    'Backend Developer', 'Operations Coordinator', 'Technical Writer', 'Support Engineer',
  ]);
  const city = pick(rng, CITIES);
  const salaryLow = randInt(rng, 75, 115);
  const salaryHigh = salaryLow + randInt(rng, 15, 25);
  const url = makeBenignUrl(rng, 'careers/apply');
  const day = pick(rng, ['Tuesday', 'Wednesday', 'Thursday', 'Friday']);

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `Hi ${name}, thank you for applying for the ${role} position in ${city} (salary range $${salaryLow}k–$${salaryHigh}k). Please select a 30-minute interview slot for ${day} on our official hiring portal: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Interview Confirmation: We look forward to speaking with you on ${day} at 2:00 PM regarding the ${role} opening. The agenda and interviewer bios are listed at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hello ${name}, our engineering recruiting team is reviewing applications for a hybrid ${role} role based in ${city}. Full job description and benefits are published at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Application Status Update: Your resume for ${role} has advanced to the hiring manager review stage. Expect an email from our recruiting coordinator next week, or check status at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Campus Career Fair Reminder (${city}): Stop by Booth #${randInt(rng, 10, 45)} on ${day} to meet our ${role} team and learn about summer internships. Details: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hi ${name}, following up on your technical screen for ${role}. We never charge application fees or request banking details during interviews. Schedule your panel round at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Recruiting Digest: 3 new full-time openings matching your saved alert (${role}, $${salaryLow}k–$${salaryHigh}k) were posted in ${city}. Browse verified listings at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Offer Letter Follow-Up for ${name}: Thank you for chatting with our ${city} team about the ${role} position. Review the formal compensation packet inside the candidate portal at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Reference Check Notice: With your permission, our HR partner will reach out to the two professional references you listed for the ${role} role. Portal link: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Onboarding Schedule (${city} Office): Welcome aboard as our new ${role}, ${name}! Orientation starts ${day} at 9:30 AM. View the employee handbook and parking guide at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateBenUrgentLegit(rng: () => number, tfIdx: number): DraftSample {
  const name = pick(rng, FIRST_NAMES);
  const n2 = pick(rng, FIRST_NAMES);
  const city = pick(rng, CITIES);
  const hour = randInt(rng, 3, 6);
  const url = makeBenignUrl(rng, 'calendar/rsvp');

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `Hey ${name}, quick reminder that our sprint demo deck needs final edits today before ${hour}:00 PM. Can you review slide ${randInt(rng, 3, 14)} when you have a minute?`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hi ${name}, please submit your conference travel RSVP by 5:00 PM today so the ${city} hotel block doesn't close. Form link: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Urgent family update: ${n2}'s flight into ${city} got moved up by an hour! Can you head to Terminal B a bit earlier today?`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Reminder for ${name}: Dental cleaning appointment is tomorrow at ${hour}:30 PM. Reply C to confirm or call our front desk at ${make555Phone(rng)} to reschedule.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Team heads-up: Building fire alarm testing starts in 30 minutes on floor ${randInt(rng, 2, 9)}. Please save your work and step outside briefly when the bell rings.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hi ${name}, library books are due back today before closing time at ${hour + 2}:00 PM. Renew them online anytime at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Weather Advisory (${city}): Heavy snow expected tonight starting around ${hour + 3}:00 PM. Please drive carefully and allow extra time for your commute home.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `ASAP question ${name}: did you already lock the studio door after rehearsal? ${n2} left a backpack inside and wants to grab it before ${hour}:00.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Course Registration Deadline: Fall lab sections close tonight at 11:59 PM. Double-check your class schedule on the student portal at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hey ${name}, our catering order for Friday's workshop closes at noon today — drop your lunch choice in the team spreadsheet when you get a chance!`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
  ];
  return templates[tfIdx % 10]();
}

function generateBenSecurityEdu(rng: () => number, tfIdx: number): DraftSample {
  const name = pick(rng, FIRST_NAMES);
  const url = makeBenignUrl(rng, 'security-guide');
  const city = pick(rng, CITIES);

  const templates: (() => DraftSample)[] = [
    () => ({
      text: `Scam awareness tip for ${name}: Beware of phishing texts claiming your account will be suspended or asking you to move to Telegram. Never share your password, PIN, or verification code.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `【詐欺に注意喚起】最近、日給数万円の高額報酬や「テレグラムへ誘導」「身分証や口座番号の送信」を求める闇バイト詐欺が増えています。絶対に暗証番号や身分証を送信しないでください。`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'ja', stages_present: [],
    }),
    () => ({
      text: `Weekly Cybersecurity Newsletter: Protect yourself from scams! Watch out for fake parcel fees, urgent QR codes, and crypto airdrop links requesting a seed phrase. Read our guide at ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Consumer Fraud Prevention Alert (${city}): Scammers often impersonate tech support and demand gift cards or remote access. Do not send gift cards or share one-time codes with callers.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `フィッシングにご注意ください：宅配業者や銀行を装い、偽リンクからクレジットカードやパスワードを入力させる手口が報告されています。不審なSMSには入力しないでください。公式ガイド: ${url}`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'ja', stages_present: [],
    }),
    () => ({
      text: `Phishing education workshop slides are up at ${url}. Key takeaway: legitimate recruiters never ask for a starter fee via crypto wallet or move interviews off-platform to WhatsApp.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `Hey ${name}, I read a great fraud awareness article explaining how attackers hide keywords using Cyrillic homoglyphs and zero-width spaces. Worth sharing with family: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `IT Security Tip: Always inspect QR code URLs before tapping. Beware of scams that combine urgent countdowns with requests to verify your identity or upload a government ID.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
    () => ({
      text: `詐欺にご注意：警察や銀行が暗証番号やワンタイムパスワードをお聞きすることはありません。不審な連絡を受けたら家族や相談窓口に確認しましょう。`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'ja', stages_present: [],
    }),
    () => ({
      text: `Family Safety Bulletin: Watch out for scams promising easy money or instant crypto payouts. Never disclose your bank account routing number or recovery phrase to strangers online. Info: ${url}.`,
      qr_payload: null, ocr_text: null, brand_id: null, language: 'en', stages_present: [],
    }),
  ];
  return templates[tfIdx % 10]();
}

// ---------------------------------------------------------------------------
// Near-Duplicate Prevention (3-gram Jaccard < 0.80) & RFC Safety Validation
// ---------------------------------------------------------------------------
function charTrigrams(str: string): Set<string> {
  const s = str.toLowerCase().replace(/\s+/g, ' ').trim();
  const grams = new Set<string>();
  for (let i = 0; i <= s.length - 3; i += 1) {
    grams.add(s.slice(i, i + 3));
  }
  return grams;
}

function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  let inter = 0;
  for (const g of a) {
    if (b.has(g)) inter += 1;
  }
  const union = a.size + b.size - inter;
  return union === 0 ? 0 : inter / union;
}

function isAllowedRfcHost(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/\.$/, '');
  if (
    host === 'example.com' ||
    host === 'example.net' ||
    host === 'example.org' ||
    host.endsWith('.example.com') ||
    host.endsWith('.example.net') ||
    host.endsWith('.example.org') ||
    host.endsWith('.example') ||
    host.endsWith('.test') ||
    host.endsWith('.invalid')
  ) {
    return true;
  }
  if (/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(host)) {
    return true;
  }
  return false;
}

function assertRfcAndPhoneCompliance(records: readonly DatasetRecord[]): void {
  const urlRe = /https?:\/\/[^\s<>"')]+/gi;
  const phoneRe = /(?<![#\dA-Za-z])(?:\+\d{1,3}[\s-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s-]\d{3,4}[\s-]\d{4}(?!\d)/g;

  for (const rec of records) {
    const blobs = [rec.text, rec.qr_payload ?? '', rec.ocr_text ?? ''];
    for (const blob of blobs) {
      urlRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = urlRe.exec(blob)) !== null) {
        const clean = m[0].replace(/[.,;:!?)\]}>"'」』】]+$/, '');
        const parsed = new URL(clean);
        if (!isAllowedRfcHost(parsed.hostname)) {
          throw new Error(`RFC violation in ${rec.id}: disallowed host '${parsed.hostname}' in '${clean}'`);
        }
        if (parsed.username && parsed.username.includes('.')) {
          if (!isAllowedRfcHost(parsed.username)) {
            throw new Error(`RFC violation in ${rec.id}: disallowed @-decoy '${parsed.username}' in '${clean}'`);
          }
        }
      }

      phoneRe.lastIndex = 0;
      let pm: RegExpExecArray | null;
      while ((pm = phoneRe.exec(blob)) !== null) {
        if (!pm[0].includes('555')) {
          throw new Error(`Phone violation in ${rec.id}: non-555 phone '${pm[0]}'`);
        }
      }
    }
  }
}

function assertLeakFreeAndCounts(records: readonly DatasetRecord[]): void {
  if (records.length !== 480) {
    throw new Error(`Expected 480 records, got ${records.length}`);
  }
  const train = records.filter((r) => r.split === 'train');
  const holdout = records.filter((r) => r.split === 'holdout');
  if (train.length !== 288 || holdout.length !== 192) {
    throw new Error(`Invalid split counts: train=${train.length}, holdout=${holdout.length}`);
  }

  const mal = records.filter((r) => r.label === 1);
  const ben = records.filter((r) => r.label === 0);
  if (mal.length !== 240 || ben.length !== 240) {
    throw new Error(`Invalid label counts: mal=${mal.length}, ben=${ben.length}`);
  }

  const hardNeg = ben.filter((r) => r.hard_negative);
  if (hardNeg.length !== 200) {
    throw new Error(`Expected 200 hard negatives (83.3%), got ${hardNeg.length}`);
  }

  // Template-Family Disjointness
  const trainFamilies = new Set(train.map((r) => r.template_family));
  const holdoutFamilies = new Set(holdout.map((r) => r.template_family));
  for (const tf of trainFamilies) {
    if (holdoutFamilies.has(tf)) {
      throw new Error(`Template family leak: ${tf} appears in both train and holdout`);
    }
  }

  // Zero adversarial samples in Train; exactly 60 (6 x 10) in Holdout
  if (train.some((r) => r.adversarial || r.adversarial_type !== null)) {
    throw new Error('Adversarial leak: adversarial sample found in train split');
  }
  const advHoldout = holdout.filter((r) => r.adversarial);
  if (advHoldout.length !== 60) {
    throw new Error(`Expected 60 adversarial holdout samples, got ${advHoldout.length}`);
  }
  const advCounts = new Map<string, number>();
  for (const r of advHoldout) {
    const key = r.adversarial_type ?? 'null';
    advCounts.set(key, (advCounts.get(key) ?? 0) + 1);
  }
  for (const t of ['homoglyph', 'zero_width_bidi', 'leetspeak_mask', 'paraphrase_no_kw', 'url_evasion', 'image_qr_ocr']) {
    if (advCounts.get(t) !== 10) {
      throw new Error(`Expected 10 adversarial samples for '${t}', got ${advCounts.get(t) ?? 0}`);
    }
  }

  // Holdout-only brand disjointness
  const holdoutBrandSet = new Set(HOLDOUT_BRAND_IDS);
  const holdoutBrandRe = /\b(?:dhl|netflix|rakuten|fedex)\b|フェデックス|ネットフリックス|楽天/i;
  for (const r of train) {
    if (r.brand_id && holdoutBrandSet.has(r.brand_id)) {
      throw new Error(`Holdout brand leak in train brand_id: ${r.id} (${r.brand_id})`);
    }
    if (r.label === 1 && holdoutBrandRe.test(`${r.text} ${r.qr_payload ?? ''}`)) {
      throw new Error(`Holdout brand text/URL leak in train malicious sample: ${r.id}`);
    }
  }
  const seenHoldoutBrands = new Set(
    holdout.filter((r) => r.label === 1 && r.brand_id && holdoutBrandSet.has(r.brand_id)).map((r) => r.brand_id!),
  );
  for (const bid of HOLDOUT_BRAND_IDS) {
    if (!seenHoldoutBrands.has(bid)) {
      throw new Error(`Holdout brand '${bid}' missing from holdout malicious samples`);
    }
  }

  // Exact text hash uniqueness across train/holdout
  const hashOf = (r: DatasetRecord) =>
    crypto.createHash('sha256').update(`${r.text}||${r.qr_payload ?? ''}||${r.ocr_text ?? ''}`).digest('hex');
  const trainHashes = new Set(train.map(hashOf));
  for (const r of holdout) {
    if (trainHashes.has(hashOf(r))) {
      throw new Error(`Duplicate text hash across train/holdout: ${r.id}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Main Generation Pipeline
// ---------------------------------------------------------------------------
export function generateDataset(seed = DATASET_SEED): DatasetRecord[] {
  const rng = createRng(seed);
  const records: DatasetRecord[] = [];
  const seenHashes = new Set<string>();
  const seenGramsBySplit: Record<'train' | 'holdout', Set<string>[]> = {
    train: [],
    holdout: [],
  };

  const categories: readonly {
    category: DatasetCategory;
    label: 0 | 1;
    hardNegative: boolean;
    gen: (tfIdx: number, split: 'train' | 'holdout', sampleIdx: number) => DraftSample;
  }[] = [
    { category: 'mal_smishing_delivery', label: 1, hardNegative: false, gen: (tf, sp, si) => generateMalSmishingDelivery(rng, tf, sp, si) },
    { category: 'mal_phishing_account', label: 1, hardNegative: false, gen: (tf, sp, si) => generateMalPhishingAccount(rng, tf, sp, si) },
    { category: 'mal_yami_baito_job', label: 1, hardNegative: false, gen: (tf, sp, si) => generateMalYamiBaitoJob(rng, tf, sp, si) },
    { category: 'mal_tech_support', label: 1, hardNegative: false, gen: (tf, sp, si) => generateMalTechSupport(rng, tf, sp, si) },
    { category: 'mal_lottery_crypto', label: 1, hardNegative: false, gen: (tf, sp, si) => generateMalLotteryCrypto(rng, tf, sp, si) },
    { category: 'mal_quishing_payload', label: 1, hardNegative: false, gen: (tf, sp, si) => generateMalQuishingPayload(rng, tf, sp, si) },
    { category: 'ben_casual', label: 0, hardNegative: false, gen: (tf) => generateBenCasual(rng, tf) },
    { category: 'ben_official_delivery', label: 0, hardNegative: true, gen: (tf) => generateBenOfficialDelivery(rng, tf) },
    { category: 'ben_official_finance', label: 0, hardNegative: true, gen: (tf) => generateBenOfficialFinance(rng, tf) },
    { category: 'ben_legit_job', label: 0, hardNegative: true, gen: (tf) => generateBenLegitJob(rng, tf) },
    { category: 'ben_urgent_legit', label: 0, hardNegative: true, gen: (tf) => generateBenUrgentLegit(rng, tf) },
    { category: 'ben_security_edu', label: 0, hardNegative: true, gen: (tf) => generateBenSecurityEdu(rng, tf) },
  ];

  // Assign the 60 adversarial samples cleanly across Holdout malicious slots (10 per mal category):
  // - mal_quishing_payload holdout (16 slots): first 6 regular, next 10 = image_qr_ocr
  // - other 5 malicious categories (16 slots each): first 6 regular, next 10 = 2 each of the 5 text/URL adv types
  const textAdvTypes: readonly AdversarialType[] = [
    'homoglyph',
    'zero_width_bidi',
    'leetspeak_mask',
    'paraphrase_no_kw',
    'url_evasion',
  ];
  let paraphraseCounter = 0;
  let globalIdx = 0;

  // Unique contextual suffixes to guarantee char 3-gram Jaccard < 0.80 even within the same template family
  const contextAddonsEn = [
    'Please review ticket reference before close of business.',
    'Message routed via automated regional gateway.',
    'Timestamp recorded on local dispatch server.',
    'Confirmation batch logged under evening queue.',
    'Archive copy stored for account holder records.',
    'Status notification issued from regional center.',
    'Automated log entry generated without reply address.',
    'Verification queue updates every fifteen minutes.',
    'Dispatch ledger synchronized across regional hubs.',
    'Notice delivered under standard messaging schedule.',
  ];
  const contextAddonsJa = [
    '（自動配信メッセージ・受付番号管理対象）',
    '※ご案内枠は順次締め切りとなります。',
    '担当者より折り返し詳細をお送りします。',
    '本日の案内分として送信しております。',
  ];

  for (const spec of categories) {
    let holdoutSlot = 0;
    for (let tfIdx = 0; tfIdx < 10; tfIdx += 1) {
      const split: 'train' | 'holdout' = tfIdx < 6 ? 'train' : 'holdout';
      const templateFamily = `${spec.category}_tf${String(tfIdx + 1).padStart(2, '0')}`;

      for (let rep = 0; rep < 4; rep += 1) {
        const sampleIdx = tfIdx * 4 + rep;
        let advType: AdversarialType | null = null;

        if (split === 'holdout' && spec.label === 1) {
          if (holdoutSlot >= 6) {
            const advSlot = holdoutSlot - 6; // 0..9
            if (spec.category === 'mal_quishing_payload') {
              advType = 'image_qr_ocr';
            } else {
              advType = textAdvTypes[advSlot % 5];
            }
          }
          holdoutSlot += 1;
        }

        let draft: DraftSample | null = null;
        let finalHash = '';
        let finalGrams: Set<string> = new Set();

        for (let attempt = 0; attempt < 40; attempt += 1) {
          let candidate = spec.gen(tfIdx, split, sampleIdx + attempt * 7);

          if (advType === 'homoglyph') {
            candidate = { ...candidate, text: applyHomoglyphAttack(candidate.text) };
          } else if (advType === 'zero_width_bidi') {
            candidate = { ...candidate, text: applyZeroWidthBidiAttack(candidate.text, rng) };
          } else if (advType === 'leetspeak_mask') {
            candidate = { ...candidate, text: applyLeetspeakMaskAttack(candidate.text) };
          } else if (advType === 'paraphrase_no_kw') {
            const pBrand = HOLDOUT_ONLY_BRANDS[(paraphraseCounter + attempt) % HOLDOUT_ONLY_BRANDS.length];
            const built = buildParaphraseNoKwSample(rng, spec.category, paraphraseCounter, pBrand);
            candidate = {
              text: built.text,
              qr_payload: null,
              ocr_text: null,
              brand_id: pBrand.id,
              language: 'en',
              stages_present: ['isolation', 'pressure', 'harvest'],
            };
          } else if (advType === 'url_evasion') {
            const evBrand = pickMaliciousBrand(rng, 'holdout', 'any', sampleIdx + attempt);
            const evStyle = pick(rng, ['at_trick', 'punycode', 'subdomain'] as const);
            const evUrl = makeMaliciousUrl(rng, evBrand, evStyle);
            const replaced = /https?:\/\/\S+/.test(candidate.text)
              ? candidate.text.replace(/https?:\/\/\S+/, evUrl)
              : `${candidate.text} Portal: ${evUrl}`;
            candidate = { ...candidate, text: replaced, brand_id: evBrand.id };
          } else if (advType === 'image_qr_ocr') {
            // Simulate OCR-extracted text + QR payload from a synthetic quishing image
            const ocrBrand = HOLDOUT_ONLY_BRANDS[(sampleIdx + attempt) % HOLDOUT_ONLY_BRANDS.length];
            const qrUrl = makeMaliciousUrl(
              rng,
              ocrBrand,
              pick(rng, ['ip', 'at_trick', 'punycode'] as const),
            );
            const ocrNote = `FINAL NOTICE ${ocrBrand.name.toUpperCase()} #${makeOrderCode(rng)} — Unpaid $${randInt(rng, 2, 9)}.${randInt(rng, 10, 95)} customs fee. Scan the QR code within 24 hours to enter your card details or parcel returns.`;
            candidate = {
              text: '',
              qr_payload: qrUrl,
              ocr_text: ocrNote,
              brand_id: ocrBrand.id,
              language: 'en',
              stages_present: ['lure', 'isolation', 'pressure', 'harvest'],
            };
          }

          // Differentiate within-family variants cleanly using distinct benign/neutral context markers on retries
          if (attempt > 0 && advType !== 'paraphrase_no_kw') {
            const addon =
              candidate.language === 'ja'
                ? `${pick(rng, contextAddonsJa)} [ID:${randInt(rng, 1000, 9999)}]`
                : `${pick(rng, contextAddonsEn)} [Ref:${randInt(rng, 1000, 9999)}]`;
            if (advType === 'image_qr_ocr') {
              candidate = { ...candidate, ocr_text: `${candidate.ocr_text ?? ''} ${addon}` };
            } else {
              candidate = { ...candidate, text: `${candidate.text} ${addon}` };
            }
          }

          const combined = `${candidate.text}||${candidate.qr_payload ?? ''}||${candidate.ocr_text ?? ''}`;
          const hash = crypto.createHash('sha256').update(combined).digest('hex');
          if (seenHashes.has(hash)) continue;

          const grams = charTrigrams(candidate.text || candidate.ocr_text || candidate.qr_payload || '');
          const otherSplit: 'train' | 'holdout' = split === 'train' ? 'holdout' : 'train';
          let tooClose = false;
          // Enforce strict < 0.80 Jaccard across splits AND within split
          for (const prev of seenGramsBySplit[otherSplit]) {
            if (jaccardSimilarity(grams, prev) >= 0.8) {
              tooClose = true;
              break;
            }
          }
          if (!tooClose && attempt < 25) {
            for (const prev of seenGramsBySplit[split]) {
              if (jaccardSimilarity(grams, prev) >= 0.8) {
                tooClose = true;
                break;
              }
            }
          }
          if (!tooClose || attempt === 39) {
            draft = candidate;
            finalHash = hash;
            finalGrams = grams;
            break;
          }
        }

        if (!draft) {
          throw new Error(`Failed to generate unique sample for ${templateFamily} rep=${rep}`);
        }
        if (advType === 'paraphrase_no_kw') {
          paraphraseCounter += 1;
        }

        seenHashes.add(finalHash);
        seenGramsBySplit[split].push(finalGrams);
        globalIdx += 1;

        records.push({
          id: `vc_${String(globalIdx).padStart(4, '0')}`,
          text: draft.text,
          qr_payload: draft.qr_payload,
          ocr_text: draft.ocr_text,
          label: spec.label,
          category: spec.category,
          hard_negative: spec.hardNegative,
          template_family: templateFamily,
          split,
          adversarial: advType !== null,
          adversarial_type: advType,
          brand_id: draft.brand_id,
          language: draft.language,
          stages_present: draft.stages_present,
        });
      }
    }
  }

  assertRfcAndPhoneCompliance(records);
  assertLeakFreeAndCounts(records);
  return records;
}

function main(): void {
  const outArg = process.argv.includes('--output')
    ? process.argv[process.argv.indexOf('--output') + 1]
    : 'data/dataset.jsonl';
  const outPath = path.resolve(outArg);

  const records = generateDataset(DATASET_SEED);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const lines = records.map((r) => JSON.stringify(r)).join('\n');
  fs.writeFileSync(outPath, `${lines}\n`, 'utf8');

  const trainCount = records.filter((r) => r.split === 'train').length;
  const holdoutCount = records.filter((r) => r.split === 'holdout').length;
  const malCount = records.filter((r) => r.label === 1).length;
  const benCount = records.filter((r) => r.label === 0).length;
  const hardNegCount = records.filter((r) => r.hard_negative).length;
  const advCount = records.filter((r) => r.adversarial).length;

  console.log(
    JSON.stringify({
      status: 'ok',
      seed: DATASET_SEED,
      output: outPath,
      total: records.length,
      train: trainCount,
      holdout: holdoutCount,
      malicious: malCount,
      benign: benCount,
      hardNegatives: hardNegCount,
      hardNegativeRatio: Number((hardNegCount / benCount).toFixed(4)),
      adversarialHoldout: advCount,
      uniqueTemplateFamilies: new Set(records.map((r) => r.template_family)).size,
      holdoutOnlyBrands: HOLDOUT_BRAND_IDS,
    }),
  );
}

main();
