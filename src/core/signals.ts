import {
  KEYWORD_GROUPS,
  NEGATION_CONTEXT_PATTERNS,
  type SignalCategory,
} from '../data/keywords';
import type {
  HighlightSpan,
  SignalAnalysisResult,
  SignalHit,
  UrlAnalysisResult,
} from './types';

interface CompiledTerm {
  readonly term: string;
  readonly regex: RegExp;
}

const CATEGORIES: readonly SignalCategory[] = [
  'urgency',
  'excessive_reward',
  'external_app',
  'personal_info',
];

const CATEGORY_REASON_PREFIX: Readonly<Record<SignalCategory, string>> = {
  urgency: 'Urgency / pressure cue',
  excessive_reward: 'Excessive reward / lure cue',
  external_app: 'Off-platform isolation cue',
  personal_info: 'Sensitive credential / payment request',
};

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isAsciiWord(str: string): boolean {
  return /^[\x20-\x7E]+$/.test(str);
}

function compileDictionary(terms: readonly string[]): readonly CompiledTerm[] {
  // Longest terms first so overlapping sub-phrases are deduplicated deterministically.
  const sorted = [...terms].sort((a, b) => b.length - a.length);
  return sorted.map((term) => {
    const escaped = escapeRegExp(term);
    if (isAsciiWord(term)) {
      return {
        term,
        regex: new RegExp(`(?<![A-Za-z0-9])${escaped}(?![A-Za-z0-9])`, 'gi'),
      };
    }
    return {
      term,
      regex: new RegExp(escaped, 'gi'),
    };
  });
}

const COMPILED_KEYWORDS: Readonly<Record<SignalCategory, readonly CompiledTerm[]>> = {
  urgency: compileDictionary([
    ...KEYWORD_GROUPS.urgency.en,
    ...KEYWORD_GROUPS.urgency.ja,
  ]),
  excessive_reward: compileDictionary([
    ...KEYWORD_GROUPS.excessive_reward.en,
    ...KEYWORD_GROUPS.excessive_reward.ja,
  ]),
  external_app: compileDictionary([
    ...KEYWORD_GROUPS.external_app.en,
    ...KEYWORD_GROUPS.external_app.ja,
  ]),
  personal_info: compileDictionary([
    ...KEYWORD_GROUPS.personal_info.en,
    ...KEYWORD_GROUPS.personal_info.ja,
  ]),
};

interface SentenceWindow {
  readonly start: number;
  readonly end: number;
  readonly text: string;
  readonly isNegated: boolean;
  readonly isEducational: boolean;
}

const EDUCATIONAL_PATTERNS: readonly RegExp[] = [
  /\b(?:beware\s+of|watch\s+out\s+for|protect\s+yourself\s+from)\s+(?:scams?|phishing|fraud)\b/i,
  /\b(?:scam|phishing|fraud)\s+(?:awareness|warning|alert|prevention|education|tip)\b/i,
  /(?:詐欺|フィッシング)に(?:ご注意|注意喚起)/,
];

function segmentSentences(text: string): SentenceWindow[] {
  const windows: SentenceWindow[] = [];
  const delimRe = /[.!?。！？\n]+/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;

  const pushSlice = (start: number, end: number) => {
    const slice = text.slice(start, end);
    if (slice.trim().length === 0) return;
    const isNegated = NEGATION_CONTEXT_PATTERNS.some((re) => re.test(slice));
    const isEducational = EDUCATIONAL_PATTERNS.some((re) => re.test(slice));
    windows.push({ start, end, text: slice, isNegated, isEducational });
  };

  while ((match = delimRe.exec(text)) !== null) {
    const end = match.index + match[0].length;
    pushSlice(lastIdx, end);
    lastIdx = end;
  }
  if (lastIdx < text.length) {
    pushSlice(lastIdx, text.length);
  }
  return windows;
}

// Phone numbers: international/US/JP formats, excluding order IDs prefixed with '#'
const PHONE_RE =
  /(?<![#\dA-Za-z])(?:\+\d{1,3}[\s-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s-]\d{3,4}[\s-]\d{4}(?!\d)/g;

// Account / handle / crypto address / card-number patterns
const ACCOUNT_PATTERNS: readonly RegExp[] = [
  /(?<![A-Za-z0-9._%+-])@[A-Za-z][A-Za-z0-9_]{4,31}\b/g, // Telegram/social handle
  /\b(?:\d{4}[\s-]){3}\d{4}\b/g, // 16-digit card pattern
  /\b0x[a-fA-F0-9]{16,40}\b/g, // EVM wallet address
  /\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b/g, // BTC address
  /(?:口座番号|普通|当座)[\s:：]*\d{6,8}/g, // Japanese bank account pattern
  /\b(?:routing|account)\s*(?:#|no\.?|number)?\s*[:#]?\s*\d{6,12}\b/gi,
];

// Explicit monetary / crypto amount patterns
const CURRENCY_AMOUNT_RE =
  /(?:[$€£¥]\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,]*(?:\.\d+)?\s*(?:万円|円|USD|ETH|BTC|USDT))/gi;

const SYMBOL_RE = /[^A-Za-z0-9\s\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF]/g;
const ASCII_LETTER_RE = /[A-Za-z]/g;
const ASCII_UPPER_RE = /[A-Z]/g;
const DIGIT_RE = /[0-9]/g;
const WORD_TOKEN_RE = /[A-Za-z0-9]+|[\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF]+/g;

function countRegexMatches(text: string, re: RegExp): number {
  const clone = new RegExp(re.source, re.flags);
  let count = 0;
  while (clone.exec(text) !== null) {
    count += 1;
  }
  return count;
}

/**
 * Extracts bilingual 4-group forensic signals, stylometrics, contact/account patterns,
 * and applies negation/defensive context suppression.
 */
export function analyzeSignals(
  deobfuscatedText: string,
  unicodeCleanText: string,
  urlAnalysis: UrlAnalysisResult,
): SignalAnalysisResult {
  const sentences = segmentSentences(deobfuscatedText);
  const negationContextCount = sentences.filter((s) => s.isNegated).length;

  const findSentence = (offset: number): SentenceWindow | undefined =>
    sentences.find((s) => offset >= s.start && offset < s.end);

  const hits: SignalHit[] = [];
  const counts: Record<SignalCategory, number> = {
    urgency: 0,
    excessive_reward: 0,
    external_app: 0,
    personal_info: 0,
  };
  const suppressedCounts: Record<SignalCategory, number> = {
    urgency: 0,
    excessive_reward: 0,
    external_app: 0,
    personal_info: 0,
  };
  const spans: HighlightSpan[] = [];

  // Mask URL ranges so terms like "pin" or "verify" inside URL paths aren't double-counted as prose keywords.
  const urlRanges = urlAnalysis.urls.map((u) => [u.start, u.end] as const);
  const overlapsUrl = (start: number, end: number): boolean =>
    urlRanges.some(([uStart, uEnd]) => start < uEnd && end > uStart);

  for (const category of CATEGORIES) {
    const claimedRanges: Array<[number, number]> = [];
    const compiled = COMPILED_KEYWORDS[category];

    for (const { term, regex } of compiled) {
      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(deobfuscatedText)) !== null) {
        const start = match.index;
        const end = start + match[0].length;

        if (overlapsUrl(start, end)) continue;
        if (claimedRanges.some(([cStart, cEnd]) => start < cEnd && end > cStart)) {
          continue;
        }
        claimedRanges.push([start, end]);

        const sentence = findSentence(start);
        const isNegatedSentence = sentence?.isNegated ?? false;
        const isEducationalSentence = sentence?.isEducational ?? false;

        // Suppress personal_info hits in any negated/defensive sentence (e.g. "we will never ask for your password or PIN"),
        // and suppress all signal categories inside explicit scam-awareness/educational warnings.
        const suppressed =
          isEducationalSentence ||
          (isNegatedSentence &&
            (category === 'personal_info' || category === 'external_app'));

        const reason = suppressed
          ? `Suppressed (defensive/negation context): ${CATEGORY_REASON_PREFIX[category]} '${term}'`
          : `${CATEGORY_REASON_PREFIX[category]}: '${term}'`;

        hits.push({
          category,
          term,
          start,
          end,
          suppressed,
          reason,
        });

        if (suppressed) {
          suppressedCounts[category] += 1;
        } else {
          counts[category] += 1;
        }

        spans.push({
          start,
          end,
          text: deobfuscatedText.slice(start, end),
          category,
          reason,
          suppressed,
        });
      }
    }
  }

  // Contact & financial patterns
  let phoneCount = 0;
  PHONE_RE.lastIndex = 0;
  let phoneMatch: RegExpExecArray | null;
  while ((phoneMatch = PHONE_RE.exec(unicodeCleanText)) !== null) {
    phoneCount += 1;
    spans.push({
      start: phoneMatch.index,
      end: phoneMatch.index + phoneMatch[0].length,
      text: phoneMatch[0],
      category: 'contact_pattern',
      reason: 'Phone number contact pattern detected',
    });
  }

  let accountPatternCount = 0;
  for (const re of ACCOUNT_PATTERNS) {
    const clone = new RegExp(re.source, re.flags);
    let m: RegExpExecArray | null;
    while ((m = clone.exec(unicodeCleanText)) !== null) {
      accountPatternCount += 1;
      spans.push({
        start: m.index,
        end: m.index + m[0].length,
        text: m[0],
        category: 'contact_pattern',
        reason: 'Account / handle / wallet identifier detected',
      });
    }
  }

  const currencyAmountCount = countRegexMatches(
    unicodeCleanText,
    CURRENCY_AMOUNT_RE,
  );

  // Stylometric metrics (safe on empty input)
  const charLength = unicodeCleanText.length;
  const wordCount = countRegexMatches(unicodeCleanText, WORD_TOKEN_RE);

  const totalUrlChars = urlAnalysis.urls.reduce(
    (sum, u) => sum + u.raw.length,
    0,
  );
  const urlDensity =
    charLength > 0 ? Math.min(1, totalUrlChars / charLength) : 0;

  const symbolCount = countRegexMatches(unicodeCleanText, SYMBOL_RE);
  const symbolDensity =
    charLength > 0 ? Math.min(1, symbolCount / charLength) : 0;

  const asciiLetterCount = countRegexMatches(unicodeCleanText, ASCII_LETTER_RE);
  const asciiUpperCount = countRegexMatches(unicodeCleanText, ASCII_UPPER_RE);
  const uppercaseRatio =
    asciiLetterCount > 0 ? asciiUpperCount / asciiLetterCount : 0;

  const digitCount = countRegexMatches(unicodeCleanText, DIGIT_RE);
  const digitRatio = charLength > 0 ? digitCount / charLength : 0;

  hits.sort((a, b) => a.start - b.start || a.end - b.end);
  spans.sort((a, b) => a.start - b.start || a.end - b.end);

  return {
    hits,
    counts,
    suppressedCounts,
    negationContextCount,
    charLength,
    wordCount,
    urlDensity,
    symbolDensity,
    uppercaseRatio,
    digitRatio,
    phoneCount,
    accountPatternCount,
    currencyAmountCount,
    spans,
  };
}
