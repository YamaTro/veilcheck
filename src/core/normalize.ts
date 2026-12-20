import {
  BIDI_CONTROL_CODEPOINTS,
  HOMOGLYPH_MAP,
  ZERO_WIDTH_CODEPOINTS,
} from '../data/keywords';
import type { NormalizeResult, UnicodeAnomaly } from './types';

function formatCodePoint(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

/**
 * Checks whether a code point is a fullwidth ASCII alphanumeric or URL-significant character
 * (0-9, A-Z, a-z, @, ., /, :, _, -) that should be folded to ASCII without counting as a homoglyph attack.
 */
function foldFullwidthAscii(cp: number): string | null {
  if (cp >= 0xff10 && cp <= 0xff19) {
    return String.fromCharCode(cp - 0xfee0);
  }
  if (cp >= 0xff21 && cp <= 0xff3a) {
    return String.fromCharCode(cp - 0xfee0);
  }
  if (cp >= 0xff41 && cp <= 0xff5a) {
    return String.fromCharCode(cp - 0xfee0);
  }
  if (cp === 0xff20 || cp === 0xff0e || cp === 0xff0f || cp === 0xff3f) {
    return String.fromCharCode(cp - 0xfee0);
  }
  return null;
}

const URL_SEGMENT_RE = /\b(?:https?:\/\/|www\.)[^\s<>"')]+/gi;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

// Dot/separator-split Latin words like T.e.l.e.g.r.a.m, p_a_s_s_w_o_r_d, I.D.
const SPLIT_LATIN_RE =
  /(?<![A-Za-z0-9])(?:[A-Za-z][._\-*★☆・/]){2,}[A-Za-z]\.?(?![A-Za-z0-9])/g;
const SPLIT_ID_RE = /(?<![A-Za-z0-9])I\.D\.(?![A-Za-z0-9])/g;

// CJK characters split by explicit masking symbols like 日★給, 口_座, 身*分*証, 闇○バイト
const CJK_CHAR_CLASS = '\\u3040-\\u30FF\\u3400-\\u4DBF\\u4E00-\\u9FFF';
const MASK_SEP_CLASS = '[★☆●○◎◆◇■□▲△▼▽※*_~^@#$`]+';
const SPLIT_CJK_MASK_RE = new RegExp(
  `[${CJK_CHAR_CLASS}](?:${MASK_SEP_CLASS}[${CJK_CHAR_CLASS}])+`,
  'g',
);
// Single Kanji/Katakana characters split repeatedly by punctuation (3+ chars), e.g. 暗・証・番・号 or 身.分.証
const CJK_IDEOGRAPH_KATA_CLASS = '\\u30A0-\\u30FF\\u3400-\\u4DBF\\u4E00-\\u9FFF';
const SPLIT_CJK_DOT_RE = new RegExp(
  `[${CJK_IDEOGRAPH_KATA_CLASS}](?:[・.\\-/][${CJK_IDEOGRAPH_KATA_CLASS}]){2,}`,
  'g',
);

// Leetspeak candidate tokens (ASCII word containing letters plus leet symbols/digits;
// exclude trailing '!' sentence punctuation and '_' identifier/handle continuations)
const LEET_TOKEN_RE =
  /(?<![A-Za-z0-9_/])[A-Za-z0-9@$!]{2,}[A-Za-z0-9@$](?![A-Za-z0-9_])/g;

const EMBEDDED_LEET_DIGIT_RE =
  /[A-Za-z][013457]+[A-Za-z]|[A-Za-z]{3,}[10]$|^[013457][A-Za-z]{2,}/;

function decodeLeetToken(token: string): string | null {
  if (EMAIL_RE.test(token)) {
    return null;
  }

  // Exclude currency amounts (e.g. $100k, $50m) and English ordinals (e.g. 1st, 2nd, 3rd)
  if (/^\$\d+[A-Za-z]{0,2}$/.test(token) || /^\d+(?:st|nd|rd|th)$/i.test(token)) {
    return null;
  }

  // Exclude social/chat @handles (e.g. @fast, @support) unless the body itself contains
  // additional leetspeak symbols or embedded digits (e.g. @cc0unt, @m@zon)
  if (token.startsWith('@')) {
    const handleBody = token.slice(1);
    const bodyHasLeetSymbol = /[@$!]/.test(handleBody);
    const bodyHasEmbeddedDigit = EMBEDDED_LEET_DIGIT_RE.test(handleBody);
    if (!bodyHasLeetSymbol && !bodyHasEmbeddedDigit) {
      return null;
    }
  }

  const hasLetter = /[A-Za-z]/.test(token);
  const hasLeetSymbol = /[@$!]/.test(token);
  const hasEmbeddedDigit = EMBEDDED_LEET_DIGIT_RE.test(token);

  if (!hasLetter || (!hasLeetSymbol && !hasEmbeddedDigit)) {
    return null;
  }

  // Avoid mutating uppercase product/promo/tracking codes like VIP88, EX84920, HTTP2, 2FA
  if (/^[A-Z]{1,4}\d{2,}$/.test(token) || /^\d+[A-Z]{1,3}$/.test(token)) {
    return null;
  }

  let decoded = '';
  for (let i = 0; i < token.length; i += 1) {
    const ch = token[i];
    switch (ch) {
      case '@':
      case '4':
        decoded += 'a';
        break;
      case '3':
        decoded += 'e';
        break;
      case '0':
        decoded += 'o';
        break;
      case '$':
      case '5':
        decoded += 's';
        break;
      case '7':
        decoded += 't';
        break;
      case '!':
        decoded += 'i';
        break;
      case '1': {
        const isLast = i === token.length - 1;
        const prev = i > 0 ? token[i - 1].toLowerCase() : '';
        // At word end after a vowel/a (e.g. paypa1, ma1l), map to 'l'; otherwise 'i' (e.g. v3r1fy, p1n).
        decoded += isLast && /[aeioua]/.test(prev) ? 'l' : 'i';
        break;
      }
      default:
        decoded += ch;
        break;
    }
  }

  if (decoded.toLowerCase() === token.toLowerCase()) {
    return null;
  }
  return decoded;
}

function getProtectedUrlRanges(text: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  URL_SEGMENT_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = URL_SEGMENT_RE.exec(text)) !== null) {
    ranges.push([match.index, match.index + match[0].length]);
  }
  return ranges;
}

function overlapsProtected(
  start: number,
  end: number,
  protectedRanges: ReadonlyArray<[number, number]>,
): boolean {
  for (const [pStart, pEnd] of protectedRanges) {
    if (start < pEnd && end > pStart) {
      return true;
    }
  }
  return false;
}

/**
 * Deterministic Unicode forensic normalization and de-obfuscation.
 * Never performs any network calls or mutates external state.
 */
export function normalizeText(rawText: string): NormalizeResult {
  const anomalies: UnicodeAnomaly[] = [];
  let homoglyphCount = 0;
  let zeroWidthCount = 0;
  let bidiControlCount = 0;
  let obfuscationCount = 0;

  let unicodeCleanText = '';
  // Map each UTF-16 code unit position in unicodeCleanText back to rawText offset.
  const cleanToRawOffset: number[] = [];

  for (let i = 0; i < rawText.length; ) {
    const cp = rawText.codePointAt(i)!;
    const charLen = cp > 0xffff ? 2 : 1;
    const ch = rawText.slice(i, i + charLen);

    if (ZERO_WIDTH_CODEPOINTS.has(cp)) {
      zeroWidthCount += 1;
      anomalies.push({
        kind: 'zero_width',
        start: i,
        end: i + charLen,
        original: ch,
        replacement: '',
        codePoint: formatCodePoint(cp),
        reason: `Invisible zero-width character (${formatCodePoint(cp)}) stripped`,
      });
      i += charLen;
      continue;
    }

    if (BIDI_CONTROL_CODEPOINTS.has(cp)) {
      bidiControlCount += 1;
      anomalies.push({
        kind: 'bidi_control',
        start: i,
        end: i + charLen,
        original: ch,
        replacement: '',
        codePoint: formatCodePoint(cp),
        reason: `Bidirectional control character (${formatCodePoint(cp)}) stripped`,
      });
      i += charLen;
      continue;
    }

    const homoglyphReplacement = HOMOGLYPH_MAP[ch];
    if (homoglyphReplacement !== undefined) {
      homoglyphCount += 1;
      anomalies.push({
        kind: 'homoglyph',
        start: i,
        end: i + charLen,
        original: ch,
        replacement: homoglyphReplacement,
        codePoint: formatCodePoint(cp),
        reason: `Confusable homoglyph ${formatCodePoint(cp)} replaced with '${homoglyphReplacement}'`,
      });
      unicodeCleanText += homoglyphReplacement;
      for (let k = 0; k < homoglyphReplacement.length; k += 1) {
        cleanToRawOffset.push(i);
      }
      i += charLen;
      continue;
    }

    const folded = foldFullwidthAscii(cp);
    if (folded !== null) {
      unicodeCleanText += folded;
      cleanToRawOffset.push(i);
      i += charLen;
      continue;
    }

    unicodeCleanText += ch;
    for (let k = 0; k < ch.length; k += 1) {
      cleanToRawOffset.push(i + k);
    }
    i += charLen;
  }

  // Pass 2: De-obfuscation (split words, masked CJK, leetspeak) outside URL spans.
  const protectedRanges = getProtectedUrlRanges(unicodeCleanText);
  const replacements: Array<{
    start: number;
    end: number;
    text: string;
    kind: 'leetspeak' | 'masked_split';
    reason: string;
  }> = [];

  const claimRange = (start: number, end: number): boolean => {
    if (overlapsProtected(start, end, protectedRanges)) {
      return false;
    }
    for (const r of replacements) {
      if (start < r.end && end > r.start) {
        return false;
      }
    }
    return true;
  };

  // 2a. Dot/separator-split Latin words (e.g. T.e.l.e.g.r.a.m -> Telegram)
  SPLIT_LATIN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = SPLIT_LATIN_RE.exec(unicodeCleanText)) !== null) {
    const original = match[0];
    const start = match.index;
    const end = start + original.length;
    if (!claimRange(start, end)) continue;

    const merged = original.replace(/[._\-*★☆・/]+/g, '');
    if (merged.length >= 3) {
      obfuscationCount += 1;
      replacements.push({
        start,
        end,
        text: merged,
        kind: 'masked_split',
        reason: `Separator-split word '${original}' normalized to '${merged}'`,
      });
    }
  }

  // 2b. I.D. -> ID
  SPLIT_ID_RE.lastIndex = 0;
  while ((match = SPLIT_ID_RE.exec(unicodeCleanText)) !== null) {
    const original = match[0];
    const start = match.index;
    const end = start + original.length;
    if (!claimRange(start, end)) continue;

    obfuscationCount += 1;
    replacements.push({
      start,
      end,
      text: 'ID',
      kind: 'masked_split',
      reason: `Separator-split token '${original}' normalized to 'ID'`,
    });
  }

  // 2c. Masked/split CJK words (e.g. 日★給 -> 日給, 口_座 -> 口座, 暗・証・番・号 -> 暗証番号)
  const maskStripRe = new RegExp(MASK_SEP_CLASS, 'g');
  SPLIT_CJK_MASK_RE.lastIndex = 0;
  while ((match = SPLIT_CJK_MASK_RE.exec(unicodeCleanText)) !== null) {
    const original = match[0];
    const start = match.index;
    const end = start + original.length;
    if (!claimRange(start, end)) continue;

    const merged = original.replace(maskStripRe, '');
    if (merged !== original) {
      obfuscationCount += 1;
      replacements.push({
        start,
        end,
        text: merged,
        kind: 'masked_split',
        reason: `Masked CJK sequence '${original}' normalized to '${merged}'`,
      });
    }
  }

  SPLIT_CJK_DOT_RE.lastIndex = 0;
  while ((match = SPLIT_CJK_DOT_RE.exec(unicodeCleanText)) !== null) {
    const original = match[0];
    const start = match.index;
    const end = start + original.length;
    if (!claimRange(start, end)) continue;

    const merged = original.replace(/[・.\-/]+/g, '');
    if (merged !== original) {
      obfuscationCount += 1;
      replacements.push({
        start,
        end,
        text: merged,
        kind: 'masked_split',
        reason: `Punctuation-split CJK sequence '${original}' normalized to '${merged}'`,
      });
    }
  }

  // 2d. Leetspeak tokens (e.g. P@yP4l -> PayPal, p@ssword -> password, Cont@ct -> Contact)
  LEET_TOKEN_RE.lastIndex = 0;
  while ((match = LEET_TOKEN_RE.exec(unicodeCleanText)) !== null) {
    const original = match[0];
    const start = match.index;
    const end = start + original.length;
    if (!claimRange(start, end)) continue;

    const decoded = decodeLeetToken(original);
    if (decoded !== null) {
      obfuscationCount += 1;
      replacements.push({
        start,
        end,
        text: decoded,
        kind: 'leetspeak',
        reason: `Leetspeak token '${original}' normalized to '${decoded}'`,
      });
    }
  }

  replacements.sort((a, b) => a.start - b.start);

  let deobfuscatedText = '';
  let cursor = 0;
  for (const r of replacements) {
    deobfuscatedText += unicodeCleanText.slice(cursor, r.start);
    deobfuscatedText += r.text;
    cursor = r.end;

    const rawStart = cleanToRawOffset[r.start] ?? r.start;
    const rawEndIdx = cleanToRawOffset[Math.max(r.start, r.end - 1)] ?? r.end - 1;
    anomalies.push({
      kind: r.kind,
      start: rawStart,
      end: Math.min(rawText.length, rawEndIdx + 1),
      original: unicodeCleanText.slice(r.start, r.end),
      replacement: r.text,
      reason: r.reason,
    });
  }
  deobfuscatedText += unicodeCleanText.slice(cursor);

  anomalies.sort((a, b) => a.start - b.start || a.end - b.end);

  return {
    rawText,
    unicodeCleanText,
    deobfuscatedText,
    anomalies,
    homoglyphCount,
    zeroWidthCount,
    bidiControlCount,
    obfuscationCount,
  };
}
