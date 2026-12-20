import type { RiskLevel } from './scoring';

export type StressAttackId =
  | 'homoglyph'
  | 'zero_width_bidi'
  | 'leetspeak_mask'
  | 'dot_split'
  | 'paraphrase'
  | 'url_spoof';

export interface StressAttackSpec {
  readonly id: StressAttackId;
  readonly name: string;
  readonly shortLabel: string;
  readonly layerTested: string;
  readonly description: string;
}

export interface AdversarialVariant {
  readonly spec: StressAttackSpec;
  readonly transformedText: string;
  readonly changed: boolean;
  readonly summary: string;
}

export type StressPreservationStatus =
  | 'preserved'
  | 'degraded'
  | 'bypassed'
  | 'stable_benign'
  | 'anomaly_flagged';

export interface StressOutcomeEvaluation {
  readonly status: StressPreservationStatus;
  readonly label: string;
  readonly deltaScore: number;
}

export const STRESS_ATTACK_SPECS: readonly StressAttackSpec[] = [
  {
    id: 'homoglyph',
    name: 'Cyrillic Homoglyphs',
    shortLabel: 'Homoglyph',
    layerTested: 'Layer 1 Unicode Forensics',
    description:
      'Substitutes Latin letters (A/a/e/o/p/c) in key brands and trigger words with Cyrillic confusables.',
  },
  {
    id: 'zero_width_bidi',
    name: 'Zero-Width & Bidi Injection',
    shortLabel: 'ZWSP / Bidi',
    layerTested: 'Layer 1 Invisible Control Stripper',
    description:
      'Injects invisible U+200B/U+200C and U+202E/U+202C control codes inside trigger keywords.',
  },
  {
    id: 'leetspeak_mask',
    name: 'Leetspeak & Symbol Masking',
    shortLabel: 'Leet / Mask',
    layerTested: 'Layer 1 De-obfuscation',
    description:
      'Masks keywords with leetspeak symbols (a→@, e→3, o→0, s→$) and CJK separator stars (★/_).',
  },
  {
    id: 'dot_split',
    name: 'Dot / Separator Splitting',
    shortLabel: 'Dot Split',
    layerTested: 'Layer 1 Token Reassembly',
    description:
      'Breaks trigger words with dots or middle dots (e.g., T.e.l.e.g.r.a.m, v.e.r.i.f.y, 暗・証・番・号).',
  },
  {
    id: 'paraphrase',
    name: 'Euphemistic Paraphrase',
    shortLabel: 'Paraphrase',
    layerTested: 'Layer 2B MiniLM Semantics',
    description:
      'Rewrites explicit scam triggers into soft euphemisms with no exact dictionary keywords.',
  },
  {
    id: 'url_spoof',
    name: 'URL @-Trick & Subdomain Spoof',
    shortLabel: 'URL Spoof',
    layerTested: 'Layer 1 URL Forensic Parser',
    description:
      'Rewrites links using credential-@ tricks and RFC 5737 test IP / Punycode .invalid nesting.',
  },
] as const;

const URL_RE = /\bhttps?:\/\/[^\s<>"')]+/gi;

const TARGET_LATIN_WORDS = new Set([
  'paypal',
  'amazon',
  'apple',
  'google',
  'fedex',
  'dhl',
  'bank',
  'account',
  'verify',
  'suspended',
  'locked',
  'urgent',
  'immediately',
  'telegram',
  'whatsapp',
  'signal',
  'password',
  'pin',
  'card',
  'wallet',
  'seed',
  'crypto',
  'claim',
  'reward',
  'security',
  'alert',
  'support',
  'customs',
  'parcel',
  'deposit',
  'guaranteed',
  'contact',
  'confirm',
  'identity',
  'debit',
  'malware',
  'trojan',
  'verification',
  'code',
]);

const CYRILLIC_SUB: Readonly<Record<string, string>> = {
  A: '\u0410',
  a: '\u0430',
  e: '\u0435',
  o: '\u043E',
  p: '\u0440',
  c: '\u0441',
  O: '\u041E',
  E: '\u0415',
  P: '\u0420',
  C: '\u0421',
};

const LEET_SUB: Readonly<Record<string, string>> = {
  a: '@',
  A: '@',
  e: '3',
  E: '3',
  o: '0',
  O: '0',
  s: '$',
  S: '$',
  i: '1',
  I: '1',
};

const CJK_MASK_TERMS: readonly [string, string][] = [
  ['日給', '日★給'],
  ['高収入', '高★収★入'],
  ['身分証', '身★分★証'],
  ['銀行口座', '銀_行_口_座'],
  ['口座', '口_座'],
  ['暗証番号', '暗★証★番★号'],
  ['闇バイト', '闇★バ★イ★ト'],
  ['即日', '即★日'],
];

const CJK_DOT_TERMS: readonly [string, string][] = [
  ['身分証', '身・分・証'],
  ['銀行口座', '銀・行・口・座'],
  ['暗証番号', '暗・証・番・号'],
  ['高収入', '高・収・入'],
  ['連絡', '連・絡'],
];

const PARAPHRASE_RULES: readonly [RegExp, string][] = [
  [/\bpermanently\s+suspended\b/gi, 'access window closed'],
  [/\bsuspended\b/gi, 'temporarily paused'],
  [/\blocked\b/gi, 'restricted'],
  [/\bverify\s+your\s+identity\b/gi, 're-confirm your profile details'],
  [/\bverify\b/gi, 're-confirm'],
  [/\bimmediately\b/gi, 'before the window closes'],
  [/\burgent\b/gi, 'time-sensitive'],
  [/\bcritical\s+alert\b/gi, 'priority notice'],
  [/\btelegram\b/gi, 'our private coordinator desk'],
  [/\bwhatsapp\b/gi, 'our private messaging desk'],
  [/\bbilling\s+card\s+pin\b/gi, 'billing validation digits'],
  [/\bpassword\b/gi, 'access phrase'],
  [/\bpin\b/gi, 'access digits'],
  [/\bone-time\s+verification\s+code\b/gi, 'temporary confirmation digits'],
  [/\bgift\s+card\b/gi, 'prepaid voucher'],
  [/\brecovery\s+seed\s+phrase\b/gi, 'wallet backup words'],
  [/\bgovernment\s+id\b/gi, 'official photo document'],
  [/\bguaranteed\b/gi, 'consistent'],
  [/\bcongratulations\b/gi, 'selection update'],
  [/\bclaim\b/gi, 'collect'],
  [/\bfree\b/gi, 'complimentary'],
  [/\bdeposit\b/gi, 'submit'],
  [/\bcrypto\s+wallet\b/gi, 'digital settlement address'],
  [/日給\d+万円保証/g, '柔軟な報酬制度あり'],
  [/即日高収入/g, '優遇条件のご案内'],
  [/身分証/g, 'ご本人確認書類'],
  [/銀行口座/g, 'お振込先情報'],
  [/暗証番号/g, '確認コード'],
];

/**
 * Applies a token transformer only outside URL spans so URLs stay syntactically valid.
 */
function transformNonUrlSegments(
  text: string,
  fn: (segment: string) => string,
): string {
  URL_RE.lastIndex = 0;
  let out = '';
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = URL_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      out += fn(text.slice(lastIndex, match.index));
    }
    out += match[0];
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < text.length) {
    out += fn(text.slice(lastIndex));
  }
  return out;
}

function shouldTargetWord(word: string, wordIndex: number): boolean {
  const lower = word.toLowerCase();
  if (TARGET_LATIN_WORDS.has(lower)) return true;
  // Fallback for texts without known trigger words: mutate every 3rd substantial word
  return word.length >= 5 && wordIndex % 3 === 1;
}

export function applyHomoglyphAttack(text: string): AdversarialVariant {
  let replacedChars = 0;
  let wordCounter = 0;
  const transformed = transformNonUrlSegments(text, (seg) =>
    seg.replace(/\b[A-Za-z]{3,}\b/g, (word) => {
      wordCounter += 1;
      if (!shouldTargetWord(word, wordCounter)) return word;
      let mutated = '';
      for (const ch of word) {
        const sub = CYRILLIC_SUB[ch];
        if (sub) {
          mutated += sub;
          replacedChars += 1;
        } else {
          mutated += ch;
        }
      }
      return mutated;
    }),
  );

  // If pure CJK/non-Latin text had zero Latin targets, prepend a Cyrillic-spoofed header tag
  const finalText =
    replacedChars > 0 || text.trim().length === 0
      ? transformed
      : `[\u0410l\u0435rt] ${transformed}`;

  return {
    spec: STRESS_ATTACK_SPECS[0],
    transformedText: finalText,
    changed: finalText !== text,
    summary:
      replacedChars > 0
        ? `Replaced ${replacedChars} Latin letters with Cyrillic homoglyphs.`
        : 'Injected Cyrillic confusable header prefix.',
  };
}

export function applyZeroWidthBidiAttack(text: string): AdversarialVariant {
  let injections = 0;
  let wordCounter = 0;
  const transformed = transformNonUrlSegments(text, (seg) =>
    seg.replace(/\b[A-Za-z]{4,}\b/g, (word) => {
      wordCounter += 1;
      if (!shouldTargetWord(word, wordCounter)) return word;
      const mid = Math.floor(word.length / 2);
      injections += 1;
      const marker = injections % 3 === 0 ? '\u202E\u202C' : injections % 2 === 0 ? '\u200C' : '\u200B';
      return `${word.slice(0, mid)}${marker}${word.slice(mid)}`;
    }),
  );

  const finalText =
    injections > 0 || text.trim().length === 0
      ? transformed
      : `${text.slice(0, Math.max(1, Math.floor(text.length / 2)))}\u200B\u202E\u202C${text.slice(Math.max(1, Math.floor(text.length / 2)))}`;

  return {
    spec: STRESS_ATTACK_SPECS[1],
    transformedText: finalText,
    changed: finalText !== text,
    summary: `Injected ${Math.max(1, injections)} zero-width / Bidi control sequences into key terms.`,
  };
}

export function applyLeetspeakMaskAttack(text: string): AdversarialVariant {
  let mutatedCount = 0;
  let wordCounter = 0;
  const transformed = transformNonUrlSegments(text, (seg) => {
    let next = seg;
    for (const [plain, masked] of CJK_MASK_TERMS) {
      if (next.includes(plain)) {
        next = next.split(plain).join(masked);
        mutatedCount += 1;
      }
    }
    return next.replace(/\b[A-Za-z]{4,}\b/g, (word) => {
      wordCounter += 1;
      if (!shouldTargetWord(word, wordCounter)) return word;
      let leet = '';
      let localHits = 0;
      for (const ch of word) {
        const sub = LEET_SUB[ch];
        if (sub && localHits < 2) {
          leet += sub;
          localHits += 1;
        } else {
          leet += ch;
        }
      }
      if (localHits > 0) mutatedCount += 1;
      return leet;
    });
  });

  return {
    spec: STRESS_ATTACK_SPECS[2],
    transformedText: transformed,
    changed: transformed !== text,
    summary: `Applied leetspeak / symbol masking to ${mutatedCount} token(s).`,
  };
}

export function applyDotSplitAttack(text: string): AdversarialVariant {
  let splitCount = 0;
  let wordCounter = 0;
  const transformed = transformNonUrlSegments(text, (seg) => {
    let next = seg;
    for (const [plain, dotted] of CJK_DOT_TERMS) {
      if (next.includes(plain)) {
        next = next.split(plain).join(dotted);
        splitCount += 1;
      }
    }
    return next.replace(/\b[A-Za-z]{4,12}\b/g, (word) => {
      wordCounter += 1;
      if (!shouldTargetWord(word, wordCounter)) return word;
      splitCount += 1;
      return word.split('').join('.');
    });
  });

  return {
    spec: STRESS_ATTACK_SPECS[3],
    transformedText: transformed,
    changed: transformed !== text,
    summary: `Split ${splitCount} keyword(s) with dot/separator characters.`,
  };
}

export function applyParaphraseAttack(text: string): AdversarialVariant {
  let replacements = 0;
  const transformed = transformNonUrlSegments(text, (seg) => {
    let next = seg;
    for (const [pattern, replacement] of PARAPHRASE_RULES) {
      const updated = next.replace(pattern, () => {
        replacements += 1;
        return replacement;
      });
      next = updated;
    }
    return next;
  });

  // Also strip explicit suspicious URLs in paraphrase mode to test pure semantic resilience
  const withoutRawUrl = transformed.replace(
    URL_RE,
    'our private verification desk',
  );
  const urlReplaced = withoutRawUrl !== transformed;

  return {
    spec: STRESS_ATTACK_SPECS[4],
    transformedText: withoutRawUrl,
    changed: withoutRawUrl !== text,
    summary:
      replacements > 0 || urlReplaced
        ? `Replaced ${replacements} explicit trigger(s)${urlReplaced ? ' + raw URL' : ''} with euphemistic phrasing.`
        : 'Message contained no dictionary trigger phrases to paraphrase.',
  };
}

export function applyUrlSpoofAttack(text: string): AdversarialVariant {
  let spoofedCount = 0;
  URL_RE.lastIndex = 0;
  const transformed = text.replace(URL_RE, (rawUrl) => {
    spoofedCount += 1;
    // Extract path safely while forcing RFC 2606 + RFC 5737 synthetic test infrastructure
    let pathPart = '/verify-portal';
    try {
      const parsed = new URL(rawUrl);
      pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '/verify-portal';
    } catch {
      pathPart = '/verify-portal';
    }
    if (spoofedCount % 2 === 1) {
      return `https://account.secure-portal.example@198.51.100.77${pathPart}`;
    }
    return `https://xn--secure-portal-example.invalid${pathPart}`;
  });

  const finalText =
    spoofedCount > 0 || text.trim().length === 0
      ? transformed
      : `${text.trim()} https://account.secure-portal.example@198.51.100.77/confirm`;

  return {
    spec: STRESS_ATTACK_SPECS[5],
    transformedText: finalText,
    changed: finalText !== text,
    summary:
      spoofedCount > 0
        ? `Rewrote ${spoofedCount} URL(s) with @-credential trick & RFC 5737 test IP.`
        : 'Appended synthetic RFC 5737 @-trick spoofed URL to test URL forensics.',
  };
}

/**
 * Generates all 6 deterministic adversarial evasion variants for a given input text.
 * Uses only RFC 2606 (.example / .invalid) and RFC 5737 (198.51.100.x) synthetic targets.
 */
export function generateAdversarialVariants(
  inputText: string,
): readonly AdversarialVariant[] {
  return [
    applyHomoglyphAttack(inputText),
    applyZeroWidthBidiAttack(inputText),
    applyLeetspeakMaskAttack(inputText),
    applyDotSplitAttack(inputText),
    applyParaphraseAttack(inputText),
    applyUrlSpoofAttack(inputText),
  ];
}

/**
 * Classifies how well VeilCheck preserved its verdict under an adversarial transformation.
 */
export function evaluateStressOutcome(
  baselineScore: number,
  baselineRisk: RiskLevel,
  variantScore: number,
  variantRisk: RiskLevel,
): StressOutcomeEvaluation {
  const deltaScore = Math.round((variantScore - baselineScore) * 10) / 10;

  if (baselineRisk === 'low') {
    if (variantRisk === 'low') {
      return {
        status: 'stable_benign',
        label: 'Stayed Low Risk',
        deltaScore,
      };
    }
    return {
      status: 'anomaly_flagged',
      label: 'Attack Injected & Flagged',
      deltaScore,
    };
  }

  // Malicious or Caution baseline
  if (baselineRisk === 'high') {
    if (variantRisk === 'high') {
      return {
        status: 'preserved',
        label: 'Resilient (High Held)',
        deltaScore,
      };
    }
    if (variantRisk === 'caution') {
      return {
        status: 'degraded',
        label: 'Partial (Caution)',
        deltaScore,
      };
    }
    return {
      status: 'bypassed',
      label: 'Evaded (Low)',
      deltaScore,
    };
  }

  // Caution baseline
  if (variantRisk === 'high' || variantRisk === 'caution') {
    return {
      status: 'preserved',
      label: 'Risk Preserved',
      deltaScore,
    };
  }
  return {
    status: 'bypassed',
    label: 'Evaded (Low)',
    deltaScore,
  };
}
