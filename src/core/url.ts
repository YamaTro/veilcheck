import { BRANDS, OFFICIAL_DOMAINS } from '../data/brands';
import { DANGEROUS_TLDS, SHORTENER_DOMAINS } from '../data/keywords';
import type {
  HighlightSpan,
  ParsedUrlForensics,
  UrlAnalysisResult,
} from './types';

const MULTI_PART_SUFFIXES: ReadonlySet<string> = new Set([
  'co.jp',
  'ne.jp',
  'or.jp',
  'go.jp',
  'ac.jp',
  'co.uk',
  'org.uk',
  'gov.uk',
  'com.au',
  'com.br',
  'co.kr',
  'com.cn',
  'com.tw',
  'com.hk',
  'com.sg',
]);

const GENERIC_LABELS: ReadonlySet<string> = new Set([
  'www',
  'com',
  'net',
  'org',
  'gov',
  'edu',
  'co',
  'jp',
  'uk',
  'us',
  'example',
  'invalid',
  'localhost',
  'test',
  'app',
  'api',
  'web',
  'mail',
  'shop',
  'news',
  'help',
  'info',
  'blog',
  'docs',
  'demo',
  'user',
  'home',
  'page',
  'link',
  'data',
  'code',
  'auth',
  'bank',
  'card',
  'pay',
  'login',
  'secure',
  'verify',
  'alert',
  'update',
  'support',
  'account',
  'service',
  'portal',
  'check',
  'confirm',
  'reset',
]);

const DEFAULT_MAX_BRAND_DISTANCE = 10;

// Matches http(s)://..., www...., or bare known shortener URLs like bit.ly/abc123
const SHORTENER_BARE_PATTERN = Array.from(SHORTENER_DOMAINS)
  .map((d) => d.replace(/\./g, '\\.'))
  .join('|');

const URL_EXTRACT_RE = new RegExp(
  `(?:https?:\\/\\/[^\\s<>"'\\u3000-\\u303F\\uFF01-\\uFF60]+|\\bwww\\.[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+(?:\\/[^\\s<>"'\\u3000-\\u303F\\uFF01-\\uFF60]*)?|\\b(?:${SHORTENER_BARE_PATTERN})\\/[A-Za-z0-9_\\-./?=&%#]+)`,
  'gi',
);

const TRAILING_PUNCT_RE = /[.,;:!?)\]}>"'」』】》〉]+$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);

  for (let j = 0; j <= b.length; j += 1) {
    prev[j] = j;
  }

  for (let i = 1; i <= a.length; i += 1) {
    curr[0] = i;
    const chA = a.charCodeAt(i - 1);
    for (let j = 1; j <= b.length; j += 1) {
      const cost = chA === b.charCodeAt(j - 1) ? 0 : 1;
      curr[j] = Math.min(
        prev[j] + 1,
        curr[j - 1] + 1,
        prev[j - 1] + cost,
      );
    }
    for (let j = 0; j <= b.length; j += 1) {
      prev[j] = curr[j];
    }
  }

  return prev[b.length];
}

function isValidIpv4(host: string): boolean {
  if (!IPV4_RE.test(host)) return false;
  return host.split('.').every((octet) => {
    const n = Number(octet);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

function isIpHost(host: string): boolean {
  if (isValidIpv4(host)) return true;
  if (host.startsWith('[') && host.endsWith(']')) return true;
  if (host.includes(':')) return true;
  return false;
}

function extractRegistrableParts(host: string): {
  registrableDomain: string;
  tld: string;
  sld: string;
  subdomains: string[];
} {
  const cleanHost = host.replace(/\.$/, '').toLowerCase();
  if (isIpHost(cleanHost)) {
    return {
      registrableDomain: cleanHost,
      tld: '',
      sld: cleanHost,
      subdomains: [],
    };
  }

  const labels = cleanHost.split('.').filter(Boolean);
  if (labels.length <= 1) {
    return {
      registrableDomain: cleanHost,
      tld: '',
      sld: cleanHost,
      subdomains: [],
    };
  }

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(lastTwo)) {
    const sld = labels[labels.length - 3];
    const registrableDomain = `${sld}.${lastTwo}`;
    const subdomains = labels.slice(0, labels.length - 3);
    return {
      registrableDomain,
      tld: labels[labels.length - 1],
      sld,
      subdomains,
    };
  }

  const sld = labels[labels.length - 2];
  const tld = labels[labels.length - 1];
  const registrableDomain = `${sld}.${tld}`;
  const subdomains = labels.slice(0, labels.length - 2);
  return { registrableDomain, tld, sld, subdomains };
}

function findOfficialBrand(registrableDomain: string): string | null {
  if (!OFFICIAL_DOMAINS.has(registrableDomain)) {
    return null;
  }
  for (const brand of BRANDS) {
    if (brand.officialDomains.includes(registrableDomain)) {
      return brand.id;
    }
  }
  return null;
}

function collectHostCandidateTokens(sld: string, subdomains: readonly string[]): string[] {
  const tokens = new Set<string>();
  const addLabel = (rawLabel: string) => {
    const label = rawLabel.toLowerCase();
    if (!label) return;
    // Strip xn-- punycode prefix so e.g. xn--amazn-support-example yields amazn
    const stripped = label.startsWith('xn--') ? label.slice(4) : label;
    if (stripped && !GENERIC_LABELS.has(stripped)) {
      tokens.add(stripped);
    }
    for (const seg of stripped.split('-')) {
      if (seg.length >= 3 && !GENERIC_LABELS.has(seg)) {
        tokens.add(seg);
      }
    }
  };

  addLabel(sld);
  for (const sub of subdomains) {
    addLabel(sub);
  }
  return Array.from(tokens);
}

/**
 * Evaluates a single extracted URL purely structurally (no network fetches).
 */
export function analyzeSingleUrl(
  rawUrl: string,
  start = 0,
  end = rawUrl.length,
): ParsedUrlForensics {
  const normalizedUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;

  // Inspect authority before WHATWG URL parsing to reliably catch @ tricks and raw punycode.
  const schemeIdx = normalizedUrl.indexOf('://');
  const afterScheme = schemeIdx >= 0 ? normalizedUrl.slice(schemeIdx + 3) : normalizedUrl;
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority =
    authorityEnd >= 0 ? afterScheme.slice(0, authorityEnd) : afterScheme;

  let host = '';
  let pathname = '';
  let hasAtTrick = rawAuthority.includes('@');

  try {
    const parsed = new URL(normalizedUrl);
    host = parsed.hostname.toLowerCase();
    pathname = parsed.pathname.toLowerCase();
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      hasAtTrick = true;
    }
  } catch {
    // Fallback structural host extraction if URL constructor rejects malformed input.
    const hostPort = hasAtTrick
      ? rawAuthority.slice(rawAuthority.lastIndexOf('@') + 1)
      : rawAuthority;
    host = hostPort.replace(/:\d+$/, '').toLowerCase();
  }

  const isIpAddress = isIpHost(host);
  const isPunycode =
    host.split('.').some((label) => label.startsWith('xn--')) ||
    rawAuthority.toLowerCase().includes('xn--');

  const { registrableDomain, tld, sld, subdomains } = extractRegistrableParts(host);
  const subdomainCount = isIpAddress ? 0 : subdomains.length;
  const hasExcessiveSubdomains = subdomainCount >= 3;
  const isShortener =
    SHORTENER_DOMAINS.has(registrableDomain) || SHORTENER_DOMAINS.has(host);
  const hasDangerousTld = !isIpAddress && DANGEROUS_TLDS.has(tld);

  const officialBrandId =
    !hasAtTrick && !isIpAddress ? findOfficialBrand(registrableDomain) : null;
  const isOfficialBrandDomain = officialBrandId !== null;

  let minBrandDistance = DEFAULT_MAX_BRAND_DISTANCE;
  let closestBrandId: string | null = null;
  let isBrandImpersonation = false;

  if (isOfficialBrandDomain) {
    minBrandDistance = 0;
    closestBrandId = officialBrandId;
    isBrandImpersonation = false;
  } else {
    const candidates = isIpAddress
      ? []
      : collectHostCandidateTokens(sld, subdomains);

    for (const brand of BRANDS) {
      for (const brandToken of brand.brandTokens) {
        for (const cand of candidates) {
          const dist = levenshteinDistance(cand, brandToken);
          if (dist < minBrandDistance) {
            minBrandDistance = dist;
            closestBrandId = brand.id;
          }

          const isCloseMatch =
            brandToken.length >= 5
              ? dist <= 2 || cand.includes(brandToken)
              : dist === 0 || (dist === 1 && cand.length >= 3 && cand.length <= 5);

          if (isCloseMatch) {
            isBrandImpersonation = true;
          }
        }
      }
    }

    // For direct IP URLs or @-trick URLs, also check path/username for brand spoofing (e.g., http://198.51.100.42/fedex-customs-pay)
    if (isIpAddress || hasAtTrick) {
      const decoyContext = `${hasAtTrick ? rawAuthority.slice(0, rawAuthority.lastIndexOf('@')).toLowerCase() : ''} ${pathname}`;
      const decoyTokens = decoyContext
        .split(/[^a-z0-9]+/)
        .filter((t) => t.length >= 3 && !GENERIC_LABELS.has(t));

      for (const brand of BRANDS) {
        for (const brandToken of brand.brandTokens) {
          for (const dt of decoyTokens) {
            const dist = levenshteinDistance(dt, brandToken);
            if (dist < minBrandDistance) {
              minBrandDistance = dist;
              closestBrandId = brand.id;
            }
            if (
              (brandToken.length >= 5 && dist <= 1) ||
              (brandToken.length <= 4 && dist === 0)
            ) {
              isBrandImpersonation = true;
            }
          }
        }
      }
    }
  }

  const reasons: string[] = [];
  let riskScore = 0;

  if (!isOfficialBrandDomain) {
    if (hasAtTrick) {
      riskScore += 0.45;
      reasons.push(`'@' authority trick hides real host '${host}'`);
    }
    if (isIpAddress) {
      riskScore += 0.45;
      reasons.push(`Direct IP address host '${host}'`);
    }
    if (isPunycode) {
      riskScore += 0.35;
      reasons.push('Punycode (xn--) internationalized domain detected');
    }
    if (isBrandImpersonation) {
      riskScore += 0.4;
      reasons.push(
        `Possible brand impersonation (closest: ${closestBrandId ?? 'unknown'}, distance=${minBrandDistance})`,
      );
    }
    if (isShortener) {
      riskScore += 0.3;
      reasons.push(`URL shortener hides final destination (${registrableDomain})`);
    }
    if (hasDangerousTld) {
      riskScore += 0.25;
      reasons.push(`High-abuse TLD '.${tld}'`);
    }
    if (hasExcessiveSubdomains) {
      riskScore += 0.25;
      reasons.push(`Excessive subdomain depth (${subdomainCount})`);
    }
  }

  riskScore = Math.min(1, Math.max(0, Number(riskScore.toFixed(4))));

  return {
    raw: rawUrl,
    start,
    end,
    normalizedUrl,
    host,
    registrableDomain,
    tld,
    hasAtTrick,
    isIpAddress,
    isPunycode,
    subdomainCount,
    hasExcessiveSubdomains,
    isShortener,
    hasDangerousTld,
    isOfficialBrandDomain,
    officialBrandId,
    minBrandDistance,
    closestBrandId,
    isBrandImpersonation,
    riskScore,
    reasons,
  };
}

/**
 * Extracts and structurally evaluates all URLs from normalized text.
 * Never performs any network fetch or URL expansion.
 */
export function analyzeUrls(text: string): UrlAnalysisResult {
  const urls: ParsedUrlForensics[] = [];
  const spans: HighlightSpan[] = [];

  URL_EXTRACT_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = URL_EXTRACT_RE.exec(text)) !== null) {
    const rawMatched = match[0];
    const trimmed = rawMatched.replace(TRAILING_PUNCT_RE, '');
    if (!trimmed) continue;

    const start = match.index;
    const end = start + trimmed.length;
    const parsed = analyzeSingleUrl(trimmed, start, end);
    urls.push(parsed);

    if (parsed.riskScore > 0) {
      spans.push({
        start,
        end,
        text: trimmed,
        category: 'url_suspicious',
        reason: parsed.reasons.join('; '),
      });
    }
  }

  const urlCount = urls.length;
  const shortenerCount = urls.filter((u) => u.isShortener).length;
  const shortenerRatio = urlCount > 0 ? shortenerCount / urlCount : 0;
  const hasIpUrl = urls.some((u) => u.isIpAddress);
  const hasPunycodeUrl = urls.some((u) => u.isPunycode);
  const hasAtTrickUrl = urls.some((u) => u.hasAtTrick);
  const hasExcessiveSubdomainUrl = urls.some((u) => u.hasExcessiveSubdomains);
  const hasDangerousTldUrl = urls.some((u) => u.hasDangerousTld);
  const hasBrandImpersonation = urls.some((u) => u.isBrandImpersonation);
  const hasOfficialBrandUrl = urls.some((u) => u.isOfficialBrandDomain);
  const maxSubdomainCount = urls.reduce(
    (max, u) => Math.max(max, u.subdomainCount),
    0,
  );

  // Minimum brand distance among NON-official URLs so legitimate official URLs don't look like distance-0 typosquats.
  const nonOfficialUrls = urls.filter((u) => !u.isOfficialBrandDomain);
  const minBrandDistance =
    nonOfficialUrls.length > 0
      ? nonOfficialUrls.reduce(
          (min, u) => Math.min(min, u.minBrandDistance),
          DEFAULT_MAX_BRAND_DISTANCE,
        )
      : DEFAULT_MAX_BRAND_DISTANCE;

  const maxUrlRisk = urls.reduce((max, u) => Math.max(max, u.riskScore), 0);

  return {
    urls,
    urlCount,
    shortenerCount,
    shortenerRatio,
    hasIpUrl,
    hasPunycodeUrl,
    hasAtTrickUrl,
    hasExcessiveSubdomainUrl,
    hasDangerousTldUrl,
    hasBrandImpersonation,
    hasOfficialBrandUrl,
    maxSubdomainCount,
    minBrandDistance,
    maxUrlRisk,
    spans,
  };
}
