import { normalizeText } from './normalize';
import { analyzeQrPayload } from './qr';
import { analyzeSignals } from './signals';
import { analyzeUrls } from './url';
import type {
  FeatureExtractionInput,
  FeatureExtractionResult,
  HighlightCategory,
  HighlightSpan,
} from './types';

/**
 * Single-source feature schema version for Layer 1 -> Layer 2A.
 * Must NEVER include Layer 2B embedding tactic scores (R1 separation).
 */
export const FEATURE_SCHEMA_VERSION = '1.0.0';

export const FEATURE_NAMES = [
  'url_count',
  'shortener_ratio',
  'has_ip_url',
  'has_punycode_url',
  'has_at_trick_url',
  'has_excessive_subdomain_url',
  'has_dangerous_tld_url',
  'has_brand_impersonation',
  'has_official_brand_url',
  'min_brand_distance',
  'max_subdomain_count',
  'max_url_risk',
  'homoglyph_count',
  'zero_width_count',
  'bidi_control_count',
  'obfuscation_count',
  'urgency_hits',
  'excessive_reward_hits',
  'external_app_hits',
  'personal_info_hits',
  'total_signal_hits',
  'active_signal_groups',
  'suppressed_signal_hits',
  'negation_context_count',
  'char_length_log',
  'url_density',
  'symbol_density',
  'uppercase_ratio',
  'digit_ratio',
  'phone_count',
  'account_pattern_count',
  'currency_amount_count',
  'has_qr',
  'qr_url_risk',
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];

function finite(value: number): number {
  return Number.isFinite(value) ? value : 0;
}

function anomalyKindToHighlight(
  kind: 'homoglyph' | 'zero_width' | 'bidi_control' | 'leetspeak' | 'masked_split',
): HighlightCategory {
  if (kind === 'leetspeak' || kind === 'masked_split') {
    return 'obfuscation';
  }
  return kind;
}

/**
 * Single-source deterministic Layer 1 feature extractor.
 * Shared identically between browser inference and offline Python training CLI.
 */
export function extractFeatures(
  input: FeatureExtractionInput,
): FeatureExtractionResult {
  const baseText = typeof input.text === 'string' ? input.text : '';
  const ocrPart =
    typeof input.ocrText === 'string' && input.ocrText.trim().length > 0
      ? input.ocrText.trim()
      : '';
  const combinedText =
    ocrPart.length > 0
      ? baseText.length > 0
        ? `${baseText}\n${ocrPart}`
        : ocrPart
      : baseText;

  const normalization = normalizeText(combinedText);
  const qrAnalysis = analyzeQrPayload(input.qrPayload);

  // Analyze URLs in text, plus QR payload URLs if QR payload is distinct.
  const textUrlAnalysis = analyzeUrls(normalization.unicodeCleanText);
  const qrUrlAnalysis = qrAnalysis.urlAnalysis;

  const mergedUrls = [...textUrlAnalysis.urls];
  if (qrUrlAnalysis) {
    const existingRaw = new Set(mergedUrls.map((u) => u.normalizedUrl));
    for (const qUrl of qrUrlAnalysis.urls) {
      if (!existingRaw.has(qUrl.normalizedUrl)) {
        mergedUrls.push(qUrl);
      }
    }
  }

  const urlCount = mergedUrls.length;
  const shortenerCount = mergedUrls.filter((u) => u.isShortener).length;
  const shortenerRatio = urlCount > 0 ? shortenerCount / urlCount : 0;
  const hasIpUrl = mergedUrls.some((u) => u.isIpAddress);
  const hasPunycodeUrl = mergedUrls.some((u) => u.isPunycode);
  const hasAtTrickUrl = mergedUrls.some((u) => u.hasAtTrick);
  const hasExcessiveSubdomainUrl = mergedUrls.some(
    (u) => u.hasExcessiveSubdomains,
  );
  const hasDangerousTldUrl = mergedUrls.some((u) => u.hasDangerousTld);
  const hasBrandImpersonation = mergedUrls.some((u) => u.isBrandImpersonation);
  const hasOfficialBrandUrl = mergedUrls.some((u) => u.isOfficialBrandDomain);
  const maxSubdomainCount = mergedUrls.reduce(
    (max, u) => Math.max(max, u.subdomainCount),
    0,
  );
  const nonOfficialUrls = mergedUrls.filter((u) => !u.isOfficialBrandDomain);
  const minBrandDistance =
    nonOfficialUrls.length > 0
      ? nonOfficialUrls.reduce((min, u) => Math.min(min, u.minBrandDistance), 10)
      : 10;
  const maxUrlRisk = mergedUrls.reduce((max, u) => Math.max(max, u.riskScore), 0);

  const mergedUrlAnalysis = {
    ...textUrlAnalysis,
    urls: mergedUrls,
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
  };

  const signalAnalysis = analyzeSignals(
    normalization.deobfuscatedText,
    normalization.unicodeCleanText,
    textUrlAnalysis,
  );

  const urgencyHits = signalAnalysis.counts.urgency;
  const excessiveRewardHits = signalAnalysis.counts.excessive_reward;
  const externalAppHits = signalAnalysis.counts.external_app;
  const personalInfoHits = signalAnalysis.counts.personal_info;
  const totalSignalHits =
    urgencyHits + excessiveRewardHits + externalAppHits + personalInfoHits;
  const activeSignalGroups =
    (urgencyHits > 0 ? 1 : 0) +
    (excessiveRewardHits > 0 ? 1 : 0) +
    (externalAppHits > 0 ? 1 : 0) +
    (personalInfoHits > 0 ? 1 : 0);
  const suppressedSignalHits =
    signalAnalysis.suppressedCounts.urgency +
    signalAnalysis.suppressedCounts.excessive_reward +
    signalAnalysis.suppressedCounts.external_app +
    signalAnalysis.suppressedCounts.personal_info;

  const vector: number[] = [
    finite(urlCount),
    finite(shortenerRatio),
    hasIpUrl ? 1 : 0,
    hasPunycodeUrl ? 1 : 0,
    hasAtTrickUrl ? 1 : 0,
    hasExcessiveSubdomainUrl ? 1 : 0,
    hasDangerousTldUrl ? 1 : 0,
    hasBrandImpersonation ? 1 : 0,
    hasOfficialBrandUrl ? 1 : 0,
    finite(minBrandDistance),
    finite(maxSubdomainCount),
    finite(maxUrlRisk),
    finite(normalization.homoglyphCount),
    finite(normalization.zeroWidthCount),
    finite(normalization.bidiControlCount),
    finite(normalization.obfuscationCount),
    finite(urgencyHits),
    finite(excessiveRewardHits),
    finite(externalAppHits),
    finite(personalInfoHits),
    finite(totalSignalHits),
    finite(activeSignalGroups),
    finite(suppressedSignalHits),
    finite(signalAnalysis.negationContextCount),
    finite(Math.log1p(signalAnalysis.charLength)),
    finite(signalAnalysis.urlDensity),
    finite(signalAnalysis.symbolDensity),
    finite(signalAnalysis.uppercaseRatio),
    finite(signalAnalysis.digitRatio),
    finite(signalAnalysis.phoneCount),
    finite(signalAnalysis.accountPatternCount),
    finite(signalAnalysis.currencyAmountCount),
    qrAnalysis.hasQr ? 1 : 0,
    finite(qrAnalysis.qrUrlRisk),
  ];

  // Collect highlight spans for Forensic X-Ray
  const spans: HighlightSpan[] = [
    ...normalization.anomalies.map((a) => ({
      start: a.start,
      end: a.end,
      text: a.original,
      category: anomalyKindToHighlight(a.kind),
      reason: a.reason,
    })),
    ...textUrlAnalysis.spans,
    ...signalAnalysis.spans,
  ];
  spans.sort((a, b) => a.start - b.start || a.end - b.end);

  return {
    schemaVersion: FEATURE_SCHEMA_VERSION,
    featureNames: FEATURE_NAMES,
    vector,
    spans,
    debug: {
      normalization,
      urlAnalysis: mergedUrlAnalysis,
      signalAnalysis,
      qrAnalysis,
      combinedText,
    },
  };
}
