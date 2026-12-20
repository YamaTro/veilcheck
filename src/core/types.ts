import type { SignalCategory } from '../data/keywords';

export type AnomalyKind =
  | 'homoglyph'
  | 'zero_width'
  | 'bidi_control'
  | 'leetspeak'
  | 'masked_split';

export interface UnicodeAnomaly {
  readonly kind: AnomalyKind;
  readonly start: number;
  readonly end: number;
  readonly original: string;
  readonly replacement: string;
  readonly codePoint?: string;
  readonly reason: string;
}

export type HighlightCategory =
  | SignalCategory
  | 'homoglyph'
  | 'zero_width'
  | 'bidi_control'
  | 'obfuscation'
  | 'url_suspicious'
  | 'contact_pattern';

export interface HighlightSpan {
  readonly start: number;
  readonly end: number;
  readonly text: string;
  readonly category: HighlightCategory;
  readonly reason: string;
  readonly suppressed?: boolean;
}

export interface NormalizeResult {
  readonly rawText: string;
  /** Homoglyphs replaced, zero-width & Bidi stripped, fullwidth alphanumerics folded. URLs preserved intact. */
  readonly unicodeCleanText: string;
  /** Further de-obfuscated text (dot/symbol splits merged, leetspeak decoded) for keyword/intent matching. */
  readonly deobfuscatedText: string;
  readonly anomalies: readonly UnicodeAnomaly[];
  readonly homoglyphCount: number;
  readonly zeroWidthCount: number;
  readonly bidiControlCount: number;
  readonly obfuscationCount: number;
}

export interface ParsedUrlForensics {
  readonly raw: string;
  readonly start: number;
  readonly end: number;
  readonly normalizedUrl: string;
  readonly host: string;
  readonly registrableDomain: string;
  readonly tld: string;
  readonly hasAtTrick: boolean;
  readonly isIpAddress: boolean;
  readonly isPunycode: boolean;
  readonly subdomainCount: number;
  readonly hasExcessiveSubdomains: boolean;
  readonly isShortener: boolean;
  readonly hasDangerousTld: boolean;
  readonly isOfficialBrandDomain: boolean;
  readonly officialBrandId: string | null;
  /** Minimum Levenshtein distance to any monitored brand token (0 if exact official domain or brand-impersonating host). */
  readonly minBrandDistance: number;
  readonly closestBrandId: string | null;
  readonly isBrandImpersonation: boolean;
  /** Composite deterministic URL risk score in [0, 1]. */
  readonly riskScore: number;
  readonly reasons: readonly string[];
}

export interface UrlAnalysisResult {
  readonly urls: readonly ParsedUrlForensics[];
  readonly urlCount: number;
  readonly shortenerCount: number;
  readonly shortenerRatio: number;
  readonly hasIpUrl: boolean;
  readonly hasPunycodeUrl: boolean;
  readonly hasAtTrickUrl: boolean;
  readonly hasExcessiveSubdomainUrl: boolean;
  readonly hasDangerousTldUrl: boolean;
  readonly hasBrandImpersonation: boolean;
  readonly hasOfficialBrandUrl: boolean;
  readonly maxSubdomainCount: number;
  /** Minimum Levenshtein distance to monitored brands across non-official URLs (capped at 10 when none). */
  readonly minBrandDistance: number;
  readonly maxUrlRisk: number;
  readonly spans: readonly HighlightSpan[];
}

export interface SignalHit {
  readonly category: SignalCategory;
  readonly term: string;
  readonly start: number;
  readonly end: number;
  readonly suppressed: boolean;
  readonly reason: string;
}

export interface SignalAnalysisResult {
  readonly hits: readonly SignalHit[];
  readonly counts: Readonly<Record<SignalCategory, number>>;
  readonly suppressedCounts: Readonly<Record<SignalCategory, number>>;
  readonly negationContextCount: number;
  readonly charLength: number;
  readonly wordCount: number;
  readonly urlDensity: number;
  readonly symbolDensity: number;
  readonly uppercaseRatio: number;
  readonly digitRatio: number;
  readonly phoneCount: number;
  readonly accountPatternCount: number;
  readonly currencyAmountCount: number;
  readonly spans: readonly HighlightSpan[];
}

export interface RgbaImageData {
  readonly data: Uint8ClampedArray;
  readonly width: number;
  readonly height: number;
}

export interface QrAnalysisResult {
  readonly hasQr: boolean;
  readonly payload: string | null;
  readonly urlAnalysis: UrlAnalysisResult | null;
  readonly qrUrlRisk: number;
}

/**
 * Interface stub for Session 3 browser OCR integration (Tesseract.js, English only).
 */
export interface OcrResult {
  readonly text: string;
  readonly confidence: number;
  readonly succeeded: boolean;
  readonly errorMessage?: string;
}

export interface FeatureExtractionInput {
  readonly text: string;
  readonly qrPayload?: string | null;
  readonly ocrText?: string | null;
}

export interface ForensicDetail {
  readonly normalization: NormalizeResult;
  readonly urlAnalysis: UrlAnalysisResult;
  readonly signalAnalysis: SignalAnalysisResult;
  readonly qrAnalysis: QrAnalysisResult;
  readonly combinedText: string;
}

export interface FeatureExtractionResult {
  readonly schemaVersion: string;
  readonly featureNames: readonly string[];
  readonly vector: readonly number[];
  readonly spans: readonly HighlightSpan[];
  readonly debug: ForensicDetail;
}
