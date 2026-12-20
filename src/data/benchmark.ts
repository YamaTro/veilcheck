import rawMetrics from '../../data/metrics.json';

export interface AdversarialTypeMetric {
  readonly detected: number;
  readonly total: number;
  readonly recall: number;
}

export interface MethodMetrics {
  readonly precision: number;
  readonly recall: number;
  readonly f1: number;
  readonly benign_fpr: number;
  readonly hard_negative_fpr: number;
  readonly regular_malicious_recall: number;
  readonly adversarial_recall: number;
  readonly holdout_only_brand_recall: number;
  readonly holdout_only_brand_count: number;
  readonly confusion_matrix: {
    readonly tp: number;
    readonly fp: number;
    readonly tn: number;
    readonly fn: number;
  };
  readonly adversarial_by_type: Readonly<Record<string, AdversarialTypeMetric>>;
  readonly avg_inference_ms: number;
  readonly mean_score_malicious?: number;
  readonly mean_score_benign?: number;
  readonly onnx_vs_ts_max_score_diff?: number;
  readonly mean_uncertainty_half_width?: number;
}

export interface BenchmarkMetrics {
  readonly evaluated_at: string;
  readonly schema_version: string;
  readonly leak_assertions_passed: boolean;
  readonly dataset: {
    readonly total: number;
    readonly train: number;
    readonly holdout: number;
    readonly holdout_malicious: number;
    readonly holdout_benign: number;
    readonly holdout_hard_negatives: number;
    readonly holdout_adversarial: number;
  };
  readonly methods: {
    readonly keyword_baseline: MethodMetrics;
    readonly deterministic_only: MethodMetrics;
    readonly veilcheck_hybrid_l1_l2a_l3: MethodMetrics;
  };
  readonly gates: {
    readonly hybrid_beats_baseline_f1_by_0_15: {
      readonly target: string;
      readonly actual: number;
      readonly passed: boolean;
    };
    readonly adversarial_recall_ge_0_80: {
      readonly target: string;
      readonly actual: number;
      readonly passed: boolean;
    };
    readonly benign_fpr_le_0_05: {
      readonly target: string;
      readonly actual: number;
      readonly passed: boolean;
    };
  };
  readonly all_gates_passed: boolean;
}

export const BENCHMARK_METRICS: BenchmarkMetrics = rawMetrics as BenchmarkMetrics;

export const ADVERSARIAL_TYPE_LABELS: Readonly<Record<string, string>> = {
  homoglyph: 'Cyrillic Homoglyphs',
  zero_width_bidi: 'Zero-Width & Bidi',
  leetspeak_mask: 'Leetspeak & Masking',
  paraphrase_no_kw: 'Keyword-Free Paraphrase',
  url_evasion: 'URL @-Trick / Punycode',
  image_qr_ocr: 'Quishing QR + OCR Image',
};
