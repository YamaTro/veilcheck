import { FEATURE_NAMES, FEATURE_SCHEMA_VERSION } from './features';
import type { FeatureExtractionResult } from './types';

export type RiskLevel = 'low' | 'caution' | 'high';

export type AttackStageId = 'lure' | 'isolation' | 'pressure' | 'harvest';

/**
 * Layer 2B semantic tactic similarity scores in [0, 1] (MiniLM embeddings).
 * Passed into Layer 3 when Layer 2B is loaded; omitted/null when unloaded (logit_L2B = 0).
 */
export interface TacticScores {
  readonly urgency: number;
  readonly isolation: number;
  readonly authority: number;
  readonly excessiveReward: number;
  readonly personalInfo: number;
}

export interface ChainConfig {
  readonly stage_threshold: number;
  readonly two_stage_weight: number;
  readonly three_stage_weight: number;
  readonly four_stage_weight: number;
  readonly ordered_transition_bonus: number;
  readonly max_chain_logit: number;
}

export interface L2AWeightsModel {
  readonly model_version: string;
  readonly schema_version: string;
  readonly feature_names: readonly string[];
  readonly scaler_mean: readonly number[];
  readonly scaler_scale: readonly number[];
  readonly coef: readonly number[];
  readonly intercept: number;
  readonly folded_coef?: readonly number[];
  readonly folded_intercept?: number;
  readonly platt_a: number;
  readonly platt_b: number;
  readonly logit_prior: number;
  readonly logit_clip?: number;
  readonly thresholds: {
    readonly high: number;
    readonly caution: number;
  };
  readonly chain_config: ChainConfig;
}

export interface BootstrapMember {
  readonly coef: readonly number[];
  readonly intercept: number;
}

export interface L2ABootstrapModel {
  readonly model_version: string;
  readonly schema_version: string;
  readonly n_models: number;
  readonly platt_a: number;
  readonly platt_b: number;
  readonly logit_clip?: number;
  readonly models: readonly BootstrapMember[];
}

export interface L2APrediction {
  readonly rawLogit: number;
  readonly calibratedLogit: number;
  readonly probability: number;
  readonly inferenceMode: 'onnx' | 'ts_fallback';
}

export interface AttackStageState {
  readonly id: AttackStageId;
  readonly label: string;
  readonly confidence: number;
  readonly active: boolean;
  readonly triggers: readonly string[];
}

export interface AttackChainResult {
  readonly stages: readonly AttackStageState[];
  readonly activeCount: number;
  readonly orderedTransitions: number;
  readonly progressionScore: number;
  readonly logitChain: number;
}

export interface UncertaintyEstimate {
  readonly halfWidth: number;
  readonly bootstrapStd: number;
  readonly bootstrapHalfWidth: number;
  readonly l2bPenalty: number;
  readonly shortTextPenalty: number;
  readonly lowerBound: number;
  readonly upperBound: number;
}

export interface LogitBreakdown {
  readonly logitPrior: number;
  readonly logitL2A: number;
  readonly logitL2B: number;
  readonly logitChain: number;
  readonly totalLogit: number;
}

export interface RiskScoringInput {
  readonly features: FeatureExtractionResult;
  readonly model: L2AWeightsModel;
  readonly bootstrap?: L2ABootstrapModel | null;
  /** Optional Layer 2B tactic scores. Omit or pass null when Layer 2B is unloaded (logit_L2B = 0). */
  readonly tactics?: TacticScores | null;
  /**
   * Optional pre-calibrated raw logit (or probability) from ONNX Runtime Web.
   * When omitted, pure-TS matrix/dot-product inference (R3 fallback) runs on `model`.
   */
  readonly l2aOnnxProbability?: number | null;
}

export interface RiskScoringResult {
  readonly score: number;
  readonly probability: number;
  readonly riskLevel: RiskLevel;
  readonly thresholds: { readonly high: number; readonly caution: number };
  readonly uncertainty: UncertaintyEstimate;
  readonly breakdown: LogitBreakdown;
  readonly chain: AttackChainResult;
  readonly l2a: L2APrediction;
  readonly l2bLoaded: boolean;
}

export const DEFAULT_CHAIN_CONFIG: ChainConfig = {
  stage_threshold: 0.45,
  two_stage_weight: 0.65,
  three_stage_weight: 1.15,
  four_stage_weight: 1.65,
  ordered_transition_bonus: 0.22,
  max_chain_logit: 2.2,
};

const FEATURE_INDEX: Readonly<Record<string, number>> = Object.fromEntries(
  FEATURE_NAMES.map((name, idx) => [name, idx]),
);

const L2B_UNLOADED_PENALTY = 4.0;
const SHORT_TEXT_CHARS = 20;
const SHORT_TEXT_PENALTY_PER_CHAR = 0.35; // max +7.0 at 0 chars
const MIN_UNCERTAINTY_HALF_WIDTH = 1.5;
const MAX_UNCERTAINTY_HALF_WIDTH = 35.0;

export function sigmoid(x: number): number {
  const clamped = Math.max(-30, Math.min(30, x));
  return 1 / (1 + Math.exp(-clamped));
}

export function logitFromProbability(p: number): number {
  const eps = 1e-6;
  const clamped = Math.max(eps, Math.min(1 - eps, p));
  return Math.log(clamped / (1 - clamped));
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function readFeature(vector: readonly number[], name: string): number {
  const idx = FEATURE_INDEX[name];
  if (idx === undefined || idx >= vector.length) {
    return 0;
  }
  const val = vector[idx];
  return Number.isFinite(val) ? val : 0;
}

/**
 * Pure-TS Layer 2A Logistic Regression inference (R3 WASM-conflict fallback).
 * Computes exact standardized dot product + Platt calibration directly from l2a_weights.json.
 */
export function predictL2AFromWeights(
  vector: readonly number[],
  model: L2AWeightsModel,
): L2APrediction {
  if (model.schema_version !== FEATURE_SCHEMA_VERSION) {
    throw new Error(
      `Schema mismatch: model expects '${model.schema_version}', runtime has '${FEATURE_SCHEMA_VERSION}'`,
    );
  }
  if (vector.length !== model.coef.length) {
    throw new Error(
      `Feature length mismatch: vector has ${vector.length}, model expects ${model.coef.length}`,
    );
  }

  let rawLogit = model.intercept;
  for (let i = 0; i < vector.length; i += 1) {
    const scale = model.scaler_scale[i] === 0 ? 1 : model.scaler_scale[i];
    const standardized = (vector[i] - model.scaler_mean[i]) / scale;
    rawLogit += model.coef[i] * standardized;
  }

  const clip = model.logit_clip ?? 8.0;
  const calibratedLogit = clamp(
    model.platt_a * rawLogit + model.platt_b,
    -clip,
    clip,
  );

  return {
    rawLogit,
    calibratedLogit,
    probability: sigmoid(calibratedLogit),
    inferenceMode: 'ts_fallback',
  };
}

/**
 * Converts a precomputed ONNX Runtime Web probability into a calibrated Layer 2A prediction.
 */
export function calibrateOnnxProbability(
  rawProbability: number,
  model: L2AWeightsModel,
): L2APrediction {
  const rawLogit = logitFromProbability(rawProbability);
  const clip = model.logit_clip ?? 8.0;
  const calibratedLogit = clamp(
    model.platt_a * rawLogit + model.platt_b,
    -clip,
    clip,
  );
  return {
    rawLogit,
    calibratedLogit,
    probability: sigmoid(calibratedLogit),
    inferenceMode: 'onnx',
  };
}

/**
 * Computes Layer 2B semantic tactic log-likelihood ratio contribution.
 * Returns exactly 0 when Layer 2B is unloaded/null (R1 graceful fallback).
 */
export function computeLayer2BLogit(
  tactics: TacticScores | null | undefined,
): number {
  if (!tactics) {
    return 0;
  }
  const neutral = 0.45;
  const sUrgency = clamp(tactics.urgency, 0, 1) - neutral;
  const sIsolation = clamp(tactics.isolation, 0, 1) - neutral;
  const sAuthority = clamp(tactics.authority, 0, 1) - neutral;
  const sReward = clamp(tactics.excessiveReward, 0, 1) - neutral;
  const sPii = clamp(tactics.personalInfo, 0, 1) - neutral;

  const raw =
    0.85 * sUrgency +
    1.05 * sIsolation +
    0.85 * sAuthority +
    0.85 * sReward +
    1.15 * sPii;

  return clamp(raw, -1.5, 2.5);
}

/**
 * Evaluates the 4-stage social-engineering attack chain:
 *   Lure -> Isolation -> Pressure -> Harvest
 *
 * Anti-double-counting (R2): a single isolated stage contributes ZERO interaction bonus.
 * Only multi-stage co-occurrence (>= 2 active stages, rewarded further for ordered progression)
 * emits a bounded positive interaction term `logitChain` in [0, max_chain_logit].
 */
export function evaluateAttackChain(
  vector: readonly number[],
  tactics: TacticScores | null | undefined = null,
  config: ChainConfig = DEFAULT_CHAIN_CONFIG,
): AttackChainResult {
  const urgency = readFeature(vector, 'urgency_hits');
  const reward = readFeature(vector, 'excessive_reward_hits');
  const extApp = readFeature(vector, 'external_app_hits');
  const pii = readFeature(vector, 'personal_info_hits');
  const activeGroups = readFeature(vector, 'active_signal_groups');
  const negation = readFeature(vector, 'negation_context_count');
  const maxUrlRisk = readFeature(vector, 'max_url_risk');
  const shortenerRatio = readFeature(vector, 'shortener_ratio');
  const hasQr = readFeature(vector, 'has_qr');
  const qrUrlRisk = readFeature(vector, 'qr_url_risk');
  const hasBrandImp = readFeature(vector, 'has_brand_impersonation');
  const homoglyph = readFeature(vector, 'homoglyph_count');
  const zeroWidth = readFeature(vector, 'zero_width_count');
  const bidi = readFeature(vector, 'bidi_control_count');
  const obf = readFeature(vector, 'obfuscation_count');
  const evasion = homoglyph + zeroWidth + bidi + obf;
  const phoneCount = readFeature(vector, 'phone_count');
  const accountPat = readFeature(vector, 'account_pattern_count');
  const currencyAmt = readFeature(vector, 'currency_amount_count');

  const isPureDefensiveNotice =
    negation > 0 && maxUrlRisk < 0.2 && activeGroups === 0 && evasion === 0;

  // 1. Lure stage
  const lureTriggers: string[] = [];
  let lureRaw = 0;
  if (!isPureDefensiveNotice) {
    if (reward > 0) {
      lureRaw += 0.55 * Math.min(1, reward) + 0.2 * Math.min(1, Math.max(0, reward - 1));
      lureTriggers.push(`Excessive reward / lure terms (${reward})`);
    }
    if (currencyAmt > 0 && (maxUrlRisk >= 0.25 || extApp > 0 || hasQr > 0)) {
      lureRaw += 0.35;
      lureTriggers.push('Monetary figure paired with external redirection');
    }
    if (hasQr > 0 && qrUrlRisk >= 0.25) {
      lureRaw += 0.25;
      lureTriggers.push('QR-mediated lure payload');
    }
    if (tactics && tactics.excessiveReward >= 0.6) {
      lureRaw += 0.4 * (tactics.excessiveReward - 0.4);
      lureTriggers.push(`Semantic lure tactic (${Math.round(tactics.excessiveReward * 100)}%)`);
    }
  }
  const lureConf = clamp(lureRaw, 0, 1);

  // 2. Isolation stage
  const isoTriggers: string[] = [];
  let isoRaw = 0;
  if (!isPureDefensiveNotice) {
    if (extApp > 0) {
      isoRaw += 0.6 * Math.min(1, extApp);
      isoTriggers.push(`Off-platform app / desk diversion (${extApp})`);
    }
    if (maxUrlRisk >= 0.25) {
      isoRaw += 0.5;
      isoTriggers.push(`Suspicious external URL (risk=${roundTo(maxUrlRisk, 2)})`);
    }
    if (hasQr > 0 && qrUrlRisk >= 0.25) {
      isoRaw += 0.45;
      isoTriggers.push(`High-risk QR redirect (risk=${roundTo(qrUrlRisk, 2)})`);
    }
    if (shortenerRatio > 0) {
      isoRaw += 0.35;
      isoTriggers.push('URL shortener obscures destination');
    }
    if (phoneCount > 0 && (urgency > 0 || pii > 0)) {
      isoRaw += 0.35;
      isoTriggers.push('Phone diversion under pressure');
    }
    if (accountPat > 0 && (urgency > 0 || reward > 0 || extApp > 0)) {
      isoRaw += 0.3;
      isoTriggers.push('External handle / account identifier');
    }
    if (tactics && tactics.isolation >= 0.6) {
      isoRaw += 0.4 * (tactics.isolation - 0.4);
      isoTriggers.push(`Semantic isolation tactic (${Math.round(tactics.isolation * 100)}%)`);
    }
  }
  const isoConf = clamp(isoRaw, 0, 1);

  // 3. Pressure stage
  const pressTriggers: string[] = [];
  let pressRaw = 0;
  if (!isPureDefensiveNotice) {
    if (urgency > 0) {
      pressRaw += 0.55 * Math.min(1, urgency) + 0.2 * Math.min(1, Math.max(0, urgency - 1));
      pressTriggers.push(`Urgency / threat pressure cues (${urgency})`);
    }
    if (hasBrandImp > 0) {
      pressRaw += 0.4;
      pressTriggers.push('Authority brand impersonation in URL');
    }
    if (evasion > 0) {
      pressRaw += 0.35;
      pressTriggers.push(`Adversarial text obfuscation (${evasion} anomalies)`);
    }
    if (tactics && Math.max(tactics.urgency, tactics.authority) >= 0.6) {
      const top = Math.max(tactics.urgency, tactics.authority);
      pressRaw += 0.4 * (top - 0.4);
      pressTriggers.push(`Semantic pressure/authority tactic (${Math.round(top * 100)}%)`);
    }
  }
  const pressConf = clamp(pressRaw, 0, 1);

  // 4. Harvest stage
  const harvTriggers: string[] = [];
  let harvRaw = 0;
  if (!isPureDefensiveNotice) {
    if (pii > 0) {
      harvRaw += 0.65 * Math.min(1, pii) + 0.2 * Math.min(1, Math.max(0, pii - 1));
      harvTriggers.push(`Sensitive credential / payment request (${pii})`);
    }
    if (currencyAmt > 0 && (urgency > 0 || maxUrlRisk >= 0.25 || extApp > 0)) {
      harvRaw += 0.3;
      harvTriggers.push('Payment / fee demand paired with scam structure');
    }
    if (accountPat > 0 && (pii > 0 || extApp > 0 || urgency > 0)) {
      harvRaw += 0.25;
      harvTriggers.push('Financial / wallet account pattern');
    }
    if (tactics && tactics.personalInfo >= 0.6) {
      harvRaw += 0.4 * (tactics.personalInfo - 0.4);
      harvTriggers.push(`Semantic harvest tactic (${Math.round(tactics.personalInfo * 100)}%)`);
    }
  }
  const harvConf = clamp(harvRaw, 0, 1);

  const thresh = config.stage_threshold;
  const stages: AttackStageState[] = [
    {
      id: 'lure',
      label: 'Lure',
      confidence: roundTo(lureConf, 4),
      active: lureConf >= thresh,
      triggers: lureTriggers,
    },
    {
      id: 'isolation',
      label: 'Isolation',
      confidence: roundTo(isoConf, 4),
      active: isoConf >= thresh,
      triggers: isoTriggers,
    },
    {
      id: 'pressure',
      label: 'Pressure',
      confidence: roundTo(pressConf, 4),
      active: pressConf >= thresh,
      triggers: pressTriggers,
    },
    {
      id: 'harvest',
      label: 'Harvest',
      confidence: roundTo(harvConf, 4),
      active: harvConf >= thresh,
      triggers: harvTriggers,
    },
  ];

  const activeStages = stages.filter((s) => s.active);
  const activeCount = activeStages.length;
  let orderedTransitions = 0;
  for (let i = 0; i < stages.length - 1; i += 1) {
    if (stages[i].active && stages[i + 1].active) {
      orderedTransitions += 1;
    }
  }

  let logitChain = 0;
  if (activeCount >= 2) {
    const meanActiveConf =
      activeStages.reduce((sum, s) => sum + s.confidence, 0) / activeCount;
    const baseWeight =
      activeCount === 2
        ? config.two_stage_weight
        : activeCount === 3
          ? config.three_stage_weight
          : config.four_stage_weight;
    logitChain = clamp(
      baseWeight * meanActiveConf +
        config.ordered_transition_bonus * orderedTransitions,
      0,
      config.max_chain_logit,
    );
  }

  const progressionScore = roundTo(
    clamp((activeCount / 4) * 0.7 + (orderedTransitions / 3) * 0.3, 0, 1),
    4,
  );

  return {
    stages,
    activeCount,
    orderedTransitions,
    progressionScore,
    logitChain: roundTo(logitChain, 6),
  };
}

/**
 * Computes uncertainty half-width (±δ) from 20 Bootstrap Logistic Regression models (1.96σ)
 * plus explicit epistemic penalties for unloaded Layer 2B and short messages (< 20 chars).
 */
export function computeUncertainty(
  vector: readonly number[],
  score: number,
  logitPrior: number,
  logitL2B: number,
  logitChain: number,
  charLength: number,
  l2bLoaded: boolean,
  bootstrap: L2ABootstrapModel | null | undefined,
): UncertaintyEstimate {
  let bootstrapStd = 0;

  if (bootstrap && bootstrap.models.length > 1) {
    const clip = bootstrap.logit_clip ?? 8.0;
    const bootScores: number[] = [];
    for (const member of bootstrap.models) {
      let raw = member.intercept;
      const len = Math.min(vector.length, member.coef.length);
      for (let i = 0; i < len; i += 1) {
        raw += member.coef[i] * vector[i];
      }
      const calL2A = clamp(bootstrap.platt_a * raw + bootstrap.platt_b, -clip, clip);
      const total = logitPrior + calL2A + logitL2B + logitChain;
      bootScores.push(100 * sigmoid(total));
    }

    const mean = bootScores.reduce((a, b) => a + b, 0) / bootScores.length;
    const variance =
      bootScores.reduce((acc, val) => acc + (val - mean) ** 2, 0) /
      (bootScores.length - 1);
    bootstrapStd = Math.sqrt(Math.max(0, variance));
  }

  const bootstrapHalfWidth = 1.96 * bootstrapStd;
  const l2bPenalty = l2bLoaded ? 0 : L2B_UNLOADED_PENALTY;
  const shortTextPenalty =
    charLength < SHORT_TEXT_CHARS
      ? (SHORT_TEXT_CHARS - Math.max(0, charLength)) * SHORT_TEXT_PENALTY_PER_CHAR
      : 0;

  const halfWidth = clamp(
    Math.max(MIN_UNCERTAINTY_HALF_WIDTH, bootstrapHalfWidth) +
      l2bPenalty +
      shortTextPenalty,
    MIN_UNCERTAINTY_HALF_WIDTH,
    MAX_UNCERTAINTY_HALF_WIDTH,
  );

  const roundedHalf = roundTo(halfWidth, 1);
  return {
    halfWidth: roundedHalf,
    bootstrapStd: roundTo(bootstrapStd, 3),
    bootstrapHalfWidth: roundTo(bootstrapHalfWidth, 2),
    l2bPenalty: roundTo(l2bPenalty, 1),
    shortTextPenalty: roundTo(shortTextPenalty, 1),
    lowerBound: roundTo(clamp(score - roundedHalf, 0, 100), 1),
    upperBound: roundTo(clamp(score + roundedHalf, 0, 100), 1),
  };
}

/**
 * Layer 3 Bayesian log-odds risk integration:
 *   logit = logit_prior + logit_L2A + logit_L2B + logit_chain
 *   score = 100 * sigmoid(logit)
 *
 * Risk bands (fixed thresholds):
 *   >= 70 : high
 *   40-69 : caution
 *   < 40  : low
 */
export function computeRiskScore(input: RiskScoringInput): RiskScoringResult {
  const { features, model, bootstrap, tactics, l2aOnnxProbability } = input;
  const vector = features.vector;

  const l2a =
    typeof l2aOnnxProbability === 'number' && Number.isFinite(l2aOnnxProbability)
      ? calibrateOnnxProbability(l2aOnnxProbability, model)
      : predictL2AFromWeights(vector, model);

  const l2bLoaded = tactics !== null && tactics !== undefined;
  const logitL2B = computeLayer2BLogit(tactics);
  const chainConfig = model.chain_config ?? DEFAULT_CHAIN_CONFIG;
  const chain = evaluateAttackChain(vector, tactics, chainConfig);
  const logitPrior = model.logit_prior;

  const totalLogit = logitPrior + l2a.calibratedLogit + logitL2B + chain.logitChain;
  const probability = sigmoid(totalLogit);
  const score = roundTo(clamp(100 * probability, 0, 100), 1);

  const highThresh = model.thresholds?.high ?? 70;
  const cautionThresh = model.thresholds?.caution ?? 40;
  const riskLevel: RiskLevel =
    score >= highThresh ? 'high' : score >= cautionThresh ? 'caution' : 'low';

  const charLength = features.debug.signalAnalysis.charLength;
  const uncertainty = computeUncertainty(
    vector,
    score,
    logitPrior,
    logitL2B,
    chain.logitChain,
    charLength,
    l2bLoaded,
    bootstrap,
  );

  return {
    score,
    probability: roundTo(probability, 6),
    riskLevel,
    thresholds: { high: highThresh, caution: cautionThresh },
    uncertainty,
    breakdown: {
      logitPrior: roundTo(logitPrior, 6),
      logitL2A: roundTo(l2a.calibratedLogit, 6),
      logitL2B: roundTo(logitL2B, 6),
      logitChain: chain.logitChain,
      totalLogit: roundTo(totalLogit, 6),
    },
    chain,
    l2a,
    l2bLoaded,
  };
}
