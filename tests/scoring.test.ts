import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { extractFeatures } from '../src/core/features';
import {
  computeLayer2BLogit,
  computeRiskScore,
  evaluateAttackChain,
  predictL2AFromWeights,
  sigmoid,
  type L2ABootstrapModel,
  type L2AWeightsModel,
  type TacticScores,
} from '../src/core/scoring';

const MODELS_DIR = path.resolve(process.cwd(), 'public/models');
const WEIGHTS_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_weights.json'), 'utf8'),
) as L2AWeightsModel;
const BOOTSTRAP_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_bootstrap.json'), 'utf8'),
) as L2ABootstrapModel;

describe('Layer 3 scoring, attack chain, bootstrap uncertainty, and R3 pure-TS fallback', () => {
  it('classifies high-risk scams (>=70), borderline caution (40-69), and benign hard negatives (<40)', () => {
    // High-risk phishing SMS (Preset 1 style)
    const highFeatures = extractFeatures({
      text: '[PayPal Security Alert] Unusual login detected. Your account will be permanently suspended within 12 hours unless you verify your identity and confirm your card PIN immediately: https://paypa1-alert.example/verify-account',
    });
    const highRes = computeRiskScore({
      features: highFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    expect(highRes.score).toBeGreaterThanOrEqual(70);
    expect(highRes.riskLevel).toBe('high');

    // Benign Hard Negative (Preset 5 style: legitimate delivery + negation context)
    const lowFeatures = extractFeatures({
      text: 'Hi Alex, your order #114-5550199 from Amazon has shipped and is scheduled to arrive tomorrow between 2:00 PM and 5:00 PM. Sign in at https://www.amazon.com/orders. For your security, we will never ask for your password or PIN via SMS.',
    });
    const lowRes = computeRiskScore({
      features: lowFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    expect(lowRes.score).toBeLessThan(40);
    expect(lowRes.riskLevel).toBe('low');

    // Caution band (40-69): calibrate ONNX prob right around threshold midpoint (logit ~ 0.1)
    const neutralFeatures = extractFeatures({
      text: 'Please review your account status update when convenient today.',
    });
    const neutralChain = evaluateAttackChain(neutralFeatures.vector, null, WEIGHTS_MODEL.chain_config);
    expect(neutralChain.logitChain).toBe(0);
    // Choose a raw ONNX probability whose calibrated logit + prior lands near score ~ 55
    const targetTotalLogit = 0.2;
    const neededCalL2A = targetTotalLogit - WEIGHTS_MODEL.logit_prior;
    const neededRawLogit = (neededCalL2A - WEIGHTS_MODEL.platt_b) / WEIGHTS_MODEL.platt_a;
    const cautionRes = computeRiskScore({
      features: neutralFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
      l2aOnnxProbability: sigmoid(neededRawLogit),
    });
    expect(cautionRes.score).toBeGreaterThanOrEqual(40);
    expect(cautionRes.score).toBeLessThan(70);
    expect(cautionRes.riskLevel).toBe('caution');
  });

  it('enforces exact additive Bayesian log-odds formula: logit = prior + L2A + L2B + chain', () => {
    const features = extractFeatures({
      text: 'URGENT: Account suspended! Move to Telegram (@fast_desk_example) and upload your government ID immediately.',
    });
    const tactics: TacticScores = {
      urgency: 0.85,
      isolation: 0.9,
      authority: 0.65,
      excessiveReward: 0.3,
      personalInfo: 0.88,
    };

    const res = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics,
    });

    const expectedTotal =
      res.breakdown.logitPrior +
      res.breakdown.logitL2A +
      res.breakdown.logitL2B +
      res.breakdown.logitChain;
    expect(res.breakdown.totalLogit).toBeCloseTo(expectedTotal, 4);
    expect(res.probability).toBeCloseTo(sigmoid(expectedTotal), 5);
    expect(res.score).toBeCloseTo(100 * sigmoid(expectedTotal), 0);
  });

  it('falls back cleanly when Layer 2B is unloaded (logit_L2B = 0) and boosts score when Layer 2B detects paraphrased tactics', () => {
    // Paraphrased scam with no explicit dictionary keywords
    const paraphraseFeatures = extractFeatures({
      text: 'Your access window closes at midnight unless you re-confirm your billing digits through our private coordinator desk.',
    });

    const unloaded = computeRiskScore({
      features: paraphraseFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    expect(unloaded.l2bLoaded).toBe(false);
    expect(unloaded.breakdown.logitL2B).toBe(0);
    expect(computeLayer2BLogit(undefined)).toBe(0);
    expect(unloaded.uncertainty.l2bPenalty).toBe(4.0);

    const highTactics: TacticScores = {
      urgency: 0.88,
      isolation: 0.82,
      authority: 0.79,
      excessiveReward: 0.45,
      personalInfo: 0.91,
    };
    const loaded = computeRiskScore({
      features: paraphraseFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: highTactics,
    });
    expect(loaded.l2bLoaded).toBe(true);
    expect(loaded.breakdown.logitL2B).toBeGreaterThan(1.0);
    expect(loaded.score).toBeGreaterThan(unloaded.score);
    expect(loaded.uncertainty.l2bPenalty).toBe(0);
  });

  it('computes bootstrap 1.96-sigma uncertainty plus unloaded-2B and short-text penalties', () => {
    expect(BOOTSTRAP_MODEL.n_models).toBe(20);
    expect(BOOTSTRAP_MODEL.models).toHaveLength(20);

    const shortFeatures = extractFeatures({ text: 'Hi there' }); // 8 chars (< 20)
    const normalFeatures = extractFeatures({
      text: 'Hi Alex, are we still meeting at the coffee shop near Portland station tomorrow afternoon?',
    });

    const shortRes = computeRiskScore({
      features: shortFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    const normalUnloaded = computeRiskScore({
      features: normalFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    const normalLoaded = computeRiskScore({
      features: normalFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: {
        urgency: 0.1,
        isolation: 0.1,
        authority: 0.1,
        excessiveReward: 0.1,
        personalInfo: 0.1,
      },
    });

    expect(shortRes.uncertainty.shortTextPenalty).toBeGreaterThan(0);
    expect(normalUnloaded.uncertainty.shortTextPenalty).toBe(0);
    expect(shortRes.uncertainty.halfWidth).toBeGreaterThan(normalUnloaded.uncertainty.halfWidth);
    expect(normalUnloaded.uncertainty.halfWidth).toBeGreaterThan(normalLoaded.uncertainty.halfWidth);
    expect(shortRes.uncertainty.lowerBound).toBeGreaterThanOrEqual(0);
    expect(shortRes.uncertainty.upperBound).toBeLessThanOrEqual(100);
  });

  it('evaluates full 4-stage attack chain (Lure->Isolation->Pressure->Harvest) and enforces zero bonus for single-stage messages', () => {
    // Full 4-stage Yami-Baito DM (JA + EN)
    const yamiFeatures = extractFeatures({
      text: '【即日高収入】スマホ作業のみ・日給8万円保証！今すぐ応募枠が埋まります。詳細は公式ではなく必ずTelegram（@fast_cash_desk_example）へ連絡してください。登録時に身分証の表裏写真と振込用の銀行口座・暗証番号が必要です。',
    });
    const fullChain = evaluateAttackChain(yamiFeatures.vector, null, WEIGHTS_MODEL.chain_config);
    expect(fullChain.activeCount).toBe(4);
    expect(fullChain.orderedTransitions).toBe(3);
    expect(fullChain.stages.every((s) => s.active)).toBe(true);
    expect(fullChain.logitChain).toBeGreaterThan(1.5);
    expect(fullChain.logitChain).toBeLessThanOrEqual(WEIGHTS_MODEL.chain_config.max_chain_logit);

    // Single-stage urgent benign reminder (R2 anti-double-counting: 1 active stage -> logitChain = 0)
    const urgentBenign = extractFeatures({
      text: 'Urgent family update: Alex flight got moved up by an hour today! Can you head to Terminal B earlier?',
    });
    const singleChain = evaluateAttackChain(urgentBenign.vector, null, WEIGHTS_MODEL.chain_config);
    expect(singleChain.activeCount).toBeLessThanOrEqual(1);
    expect(singleChain.logitChain).toBe(0);

    // Defensive security tip with negation context -> 0 stages, 0 chain bonus
    const eduNotice = extractFeatures({
      text: 'Scam awareness tip: Beware of phishing texts claiming your account will be suspended or asking you to move to Telegram. Never share your password or PIN.',
    });
    const eduChain = evaluateAttackChain(eduNotice.vector, null, WEIGHTS_MODEL.chain_config);
    expect(eduChain.activeCount).toBe(0);
    expect(eduChain.logitChain).toBe(0);
  });

  it('matches pure-TS R3 matrix/dot-product fallback with ONNX probability calibration path', () => {
    const features = extractFeatures({
      text: 'Urgent notice from \u0410m\u0430z\u043en Support: Your \u0430cc\u043eunt will be l\u200Bocked t\u200Boday. Cont@ct our T.e.l.e.g.r.a.m desk or visit https://xn--amazn-support-example.invalid/r3set to upload your I.D. card and p@ssword.',
    });

    const tsPred = predictL2AFromWeights(features.vector, WEIGHTS_MODEL);
    const tsScore = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    const onnxScore = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
      l2aOnnxProbability: sigmoid(tsPred.rawLogit),
    });

    expect(tsScore.l2a.inferenceMode).toBe('ts_fallback');
    expect(onnxScore.l2a.inferenceMode).toBe('onnx');
    expect(onnxScore.l2a.calibratedLogit).toBeCloseTo(tsScore.l2a.calibratedLogit, 4);
    expect(onnxScore.score).toBe(tsScore.score);
    expect(tsScore.score).toBeGreaterThanOrEqual(70);
  });

  it('fails closed on schema version or feature vector length mismatch', () => {
    const features = extractFeatures({ text: 'Hello world' });
    const badSchemaModel: L2AWeightsModel = {
      ...WEIGHTS_MODEL,
      schema_version: '9.9.9',
    };
    expect(() => predictL2AFromWeights(features.vector, badSchemaModel)).toThrow(/Schema mismatch/);
    expect(() => predictL2AFromWeights([0, 1, 2], WEIGHTS_MODEL)).toThrow(/Feature length mismatch/);
  });
});
