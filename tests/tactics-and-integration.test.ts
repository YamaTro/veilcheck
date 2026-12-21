import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { extractFeatures } from '../src/core/features';
import { buildImageScanOutcome } from '../src/core/ocr';
import {
  calibrateOnnxProbability,
  computeRiskScore,
  predictL2AFromWeights,
  type L2ABootstrapModel,
  type L2AWeightsModel,
} from '../src/core/scoring';
import { WALKING_SKELETON_PRESETS } from '../src/data/presets';
import { extractPositiveProbabilityFromOnnxOutputs } from '../src/ml/l2a';
import {
  calibrateCosineToTacticScore,
  computeTacticScoresFromEmbeddings,
  cosineSimilarity,
  splitTextIntoSegments,
  TACTIC_DIMENSIONS,
  type AnchorEmbeddingMap,
} from '../src/ml/tactics';

const MODELS_DIR = path.resolve(process.cwd(), 'public/models');
const WEIGHTS_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_weights.json'), 'utf8'),
) as L2AWeightsModel;
const BOOTSTRAP_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_bootstrap.json'), 'utf8'),
) as L2ABootstrapModel;

describe('Layer 2B psychological tactics, ONNX/TS integration, and OCR fallbacks', () => {
  it('computes accurate cosine similarities and calibrated tactic scores', () => {
    expect(cosineSimilarity([1, 0, 0], [1, 0, 0])).toBeCloseTo(1, 6);
    expect(cosineSimilarity([1, 0, 0], [0, 1, 0])).toBeCloseTo(0, 6);
    expect(cosineSimilarity([1, 0, 0], [-1, 0, 0])).toBeCloseTo(-1, 6);
    expect(cosineSimilarity([0, 0, 0], [1, 2, 3])).toBe(0);

    expect(calibrateCosineToTacticScore(0.1)).toBe(0);
    expect(calibrateCosineToTacticScore(0.8)).toBe(1);
    expect(calibrateCosineToTacticScore(0.41)).toBeGreaterThan(0.4);
    expect(calibrateCosineToTacticScore(0.41)).toBeLessThan(0.6);

    const anchors: AnchorEmbeddingMap = {
      urgency: [new Float32Array([1, 0, 0, 0, 0])],
      isolation: [new Float32Array([0, 1, 0, 0, 0])],
      authority: [new Float32Array([0, 0, 1, 0, 0])],
      excessiveReward: [new Float32Array([0, 0, 0, 1, 0])],
      personalInfo: [new Float32Array([0, 0, 0, 0, 1])],
    };

    const segs = [
      new Float32Array([0.9, 0.1, 0, 0, 0]),
      new Float32Array([0, 0, 0, 0, 0.95]),
    ];
    const scores = computeTacticScoresFromEmbeddings(segs, anchors);
    expect(scores.urgency).toBe(1);
    expect(scores.personalInfo).toBe(1);
    expect(scores.authority).toBe(0);
    expect(scores.excessiveReward).toBe(0);
    expect(TACTIC_DIMENSIONS).toHaveLength(5);
  });

  it('splits messages into bounded segments and handles empty input safely', () => {
    expect(splitTextIntoSegments('   ')).toEqual([]);
    const segs = splitTextIntoSegments(
      'First urgent warning sentence here. Second isolation sentence moving to Telegram. Third sentence demanding PIN.',
      4,
    );
    expect(segs.length).toBeGreaterThanOrEqual(2);
    expect(segs.length).toBeLessThanOrEqual(4);
  });

  it('extracts positive class probability from ONNX outputs and matches pure-TS calibration', () => {
    const prob = extractPositiveProbabilityFromOnnxOutputs({
      label: { data: [1n] },
      probabilities: { data: new Float32Array([0.12, 0.88]) },
    });
    expect(prob).toBeCloseTo(0.88, 5);

    const features = extractFeatures({ text: WALKING_SKELETON_PRESETS[0].text });
    const tsPred = predictL2AFromWeights(features.vector, WEIGHTS_MODEL);
    // Raw uncalibrated sklearn probability is sigmoid(tsPred.rawLogit)
    const rawProb = 1 / (1 + Math.exp(-tsPred.rawLogit));
    const onnxCal = calibrateOnnxProbability(rawProb, WEIGHTS_MODEL);

    expect(onnxCal.inferenceMode).toBe('onnx');
    expect(onnxCal.calibratedLogit).toBeCloseTo(tsPred.calibratedLogit, 4);
    expect(onnxCal.probability).toBeCloseTo(tsPred.probability, 4);
  });

  it('gracefully falls back with logit_L2B = 0 when Layer 2B is unloaded and updates when loaded', () => {
    const features = extractFeatures({
      text: 'Your access window closes tonight unless you confirm your profile via our private desk.',
    });

    const fallbackRes = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    expect(fallbackRes.l2bLoaded).toBe(false);
    expect(fallbackRes.breakdown.logitL2B).toBe(0);
    expect(fallbackRes.uncertainty.l2bPenalty).toBe(4.0);

    const loadedRes = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: {
        urgency: 0.88,
        isolation: 0.82,
        authority: 0.65,
        excessiveReward: 0.25,
        personalInfo: 0.78,
      },
    });
    expect(loadedRes.l2bLoaded).toBe(true);
    expect(loadedRes.breakdown.logitL2B).toBeGreaterThan(0);
    expect(loadedRes.uncertainty.l2bPenalty).toBe(0);
    expect(loadedRes.score).toBeGreaterThan(fallbackRes.score);
  });

  it('classifies Walking Skeleton text presets accurately even in L1+L2A Fast Forensic mode', () => {
    const textPresets = WALKING_SKELETON_PRESETS.filter((p) => p.kind === 'text');
    expect(textPresets.length).toBeGreaterThanOrEqual(2);

    for (const preset of textPresets) {
      const features = extractFeatures({ text: preset.text });
      const res = computeRiskScore({
        features,
        model: WEIGHTS_MODEL,
        bootstrap: BOOTSTRAP_MODEL,
        tactics: null,
      });
      if (preset.expectedRisk === 'high') {
        expect(res.score, preset.id).toBeGreaterThanOrEqual(70);
        expect(res.riskLevel, preset.id).toBe('high');
      } else {
        expect(res.score, preset.id).toBeLessThan(40);
        expect(res.riskLevel, preset.id).toBe('low');
      }
    }
  });

  it('distinguishes empty image results from OCR failures with or without a QR payload', () => {
    const qrOnly = buildImageScanOutcome(
      'http://198.51.100.42/verify',
      { text: '', confidence: 0, succeeded: false },
      2.1,
      120.5,
    );
    expect(qrOnly.hasContent).toBe(true);
    expect(qrOnly.notice).toBe('No readable text detected via OCR; analyzed QR payload only.');

    const empty = buildImageScanOutcome(
      null,
      { text: '   ', confidence: 0, succeeded: false },
      1.8,
      95.0,
    );
    expect(empty.hasContent).toBe(false);
    expect(empty.notice).toBe('No QR code or readable text found in image.');

    const failedOcr = { text: '', confidence: 0, succeeded: false, errorMessage: 'OCR worker failed' };
    const failedImage = buildImageScanOutcome(null, failedOcr, 2.0, 5.0);
    const failedWithQr = buildImageScanOutcome('https://example.invalid', failedOcr, 2.0, 5.0);
    expect(failedImage.hasContent).toBe(false);
    expect(failedImage.notice).toBe('Local OCR failed. No QR code was found in the image.');
    expect(failedWithQr.hasContent).toBe(true);
    expect(failedWithQr.notice).toBe('Local OCR failed. The QR payload is still available for analysis.');

    const both = buildImageScanOutcome(
      'http://198.51.100.42/verify',
      { text: 'DELIVERY NOTICE', confidence: 84, succeeded: true },
      2.0,
      110.0,
    );
    expect(both.hasContent).toBe(true);
    expect(both.notice).toBeNull();
  });
});
