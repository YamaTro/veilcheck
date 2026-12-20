import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { extractFeatures } from '../src/core/features';
import {
  computeRiskScore,
  type L2ABootstrapModel,
  type L2AWeightsModel,
} from '../src/core/scoring';
import {
  buildFamilyWarningCard,
  formatWarningCardText,
} from '../src/core/warningCard';
import { PRESETS } from '../src/data/presets';

const MODELS_DIR = path.resolve(process.cwd(), 'public/models');
const WEIGHTS_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_weights.json'), 'utf8'),
) as L2AWeightsModel;
const BOOTSTRAP_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_bootstrap.json'), 'utf8'),
) as L2ABootstrapModel;

describe('Family Warning Card generation (Layer 4)', () => {
  it('generates a plain-language High Risk card with 3 jargon-free points and safe actions', () => {
    const preset = PRESETS.find((p) => p.id === 'adversarial-obfuscation')!;
    const features = extractFeatures({ text: preset.text });
    const scoring = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });

    const card = buildFamilyWarningCard({ scoring, features });
    expect(card.riskLevel).toBe('high');
    expect(card.whyPoints).toHaveLength(3);
    expect(card.safeActions).toHaveLength(3);
    expect(card.verdictHeadline).toContain('HIGH SCAM RISK');

    // Verify zero ML jargon leaks into family-facing copy
    const combinedCopy = [
      card.verdictHeadline,
      card.verdictSubline,
      ...card.whyPoints,
      ...card.safeActions,
    ]
      .join(' ')
      .toLowerCase();
    expect(combinedCopy).not.toContain('logit');
    expect(combinedCopy).not.toContain('levenshtein');
    expect(combinedCopy).not.toContain('onnx');
    expect(combinedCopy).not.toContain('bootstrap');

    // Invisible ZWSP characters must be stripped from the shareable excerpt
    expect(card.safeExcerpt).not.toContain('\u200B');

    // Mentions hidden disguise trick for Preset 4
    expect(card.whyPoints[0].toLowerCase()).toContain('disguise');
  });

  it('generates a reassuring Low Risk card for benign Hard Negative messages', () => {
    const benign = PRESETS.find((p) => p.id === 'legit-notice')!;
    const features = extractFeatures({ text: benign.text });
    const scoring = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });

    const card = buildFamilyWarningCard({ scoring, features });
    expect(card.riskLevel).toBe('low');
    expect(card.verdictHeadline).toContain('LOW RISK');
    expect(card.whyPoints).toHaveLength(3);
    expect(card.whyPoints[0].toLowerCase()).toContain('official domain');
  });

  it('formats a clean shareable English text card with zero-trust privacy stamp', () => {
    const yami = PRESETS.find((p) => p.id === 'yami-baito-dm')!;
    const features = extractFeatures({ text: yami.text });
    const scoring = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });

    const card = buildFamilyWarningCard({ scoring, features });
    const formatted = formatWarningCardText(card);

    expect(formatted).toContain('VeilCheck Family Safety Alert [HIGH SCAM RISK]');
    expect(formatted).toContain('Why to be careful (3 key points):');
    expect(formatted).toContain('1. ');
    expect(formatted).toContain('2. ');
    expect(formatted).toContain('3. ');
    expect(formatted).toContain('What to do next:');
    expect(formatted).toContain('zero data left this device');
  });

  it('highlights malicious QR destination when QR payload is present', () => {
    const p3 = PRESETS.find((p) => p.id === 'quishing-parcel')!;
    const features = extractFeatures({
      text: '',
      qrPayload: p3.referenceQrPayload,
      ocrText: p3.referenceOcrText,
    });
    const scoring = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });

    const card = buildFamilyWarningCard({
      scoring,
      features,
      qrPayload: p3.referenceQrPayload,
    });
    expect(card.qrDetected).toBe(true);
    expect(card.whyPoints.some((p) => p.toLowerCase().includes('qr code'))).toBe(true);
  });
});
