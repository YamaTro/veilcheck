import fs from 'node:fs';
import path from 'node:path';
import { PNG } from 'pngjs';
import { describe, expect, it } from 'vitest';
import { extractFeatures } from '../src/core/features';
import { analyzeQrImage } from '../src/core/qr';
import {
  computeRiskScore,
  type L2ABootstrapModel,
  type L2AWeightsModel,
} from '../src/core/scoring';
import { PRESETS } from '../src/data/presets';

const MODELS_DIR = path.resolve(process.cwd(), 'public/models');
const WEIGHTS_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_weights.json'), 'utf8'),
) as L2AWeightsModel;
const BOOTSTRAP_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_bootstrap.json'), 'utf8'),
) as L2ABootstrapModel;

describe('Curated 8 Presets (CONSULT-02 §3 specification)', () => {
  it('defines all 8 ordered presets with synthetic-only identifiers and expected bands', () => {
    expect(PRESETS).toHaveLength(8);
    expect(PRESETS.map((p) => p.number)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);

    for (const preset of PRESETS) {
      expect(preset.expectedBand[0]).toBeLessThan(preset.expectedBand[1]);
      expect(preset.expectedBand[0]).toBeGreaterThanOrEqual(0);
      expect(preset.expectedBand[1]).toBeLessThanOrEqual(100);

      // Guardrail: no real phone numbers (only 555-01xx synthetic numbers allowed)
      const phoneMatches = preset.text.match(/\+1-\d{3}-\d{3}-\d{4}/g) ?? [];
      for (const phone of phoneMatches) {
        expect(phone).toMatch(/\+1-\d{3}-555-01\d{2}/);
      }
    }
  });

  it('scores all 7 text presets into their expected risk level (High >= 70, Benign < 40)', () => {
    const textPresets = PRESETS.filter((p) => p.kind === 'text');
    expect(textPresets).toHaveLength(7);

    for (const preset of textPresets) {
      const features = extractFeatures({ text: preset.text });
      const result = computeRiskScore({
        features,
        model: WEIGHTS_MODEL,
        bootstrap: BOOTSTRAP_MODEL,
        tactics: null,
      });

      expect(result.riskLevel, `${preset.id} score=${result.score}`).toBe(
        preset.expectedRisk,
      );

      if (preset.expectedRisk === 'high') {
        expect(result.score, preset.id).toBeGreaterThanOrEqual(70);
      } else {
        expect(result.score, preset.id).toBeLessThan(40);
      }
    }
  });

  it('detects Cyrillic homoglyphs, zero-width spaces, leetspeak, and dot-splits in Preset 4', () => {
    const p4 = PRESETS.find((p) => p.id === 'adversarial-obfuscation')!;
    const features = extractFeatures({ text: p4.text });
    const norm = features.debug.normalization;

    expect(norm.homoglyphCount).toBeGreaterThanOrEqual(5);
    expect(norm.zeroWidthCount).toBeGreaterThanOrEqual(2);
    expect(norm.obfuscationCount).toBeGreaterThanOrEqual(3);
    expect(features.debug.urlAnalysis.hasPunycodeUrl).toBe(true);
    expect(norm.deobfuscatedText.toLowerCase()).toContain('telegram');
    expect(norm.deobfuscatedText.toLowerCase()).toContain('password');
  });

  it('decodes Preset 3 (quishing-parcel.png) QR payload and scores it as High Risk', () => {
    const p3 = PRESETS.find((p) => p.id === 'quishing-parcel')!;
    expect(p3.imageAsset).toBe('presets/quishing-parcel.png');

    const imgPath = path.resolve(process.cwd(), 'public', p3.imageAsset!);
    expect(fs.existsSync(imgPath)).toBe(true);

    const parsed = PNG.sync.read(fs.readFileSync(imgPath));
    const qrResult = analyzeQrImage({
      data: new Uint8ClampedArray(parsed.data),
      width: parsed.width,
      height: parsed.height,
    });

    expect(qrResult.hasQr).toBe(true);
    expect(qrResult.payload).toBe(p3.referenceQrPayload);

    const features = extractFeatures({
      text: '',
      qrPayload: qrResult.payload,
      ocrText: p3.referenceOcrText ?? '',
    });
    const result = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });

    expect(result.riskLevel).toBe('high');
    expect(result.score).toBeGreaterThanOrEqual(70);
    expect(result.chain.activeCount).toBeGreaterThanOrEqual(3);
  });
});
