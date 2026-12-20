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
  applyDotSplitAttack,
  applyHomoglyphAttack,
  applyLeetspeakMaskAttack,
  applyParaphraseAttack,
  applyUrlSpoofAttack,
  applyZeroWidthBidiAttack,
  evaluateStressOutcome,
  generateAdversarialVariants,
  STRESS_ATTACK_SPECS,
} from '../src/core/stressTest';
import { PRESETS } from '../src/data/presets';

const MODELS_DIR = path.resolve(process.cwd(), 'public/models');
const WEIGHTS_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_weights.json'), 'utf8'),
) as L2AWeightsModel;
const BOOTSTRAP_MODEL = JSON.parse(
  fs.readFileSync(path.join(MODELS_DIR, 'l2a_bootstrap.json'), 'utf8'),
) as L2ABootstrapModel;

describe('Adversarial Evasion Stress Test transformations (Layer 4)', () => {
  const phishingText = PRESETS[0].text;
  const yamiText = PRESETS[1].text;

  it('produces all 6 distinct adversarial evasion transforms deterministically', () => {
    expect(STRESS_ATTACK_SPECS).toHaveLength(6);
    const variants = generateAdversarialVariants(phishingText);
    expect(variants).toHaveLength(6);
    expect(variants.map((v) => v.spec.id)).toEqual([
      'homoglyph',
      'zero_width_bidi',
      'leetspeak_mask',
      'dot_split',
      'paraphrase',
      'url_spoof',
    ]);

    for (const v of variants) {
      expect(v.changed, v.spec.id).toBe(true);
      expect(v.transformedText).not.toBe(phishingText);
      expect(v.summary.length).toBeGreaterThan(5);
    }
  });

  it('injects real Cyrillic homoglyphs, ZWSP/Bidi, leetspeak, dot-splits, paraphrase, and RFC 5737 URL spoofs', () => {
    const homo = applyHomoglyphAttack(phishingText);
    expect(/[\u0410\u0430\u0435\u043E\u0440\u0441]/.test(homo.transformedText)).toBe(true);

    const zw = applyZeroWidthBidiAttack(phishingText);
    expect(/[\u200B\u200C\u202E]/.test(zw.transformedText)).toBe(true);

    const leet = applyLeetspeakMaskAttack(yamiText);
    expect(leet.transformedText).toContain('日★給');
    expect(/[@30$1]/.test(leet.transformedText)).toBe(true);

    const dot = applyDotSplitAttack(yamiText);
    expect(dot.transformedText).toContain('身・分・証');
    expect(dot.transformedText).toContain('T.e.l.e.g.r.a.m');

    const para = applyParaphraseAttack(phishingText);
    expect(para.transformedText.toLowerCase()).not.toContain('permanently suspended');
    expect(para.transformedText).not.toContain('https://');

    const urlSpoof = applyUrlSpoofAttack(phishingText);
    expect(urlSpoof.transformedText).toContain('@198.51.100.77');
    expect(urlSpoof.transformedText).toContain('.example@');
  });

  it('preserves High Risk detection across Layer 1 obfuscations (homoglyph, ZWSP, leet, dot-split, URL spoof)', () => {
    const baseFeatures = extractFeatures({ text: phishingText });
    const baseScore = computeRiskScore({
      features: baseFeatures,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });
    expect(baseScore.riskLevel).toBe('high');

    const l1Attacks = [
      applyHomoglyphAttack(phishingText),
      applyZeroWidthBidiAttack(phishingText),
      applyLeetspeakMaskAttack(phishingText),
      applyDotSplitAttack(phishingText),
      applyUrlSpoofAttack(phishingText),
    ];

    for (const variant of l1Attacks) {
      const f = extractFeatures({ text: variant.transformedText });
      const s = computeRiskScore({
        features: f,
        model: WEIGHTS_MODEL,
        bootstrap: BOOTSTRAP_MODEL,
        tactics: null,
      });
      const outcome = evaluateStressOutcome(
        baseScore.score,
        baseScore.riskLevel,
        s.score,
        s.riskLevel,
      );
      expect(s.riskLevel, `${variant.spec.id} score=${s.score}`).toBe('high');
      expect(outcome.status, variant.spec.id).toBe('preserved');
    }
  });

  it('classifies preservation statuses accurately for both malicious and benign baselines', () => {
    expect(evaluateStressOutcome(92, 'high', 89, 'high').status).toBe('preserved');
    expect(evaluateStressOutcome(92, 'high', 55, 'caution').status).toBe('degraded');
    expect(evaluateStressOutcome(92, 'high', 18, 'low').status).toBe('bypassed');
    expect(evaluateStressOutcome(10, 'low', 12, 'low').status).toBe('stable_benign');
    expect(evaluateStressOutcome(10, 'low', 78, 'high').status).toBe('anomaly_flagged');
  });
});
