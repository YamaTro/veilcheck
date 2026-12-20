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
  wrapCanvasText,
  type CanvasTextMeasurer,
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

  it('does not falsely report hidden disguise tricks on Preset 2 @handle messages', () => {
    const yami = PRESETS.find((p) => p.id === 'yami-baito-dm')!;
    const features = extractFeatures({ text: yami.text });
    const scoring = computeRiskScore({
      features,
      model: WEIGHTS_MODEL,
      bootstrap: BOOTSTRAP_MODEL,
      tactics: null,
    });

    const card = buildFamilyWarningCard({ scoring, features });
    expect(card.whyPoints.some((p) => p.toLowerCase().includes('disguise'))).toBe(false);
    expect(card.whyPoints.some((p) => p.toLowerCase().includes('sensitive secrets'))).toBe(true);
  });
});

describe('wrapCanvasText (Canvas 2D EN + CJK line wrapping)', () => {
  // Deterministic measurer: ASCII chars = 9px, CJK/wide chars = 16px
  const mockCtx: CanvasTextMeasurer = {
    measureText(text: string) {
      let width = 0;
      for (const ch of Array.from(text)) {
        width += (ch.codePointAt(0) ?? 0) > 0xff ? 16 : 9;
      }
      return { width };
    },
  };

  it('keeps the full trailing words on the second line without dropping the final word', () => {
    const bullet =
      'It demands sensitive secrets — such as a PIN, password, verification code, ID photo, crypto seed, or upfront fee.';
    // Line 1 fits ~99 ASCII chars (890px), leaving "upfront fee." for line 2
    const lines = wrapCanvasText(mockCtx, bullet, 890, 2);

    expect(lines).toHaveLength(2);
    expect(lines[1]).toContain('upfront fee.');
    expect(lines.join(' ')).toBe(bullet);
    for (const line of lines) {
      expect(mockCtx.measureText(line).width).toBeLessThanOrEqual(890);
    }
  });

  it('fills maxWidth cleanly and appends ellipsis when English copy exceeds maxLines', () => {
    const longText =
      'This is a deliberately very long warning explanation sentence that spans well beyond two lines of text in the card layout so it must pack line two completely before adding an ellipsis.';
    const lines = wrapCanvasText(mockCtx, longText, 400, 2);

    expect(lines).toHaveLength(2);
    expect(lines[1].endsWith('…')).toBe(true);
    // Must not stop after a single word on line 2
    expect(lines[1].length).toBeGreaterThan(25);
    for (const line of lines) {
      expect(mockCtx.measureText(line).width).toBeLessThanOrEqual(400);
    }
  });

  it('renders single-line Japanese/CJK Excerpt text up to maxWidth instead of returning only the prefix', () => {
    const jaExcerpt =
      'Excerpt: "【即日高収入】スマホ作業のみ・日給8万円保証！今すぐ応募枠が埋まります。詳細は公式ではなく必ずTelegram（@fast_cash_desk_example）へ連絡してください。';
    const lines = wrapCanvasText(mockCtx, jaExcerpt, 700, 1, '…"');

    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('Excerpt: "【即日高収入】');
    expect(lines[0].endsWith('…"')).toBe(true);
    expect(mockCtx.measureText(lines[0]).width).toBeLessThanOrEqual(700);
    expect(mockCtx.measureText(lines[0]).width).toBeGreaterThan(650);
  });

  it('wraps multi-line Japanese text without spaces across 2 lines cleanly', () => {
    const jaLong =
      '登録時に身分証の表裏写真と振込用の銀行口座および暗証番号の提出を要求する極めて危険な闇バイト勧誘メッセージです。絶対に連絡しないでください。';
    const lines = wrapCanvasText(mockCtx, jaLong, 320, 2);

    expect(lines).toHaveLength(2);
    expect(lines[0].length).toBeGreaterThan(15);
    expect(lines[1].endsWith('…')).toBe(true);
    for (const line of lines) {
      expect(mockCtx.measureText(line).width).toBeLessThanOrEqual(320);
    }
  });
});
