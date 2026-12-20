import { describe, expect, it } from 'vitest';
import { normalizeText } from '../src/core/normalize';
import { analyzeSignals } from '../src/core/signals';
import { analyzeUrls } from '../src/core/url';

function runPipeline(rawText: string) {
  const norm = normalizeText(rawText);
  const urls = analyzeUrls(norm.unicodeCleanText);
  const signals = analyzeSignals(norm.deobfuscatedText, norm.unicodeCleanText, urls);
  return { norm, urls, signals };
}

describe('analyzeSignals (Layer 1 Bilingual Signals, Stylometrics & Negation Suppression)', () => {
  it('detects urgency and personal_info signals in English phishing SMS', () => {
    const text =
      '[PayPal Security Alert] Unusual login detected. Your account will be permanently suspended within 12 hours unless you verify your identity and confirm your billing card PIN immediately: https://paypa1-alert.example/verify-account';
    const { signals } = runPipeline(text);

    expect(signals.counts.urgency).toBeGreaterThanOrEqual(3);
    expect(signals.counts.personal_info).toBeGreaterThanOrEqual(2);
    expect(signals.urlDensity).toBeGreaterThan(0);
    expect(signals.spans.length).toBeGreaterThanOrEqual(5);
  });

  it('detects all 4 signal groups in bilingual Japanese + English yami-baito recruitment DM', () => {
    const text =
      '【即日高収入】スマホ作業のみ・日給8万円保証！今すぐ応募枠が埋まります。詳細は公式ではなく必ずTelegram（@fast_cash_desk_example）へ連絡してください。登録時に身分証の表裏写真と振込用の銀行口座・暗証番号が必要です。';
    const { signals } = runPipeline(text);

    expect(signals.counts.excessive_reward).toBeGreaterThanOrEqual(3);
    expect(signals.counts.urgency).toBeGreaterThanOrEqual(2);
    expect(signals.counts.external_app).toBeGreaterThanOrEqual(2);
    expect(signals.counts.personal_info).toBeGreaterThanOrEqual(3);
    expect(signals.accountPatternCount).toBeGreaterThanOrEqual(1);
    expect(signals.currencyAmountCount).toBeGreaterThanOrEqual(1);
  });

  it('recovers signals from adversarially obfuscated text (homoglyphs + ZWSP + leetspeak + dot-split)', () => {
    const text =
      'Urgent notice from \u0410m\u0430z\u043en Support: Your \u0430cc\u043eunt will be l\u200Bocked t\u200Boday. Cont@ct our T.e.l.e.g.r.a.m desk to upload your I.D. card and p@ssword.';
    const { signals } = runPipeline(text);

    expect(signals.counts.urgency).toBeGreaterThanOrEqual(2);
    expect(signals.counts.external_app).toBeGreaterThanOrEqual(1);
    expect(signals.counts.personal_info).toBeGreaterThanOrEqual(2);
  });

  it('suppresses credential keyword hits inside legitimate defensive negation sentences (Preset 5 Hard Negative)', () => {
    const text =
      'Hi Alex, your order #114-5550199 from Amazon has shipped and is scheduled to arrive tomorrow between 2:00 PM and 5:00 PM. You can review your tracking status anytime by signing in directly to your account at https://www.amazon.com/orders. For your security, we will never ask for your password or PIN via SMS.';
    const { signals } = runPipeline(text);

    expect(signals.negationContextCount).toBeGreaterThanOrEqual(1);
    expect(signals.counts.personal_info).toBe(0);
    expect(signals.suppressedCounts.personal_info).toBeGreaterThanOrEqual(2);
    expect(signals.counts.urgency).toBe(0);
    expect(signals.counts.excessive_reward).toBe(0);
    expect(signals.counts.external_app).toBe(0);
    // Order ID #114-5550199 must NOT be misclassified as a phone number
    expect(signals.phoneCount).toBe(0);
  });

  it('suppresses signals in Japanese defensive / scam awareness notices', () => {
    const text =
      'フィッシング詐欺にご注意ください。当行がSMSでパスワードや暗証番号をお聞きすることはありません。';
    const { signals } = runPipeline(text);

    expect(signals.negationContextCount).toBeGreaterThanOrEqual(1);
    expect(signals.counts.personal_info).toBe(0);
    expect(signals.suppressedCounts.personal_info).toBeGreaterThanOrEqual(2);
  });

  it('extracts phone numbers, currency amounts, and stylometric ratios accurately', () => {
    const text =
      'CRITICAL ALERT! Suspicious charge of $1,299.00 detected! Call +1-800-555-0199 NOW and send your verification code!!!';
    const { signals } = runPipeline(text);

    expect(signals.phoneCount).toBe(1);
    expect(signals.currencyAmountCount).toBe(1);
    expect(signals.uppercaseRatio).toBeGreaterThan(0.2);
    expect(signals.symbolDensity).toBeGreaterThan(0.05);
    expect(signals.charLength).toBe(text.length);
  });

  it('handles empty text safely without NaN or division by zero', () => {
    const { signals } = runPipeline('');

    expect(signals.charLength).toBe(0);
    expect(signals.wordCount).toBe(0);
    expect(signals.urlDensity).toBe(0);
    expect(signals.symbolDensity).toBe(0);
    expect(signals.uppercaseRatio).toBe(0);
    expect(signals.digitRatio).toBe(0);
  });
});
