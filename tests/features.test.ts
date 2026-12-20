import { describe, expect, it } from 'vitest';
import {
  extractFeatures,
  FEATURE_NAMES,
  FEATURE_SCHEMA_VERSION,
} from '../src/core/features';
import { BRANDS, HOLDOUT_BRAND_IDS } from '../src/data/brands';

describe('extractFeatures (Single-Source Layer 1 Feature Extractor)', () => {
  it('enforces brand dictionary invariants (20 total brands, 4 holdoutOnly brands)', () => {
    expect(BRANDS).toHaveLength(20);
    expect(HOLDOUT_BRAND_IDS).toEqual(['dhl', 'netflix', 'rakuten', 'fedex']);
  });

  it('returns fixed-length structural vector with valid schema version and excludes Layer 2B features', () => {
    const res = extractFeatures({
      text: '[PayPal Security Alert] Confirm your card PIN immediately: https://paypa1-alert.example/verify',
    });

    expect(res.schemaVersion).toBe(FEATURE_SCHEMA_VERSION);
    expect(res.featureNames).toEqual(FEATURE_NAMES);
    expect(res.vector).toHaveLength(FEATURE_NAMES.length);
    // R1 check: no Layer 2B embedding/tactic dimensions in Layer 1 structural vector
    for (const name of res.featureNames) {
      expect(name).not.toMatch(/tactic|embedding|minilm|l2b/i);
    }
    expect(res.vector.every((v) => Number.isFinite(v))).toBe(true);
  });

  it('is strictly deterministic across repeated invocations on the same input', () => {
    const input = {
      text: 'Urgent notice from \u0410m\u0430z\u043en: l\u200Bocked today. Contact T.e.l.e.g.r.a.m.',
      qrPayload: 'http://198.51.100.42/fedex-customs-pay',
      ocrText: 'DELIVERY NOTICE - FINAL ATTEMPT unpaid $2.95 customs fee within 24 hours',
    };

    const a = extractFeatures(input);
    const b = extractFeatures(input);

    expect(a.vector).toEqual(b.vector);
    expect(a.spans).toEqual(b.spans);
  });

  it('handles empty input and extreme 50,000-character input without NaN or Infinity', () => {
    const empty = extractFeatures({ text: '' });
    expect(empty.vector).toHaveLength(FEATURE_NAMES.length);
    expect(empty.vector.every((v) => Number.isFinite(v))).toBe(true);

    const huge = extractFeatures({
      text: 'URGENT! Verify https://paypa1-alert.example/reset '.repeat(1000),
    });
    expect(huge.vector).toHaveLength(FEATURE_NAMES.length);
    expect(huge.vector.every((v) => Number.isFinite(v))).toBe(true);
    expect(huge.vector[FEATURE_NAMES.indexOf('url_count')]).toBe(1000);
  });

  it('merges OCR text and QR payload into structural features cleanly', () => {
    const res = extractFeatures({
      text: '',
      ocrText:
        'DELIVERY NOTICE - FINAL ATTEMPT. Your parcel requires an unpaid $2.95 customs fee. Scan the QR code within 24 hours to enter your card details.',
      qrPayload: 'http://198.51.100.42/fedex-customs-pay/card-confirm?pkg=EX84920',
    });

    const get = (name: (typeof FEATURE_NAMES)[number]) =>
      res.vector[FEATURE_NAMES.indexOf(name)];

    expect(get('has_qr')).toBe(1);
    expect(get('qr_url_risk')).toBeGreaterThanOrEqual(0.8);
    expect(get('has_ip_url')).toBe(1);
    expect(get('has_brand_impersonation')).toBe(1);
    expect(get('urgency_hits')).toBeGreaterThanOrEqual(2);
    expect(get('personal_info_hits')).toBeGreaterThanOrEqual(1);
    expect(get('external_app_hits')).toBeGreaterThanOrEqual(1);
  });

  it('separates high-risk adversarial phishing from legitimate hard-negative notices', () => {
    const phishing = extractFeatures({
      text: 'Urgent notice from \u0410m\u0430z\u043en Support: Your \u0430cc\u043eunt will be l\u200Bocked t\u200Boday. Cont@ct our T.e.l.e.g.r.a.m desk or visit https://xn--amazn-support-example.invalid/r3set to upload your I.D. card and p@ssword.',
    });
    const legit = extractFeatures({
      text: 'Hi Alex, your order #114-5550199 from Amazon has shipped and is scheduled to arrive tomorrow between 2:00 PM and 5:00 PM. Sign in at https://www.amazon.com/orders. For your security, we will never ask for your password or PIN via SMS.',
    });

    const idx = (name: (typeof FEATURE_NAMES)[number]) => FEATURE_NAMES.indexOf(name);

    expect(phishing.vector[idx('homoglyph_count')]).toBeGreaterThan(0);
    expect(phishing.vector[idx('zero_width_count')]).toBeGreaterThan(0);
    expect(phishing.vector[idx('has_punycode_url')]).toBe(1);
    expect(phishing.vector[idx('active_signal_groups')]).toBeGreaterThanOrEqual(3);

    expect(legit.vector[idx('has_official_brand_url')]).toBe(1);
    expect(legit.vector[idx('has_brand_impersonation')]).toBe(0);
    expect(legit.vector[idx('max_url_risk')]).toBe(0);
    expect(legit.vector[idx('active_signal_groups')]).toBe(0);
    expect(legit.vector[idx('negation_context_count')]).toBeGreaterThanOrEqual(1);
  });
});
