import { describe, expect, it } from 'vitest';
import { analyzeSingleUrl, analyzeUrls, levenshteinDistance } from '../src/core/url';

describe('url forensics (Layer 1 Structural URL Parser)', () => {
  it('computes exact Levenshtein distances deterministically', () => {
    expect(levenshteinDistance('paypal', 'paypal')).toBe(0);
    expect(levenshteinDistance('paypa1', 'paypal')).toBe(1);
    expect(levenshteinDistance('amazn', 'amazon')).toBe(1);
    expect(levenshteinDistance('netf1ix', 'netflix')).toBe(1);
    expect(levenshteinDistance('example', 'paypal')).toBeGreaterThan(2);
  });

  it('recognizes official brand domains as legitimate (distance 0, not impersonation, risk 0)', () => {
    const res = analyzeUrls('Track your order at https://www.amazon.com/orders today.');

    expect(res.urlCount).toBe(1);
    expect(res.hasOfficialBrandUrl).toBe(true);
    expect(res.hasBrandImpersonation).toBe(false);
    expect(res.maxUrlRisk).toBe(0);
    expect(res.urls[0].isOfficialBrandDomain).toBe(true);
    expect(res.urls[0].officialBrandId).toBe('amazon');
    expect(res.urls[0].minBrandDistance).toBe(0);
    expect(res.spans).toHaveLength(0);
  });

  it('recognizes official Japanese multi-part brand domains (e.g. sagawa-exp.co.jp)', () => {
    const parsed = analyzeSingleUrl('https://k2k.sagawa-exp.co.jp/p/sagawa/web/okurijoinput.jsp');

    expect(parsed.registrableDomain).toBe('sagawa-exp.co.jp');
    expect(parsed.isOfficialBrandDomain).toBe(true);
    expect(parsed.officialBrandId).toBe('sagawa');
    expect(parsed.isBrandImpersonation).toBe(false);
    expect(parsed.riskScore).toBe(0);
  });

  it('detects Levenshtein 1-2 typosquat brand impersonation (paypa1-alert.example)', () => {
    const res = analyzeUrls('Verify now: https://paypa1-alert.example/verify-account');

    expect(res.urlCount).toBe(1);
    expect(res.hasOfficialBrandUrl).toBe(false);
    expect(res.hasBrandImpersonation).toBe(true);
    expect(res.minBrandDistance).toBe(1);
    expect(res.urls[0].closestBrandId).toBe('paypal');
    expect(res.maxUrlRisk).toBeGreaterThan(0.3);
  });

  it('detects holdout brand impersonation uniformly (DHL, Netflix, Rakuten, FedEx)', () => {
    const netflix = analyzeSingleUrl('https://netf1ix-billing.example/update');
    const rakuten = analyzeSingleUrl('https://rakut3n-card.example/login');
    const dhl = analyzeSingleUrl('https://dhl-parcel-fee.example/pay');
    const fedex = analyzeSingleUrl('https://fed3x-delivery.example/reschedule');

    expect(netflix.isBrandImpersonation).toBe(true);
    expect(netflix.closestBrandId).toBe('netflix');
    expect(rakuten.isBrandImpersonation).toBe(true);
    expect(rakuten.closestBrandId).toBe('rakuten');
    expect(dhl.isBrandImpersonation).toBe(true);
    expect(dhl.closestBrandId).toBe('dhl');
    expect(fedex.isBrandImpersonation).toBe(true);
    expect(fedex.closestBrandId).toBe('fedex');
  });

  it('detects @ authority tricks and extracts the real target host (apple.com@198.51.100.24)', () => {
    const res = analyzeUrls('Sign in: https://apple.com@198.51.100.24/verify');

    expect(res.hasAtTrickUrl).toBe(true);
    expect(res.hasIpUrl).toBe(true);
    expect(res.hasOfficialBrandUrl).toBe(false);
    expect(res.hasBrandImpersonation).toBe(true);
    expect(res.urls[0].host).toBe('198.51.100.24');
    expect(res.maxUrlRisk).toBeGreaterThanOrEqual(0.8);
  });

  it('detects direct IPv4 URLs and brand spoofing in IP path', () => {
    const res = analyzeUrls('http://198.51.100.42/fedex-customs-pay/card-confirm?pkg=EX84920');

    expect(res.hasIpUrl).toBe(true);
    expect(res.hasBrandImpersonation).toBe(true);
    expect(res.urls[0].host).toBe('198.51.100.42');
    expect(res.urls[0].closestBrandId).toBe('fedex');
    expect(res.maxUrlRisk).toBeGreaterThanOrEqual(0.8);
  });

  it('detects Punycode (xn--) internationalized domains', () => {
    const res = analyzeUrls('Reset here: https://xn--amazn-support-example.invalid/r3set');

    expect(res.hasPunycodeUrl).toBe(true);
    expect(res.hasBrandImpersonation).toBe(true);
    expect(res.urls[0].closestBrandId).toBe('amazon');
    expect(res.maxUrlRisk).toBeGreaterThanOrEqual(0.7);
  });

  it('detects URL shorteners structurally without performing any network request', () => {
    const res = analyzeUrls('Tap https://bit.ly/claim-eth-example now!');

    expect(res.urlCount).toBe(1);
    expect(res.shortenerCount).toBe(1);
    expect(res.shortenerRatio).toBe(1);
    expect(res.urls[0].isShortener).toBe(true);
    expect(res.maxUrlRisk).toBeGreaterThan(0.2);
  });

  it('detects excessive subdomains and brand spoofing in subdomains', () => {
    const res = analyzeUrls(
      'Check https://amazon.com.login.verify.secure-check.example/session',
    );

    expect(res.hasExcessiveSubdomainUrl).toBe(true);
    expect(res.maxSubdomainCount).toBe(4);
    expect(res.hasBrandImpersonation).toBe(true);
    expect(res.urls[0].registrableDomain).toBe('secure-check.example');
  });

  it('detects high-abuse dangerous TLDs', () => {
    const res = analyzeUrls('Claim bonus at https://reward-claim-portal.xyz/bonus');

    expect(res.hasDangerousTldUrl).toBe(true);
    expect(res.urls[0].tld).toBe('xyz');
    expect(res.maxUrlRisk).toBeGreaterThan(0.2);
  });
});
