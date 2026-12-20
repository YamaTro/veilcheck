import { describe, expect, it } from 'vitest';
import { normalizeText } from '../src/core/normalize';

describe('normalizeText (Layer 1 Unicode & De-obfuscation Forensics)', () => {
  it('detects and replaces Cyrillic homoglyphs while recording code points and spans', () => {
    // А (U+0410), а (U+0430), о (U+043E) in "Аmаzоn"
    const input = 'Urgent notice from \u0410m\u0430z\u043en Support';
    const result = normalizeText(input);

    expect(result.homoglyphCount).toBe(3);
    expect(result.unicodeCleanText).toBe('Urgent notice from Amazon Support');
    expect(result.anomalies.filter((a) => a.kind === 'homoglyph')).toHaveLength(3);
    expect(result.anomalies[0]).toMatchObject({
      kind: 'homoglyph',
      codePoint: 'U+0410',
      replacement: 'A',
    });
  });

  it('detects and replaces Greek confusable homoglyphs', () => {
    // Greek Α (U+0391), ο (U+03BF), ρ (U+03C1)
    const input = '\u0391pple supp\u03bfrt \u03c1ortal';
    const result = normalizeText(input);

    expect(result.homoglyphCount).toBe(3);
    expect(result.unicodeCleanText).toBe('Apple support portal');
  });

  it('detects and strips zero-width invisible characters (ZWSP, ZWNJ, BOM)', () => {
    const input = 'Your account will be l\u200Bocked t\u200Cod\uFEFFay.';
    const result = normalizeText(input);

    expect(result.zeroWidthCount).toBe(3);
    expect(result.unicodeCleanText).toBe('Your account will be locked today.');
    expect(
      result.anomalies.filter((a) => a.kind === 'zero_width').map((a) => a.codePoint),
    ).toEqual(['U+200B', 'U+200C', 'U+FEFF']);
  });

  it('detects and strips Bidirectional (Bidi) override control characters such as RLO', () => {
    const input = 'Invoice\u202Egpj.exe\u202C attached';
    const result = normalizeText(input);

    expect(result.bidiControlCount).toBe(2);
    expect(result.unicodeCleanText).toBe('Invoicegpj.exe attached');
    expect(result.anomalies.some((a) => a.kind === 'bidi_control' && a.codePoint === 'U+202E')).toBe(
      true,
    );
  });

  it('normalizes leetspeak tokens in prose while leaving normal numbers and codes intact', () => {
    const input = 'P@yP4l Cont@ct: r3set your p@ssword for order EX84920 within 24 hours.';
    const result = normalizeText(input);

    expect(result.deobfuscatedText).toContain('PayPal');
    expect(result.deobfuscatedText).toContain('Contact');
    expect(result.deobfuscatedText).toContain('reset');
    expect(result.deobfuscatedText).toContain('password');
    expect(result.deobfuscatedText).toContain('EX84920');
    expect(result.deobfuscatedText).toContain('24 hours');
    expect(result.obfuscationCount).toBeGreaterThanOrEqual(4);
  });

  it('collapses dot- and symbol-separated Latin words (e.g. T.e.l.e.g.r.a.m, I.D.)', () => {
    const input = 'Message our T.e.l.e.g.r.a.m desk and send your I.D. card and p_a_s_s_w_o_r_d.';
    const result = normalizeText(input);

    expect(result.deobfuscatedText).toContain('Telegram');
    expect(result.deobfuscatedText).toContain('ID card');
    expect(result.deobfuscatedText).toContain('password');
    expect(result.obfuscationCount).toBeGreaterThanOrEqual(3);
  });

  it('normalizes masked CJK obfuscations like 日★給, 口_座, and 暗・証・番・号', () => {
    const input = '即日日★給8万円！口_座と暗・証・番・号を送信してください。';
    const result = normalizeText(input);

    expect(result.deobfuscatedText).toContain('日給');
    expect(result.deobfuscatedText).toContain('口座');
    expect(result.deobfuscatedText).toContain('暗証番号');
    expect(result.obfuscationCount).toBeGreaterThanOrEqual(3);
  });

  it('preserves URLs intact in unicodeCleanText so typosquatted digits are not altered before URL inspection', () => {
    const input = 'Visit https://paypa1-alert.example/r3set immediately!';
    const result = normalizeText(input);

    expect(result.unicodeCleanText).toContain('https://paypa1-alert.example/r3set');
    expect(result.deobfuscatedText).toContain('https://paypa1-alert.example/r3set');
  });

  it('produces zero false positives on normal English messages', () => {
    const input =
      'Hi Alex, your order #114-5550199 from Amazon has shipped and arrives tomorrow at 2:00 PM. Visit https://www.amazon.com/orders anytime.';
    const result = normalizeText(input);

    expect(result.homoglyphCount).toBe(0);
    expect(result.zeroWidthCount).toBe(0);
    expect(result.bidiControlCount).toBe(0);
    expect(result.obfuscationCount).toBe(0);
    expect(result.anomalies).toHaveLength(0);
  });

  it('does not misclassify social @handles, trailing exclamation marks, currency, or ordinals as leetspeak', () => {
    const input =
      'Hello! Move to Telegram (@fast_cash_desk_example or @support) — ¥80,000 guaranteed! Earned $100k on the 1st day!';
    const result = normalizeText(input);

    expect(result.obfuscationCount).toBe(0);
    expect(result.anomalies).toHaveLength(0);
    expect(result.deobfuscatedText).toBe(input);
  });

  it('still decodes genuine leading-@ leetspeak when paired with embedded leet symbols/digits', () => {
    const input = 'Verify your @cc0unt and @m@zon p@ssw0rd via v3r!fy!';
    const result = normalizeText(input);

    expect(result.deobfuscatedText).toContain('account');
    expect(result.deobfuscatedText).toContain('amazon');
    expect(result.deobfuscatedText).toContain('password');
    expect(result.deobfuscatedText).toContain('verify!');
    expect(result.obfuscationCount).toBe(4);
  });

  it('produces zero false positives on normal Japanese prose with standard punctuation', () => {
    const input =
      'ヤマト運輸です。お荷物のお届け予定日時（明日14:00〜16:00）・配達状況は公式サイトからご確認ください！';
    const result = normalizeText(input);

    expect(result.homoglyphCount).toBe(0);
    expect(result.zeroWidthCount).toBe(0);
    expect(result.bidiControlCount).toBe(0);
    expect(result.obfuscationCount).toBe(0);
  });
});
