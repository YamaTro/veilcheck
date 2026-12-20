import { PNG } from 'pngjs';
import QRCode from 'qrcode';
import { describe, expect, it } from 'vitest';
import { analyzeQrImage, analyzeQrPayload, decodeQrFromRgba } from '../src/core/qr';

async function renderQrRgba(payload: string) {
  const pngBuffer = await QRCode.toBuffer(payload, {
    type: 'png',
    width: 256,
    margin: 2,
    errorCorrectionLevel: 'M',
  });
  const parsed = PNG.sync.read(pngBuffer);
  return {
    data: new Uint8ClampedArray(parsed.data),
    width: parsed.width,
    height: parsed.height,
  };
}

describe('qr forensics (Layer 1 Pure jsQR Wrapper)', () => {
  it('decodes a synthetic malicious QR RGBA buffer and flags IP + brand spoof URL via url.ts', async () => {
    const payload = 'http://198.51.100.42/fedex-customs-pay/card-confirm?pkg=EX84920';
    const rgba = await renderQrRgba(payload);

    const decoded = decodeQrFromRgba(rgba);
    expect(decoded).toBe(payload);

    const analysis = analyzeQrImage(rgba);
    expect(analysis.hasQr).toBe(true);
    expect(analysis.payload).toBe(payload);
    expect(analysis.urlAnalysis?.hasIpUrl).toBe(true);
    expect(analysis.urlAnalysis?.hasBrandImpersonation).toBe(true);
    expect(analysis.qrUrlRisk).toBeGreaterThanOrEqual(0.8);
  });

  it('decodes a legitimate official brand QR URL with zero URL risk', async () => {
    const payload = 'https://www.amazon.com/orders';
    const rgba = await renderQrRgba(payload);

    const analysis = analyzeQrImage(rgba);
    expect(analysis.hasQr).toBe(true);
    expect(analysis.payload).toBe(payload);
    expect(analysis.urlAnalysis?.hasOfficialBrandUrl).toBe(true);
    expect(analysis.qrUrlRisk).toBe(0);
  });

  it('returns null / hasQr=false for non-QR blank image buffers', () => {
    const width = 128;
    const height = 128;
    const blankRgba = new Uint8ClampedArray(width * height * 4).fill(255);

    expect(decodeQrFromRgba({ data: blankRgba, width, height })).toBeNull();

    const analysis = analyzeQrImage({ data: blankRgba, width, height });
    expect(analysis.hasQr).toBe(false);
    expect(analysis.payload).toBeNull();
    expect(analysis.qrUrlRisk).toBe(0);
  });

  it('handles malformed dimensions and empty QR payloads safely', () => {
    expect(
      decodeQrFromRgba({ data: new Uint8ClampedArray(10), width: 10, height: 10 }),
    ).toBeNull();

    const empty = analyzeQrPayload('');
    expect(empty.hasQr).toBe(false);
    expect(empty.qrUrlRisk).toBe(0);
  });
});
