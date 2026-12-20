import jsQR from 'jsqr';
import { normalizeText } from './normalize';
import { analyzeUrls } from './url';
import type { QrAnalysisResult, RgbaImageData } from './types';

/**
 * Pure wrapper around jsQR that works identically on Browser Canvas ImageData
 * and Node pngjs RGBA buffers. Never performs network calls.
 */
export function decodeQrFromRgba(image: RgbaImageData): string | null {
  const { data, width, height } = image;
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0 ||
    data.length !== width * height * 4
  ) {
    return null;
  }

  const decoded = jsQR(data, width, height, {
    inversionAttempts: 'attemptBoth',
  });
  if (!decoded || typeof decoded.data !== 'string' || decoded.data.length === 0) {
    return null;
  }
  return decoded.data;
}

/**
 * Evaluates a decoded QR payload structurally using Layer 1 normalization and url.ts.
 */
export function analyzeQrPayload(
  payload: string | null | undefined,
): QrAnalysisResult {
  if (!payload || payload.trim().length === 0) {
    return {
      hasQr: false,
      payload: null,
      urlAnalysis: null,
      qrUrlRisk: 0,
    };
  }

  const trimmed = payload.trim();
  const normalized = normalizeText(trimmed);
  const urlAnalysis = analyzeUrls(normalized.unicodeCleanText);

  return {
    hasQr: true,
    payload: trimmed,
    urlAnalysis,
    qrUrlRisk: urlAnalysis.maxUrlRisk,
  };
}

/**
 * End-to-end pure QR forensic extraction from an RGBA image buffer.
 */
export function analyzeQrImage(image: RgbaImageData): QrAnalysisResult {
  const payload = decodeQrFromRgba(image);
  return analyzeQrPayload(payload);
}
