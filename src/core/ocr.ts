import { createWorker, OEM, type Worker as TesseractWorker } from 'tesseract.js';
import { decodeQrFromRgba } from './qr';
import type { OcrResult, RgbaImageData } from './types';

export type OcrEngineState = 'idle' | 'loading' | 'ready' | 'error';

const MAX_IMAGE_BYTES = 16 * 1024 * 1024;
const MAX_IMAGE_PIXELS = 16_000_000;
const OCR_TIMEOUT_MS = 30_000;

export function validateImageBlob(blob: Blob): void {
  if (!blob.size) {
    throw new Error('The selected image is empty. Choose a different file.');
  }
  if (blob.type && !blob.type.startsWith('image/')) {
    throw new Error('Choose a screenshot or QR image file.');
  }
  if (blob.size > MAX_IMAGE_BYTES) {
    throw new Error('The image exceeds 16 MiB. Crop or resize it and try again.');
  }
}

async function withOcrDeadline<T>(operation: Promise<T>, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), OCR_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export interface ImageScanOutcome {
  readonly qrPayload: string | null;
  readonly ocr: OcrResult;
  readonly hasContent: boolean;
  readonly notice: string | null;
  readonly qrMs: number;
  readonly ocrMs: number;
}

/**
 * Resolves absolute same-origin base URL (always ending with '/').
 * Works cleanly on GitHub Pages subpath (/veilcheck/) and localhost.
 */
export function resolveSameOriginBaseUrl(
  basePath: string = import.meta.env?.BASE_URL ?? '/',
): string {
  const normalizedBase = basePath.endsWith('/') ? basePath : `${basePath}/`;
  if (typeof window !== 'undefined' && window.location?.origin) {
    return new URL(normalizedBase, window.location.origin).toString();
  }
  return normalizedBase;
}

/**
 * Builds an English user-facing outcome summary from QR + OCR outputs (REVIEW-04 §1.2).
 * Pure function so it can be unit tested independently of browser Canvas/Tesseract.
 */
export function buildImageScanOutcome(
  qrPayload: string | null,
  ocr: OcrResult,
  qrMs: number,
  ocrMs: number,
): ImageScanOutcome {
  const cleanQr = qrPayload && qrPayload.trim().length > 0 ? qrPayload.trim() : null;
  const cleanOcrText = ocr.text.trim();
  const hasOcrText = ocr.succeeded && cleanOcrText.length > 0;

  if (!cleanQr && !hasOcrText) {
    return {
      qrPayload: null,
      ocr: { ...ocr, text: '' },
      hasContent: false,
      notice: ocr.errorMessage
        ? 'Local OCR failed. No QR code was found in the image.'
        : 'No QR code or readable text found in image.',
      qrMs,
      ocrMs,
    };
  }

  if (cleanQr && !hasOcrText) {
    return {
      qrPayload: cleanQr,
      ocr: { ...ocr, text: '' },
      hasContent: true,
      notice: ocr.errorMessage
        ? 'Local OCR failed. The QR payload is still available for analysis.'
        : 'No readable text detected via OCR; analyzed QR payload only.',
      qrMs,
      ocrMs,
    };
  }

  return {
    qrPayload: cleanQr,
    ocr: { ...ocr, text: cleanOcrText },
    hasContent: true,
    notice: null,
    qrMs,
    ocrMs,
  };
}

/**
 * Browser-only Tesseract.js OCR manager strictly bound to same-origin public/tesseract/ assets.
 * Preloads worker + LSTM core + eng.traineddata.gz at startup so subsequent Offline scans make 0 requests.
 */
export class SameOriginOcrEngine {
  private worker: TesseractWorker | null = null;
  private initPromise: Promise<TesseractWorker> | null = null;
  private state: OcrEngineState = 'idle';
  private errorMessage: string | null = null;
  private loadMs = 0;

  getState(): { state: OcrEngineState; error: string | null; loadMs: number } {
    return {
      state: this.state,
      error: this.errorMessage,
      loadMs: this.loadMs,
    };
  }

  /**
   * Preloads the Tesseract worker and English traineddata from same-origin public/tesseract/.
   * Safe to call multiple times; deduplicates concurrent initialization.
   */
  async preload(baseUrl: string = resolveSameOriginBaseUrl()): Promise<void> {
    if (this.worker && this.state === 'ready') {
      return;
    }
    if (this.initPromise) {
      await this.initPromise;
      return;
    }

    this.state = 'loading';
    this.errorMessage = null;
    const t0 = performance.now();
    const tesseractBase = `${baseUrl.replace(/\/$/, '')}/tesseract`;

    // Tesseract reports language-load and initialization errors to its callback even
    // when its createWorker promise remains pending.
    let reportError!: (reason: Error) => void;
    const initError = new Promise<never>((_, reject) => { reportError = reject; });
    const workerPromise = createWorker('eng', OEM.LSTM_ONLY, {
      workerPath: `${tesseractBase}/worker.min.js`,
      corePath: `${tesseractBase}/tesseract-core-lstm.wasm.js`,
      langPath: tesseractBase,
      workerBlobURL: false,
      gzip: true,
      cacheMethod: 'none',
      errorHandler: (err) => reportError(new Error(String(err))),
    });
    this.initPromise = withOcrDeadline(
      Promise.race([workerPromise, initError]),
      'Local OCR initialization timed out.',
    );

    try {
      this.worker = await this.initPromise;
      this.loadMs = Math.round(performance.now() - t0);
      this.state = 'ready';
    } catch (err) {
      void workerPromise.then((worker) => worker.terminate()).catch(() => {});
      this.worker = null;
      this.initPromise = null;
      this.state = 'error';
      this.errorMessage =
        err instanceof Error ? err.message : 'Failed to initialize local OCR engine.';
      throw err;
    }
  }

  /**
   * Runs local English OCR on an ImageBitmap / HTMLCanvasElement / Blob without network calls.
   */
  async recognize(
    imageSource: Blob | HTMLCanvasElement | HTMLImageElement | string,
  ): Promise<OcrResult> {
    try {
      if (!this.worker) {
        await this.preload();
      }
      if (!this.worker) {
        return {
          text: '',
          confidence: 0,
          succeeded: false,
          errorMessage: 'OCR worker is unavailable.',
        };
      }

      const worker = this.worker;
      const result = await withOcrDeadline(
        worker.recognize(imageSource),
        'Local OCR recognition timed out.',
      ).catch((error: unknown) => {
        if (this.worker === worker) {
          this.worker = null;
          this.initPromise = null;
          this.state = 'error';
          this.errorMessage = error instanceof Error ? error.message : String(error);
          void worker.terminate().catch(() => {});
        }
        throw error;
      });
      const text = (result.data?.text ?? '').trim();
      const confidence = Number.isFinite(result.data?.confidence)
        ? result.data.confidence
        : 0;

      return {
        text,
        confidence,
        succeeded: text.length > 0,
      };
    } catch (err) {
      return {
        text: '',
        confidence: 0,
        succeeded: false,
        errorMessage:
          err instanceof Error ? err.message : 'OCR recognition failed.',
      };
    }
  }

  async terminate(): Promise<void> {
    if (this.worker) {
      await this.worker.terminate();
      this.worker = null;
    }
    this.initPromise = null;
    this.state = 'idle';
  }
}

/**
 * Decodes an image Blob/File onto an offscreen/DOM canvas in memory (0 network calls)
 * to extract RGBA pixel data for jsQR and a clean canvas element for Tesseract OCR.
 */
export async function decodeImageBlobToCanvas(
  blob: Blob,
): Promise<{ canvas: HTMLCanvasElement; rgba: RgbaImageData }> {
  validateImageBlob(blob);
  const objectUrl = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Failed to decode uploaded image.'));
      el.src = objectUrl;
    });

    const width = img.naturalWidth || img.width;
    const height = img.naturalHeight || img.height;
    if (width <= 0 || height <= 0) {
      throw new Error('Uploaded image has zero dimensions.');
    }
    if (width * height > MAX_IMAGE_PIXELS) {
      throw new Error('The image exceeds 16 megapixels. Crop or resize it and try again.');
    }

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) {
      throw new Error('Canvas 2D context unavailable.');
    }
    ctx.drawImage(img, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);

    return {
      canvas,
      rgba: {
        data: imageData.data,
        width: imageData.width,
        height: imageData.height,
      },
    };
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

/**
 * Extracts both QR payload (jsQR) and English text (Tesseract.js) locally from an image Blob.
 */
export async function scanImageBlobLocally(
  blob: Blob,
  ocrEngine: SameOriginOcrEngine,
): Promise<ImageScanOutcome> {
  const { canvas, rgba } = await decodeImageBlobToCanvas(blob);

  const tQr0 = performance.now();
  const qrPayload = decodeQrFromRgba(rgba);
  const qrMs = Math.round((performance.now() - tQr0) * 10) / 10;

  const tOcr0 = performance.now();
  const ocr = await ocrEngine.recognize(canvas);
  const ocrMs = Math.round((performance.now() - tOcr0) * 10) / 10;

  return buildImageScanOutcome(qrPayload, ocr, qrMs, ocrMs);
}
