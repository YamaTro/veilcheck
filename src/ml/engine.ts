import {
  computeNetworkDelta,
  takeNetworkSnapshot,
  type NetworkDelta,
} from '../core/network';
import {
  resolveSameOriginBaseUrl,
  SameOriginOcrEngine,
  scanImageBlobLocally,
  type ImageScanOutcome,
  type OcrEngineState,
} from '../core/ocr';
import type {
  WorkerAnalyzeResult,
  WorkerEngineStatus,
  WorkerRequestMessage,
  WorkerResponseMessage,
} from './protocol';

export interface EngineReadiness {
  readonly worker: WorkerEngineStatus;
  readonly ocrState: OcrEngineState;
  readonly ocrError: string | null;
  readonly ocrLoadMs: number;
  readonly presetImageCached: boolean;
  readonly offlineReady: boolean;
}

export interface FullScanOutput {
  readonly analysis: WorkerAnalyzeResult | null;
  readonly imageOutcome: ImageScanOutcome | null;
  readonly networkDelta: NetworkDelta;
  readonly notice: string | null;
}

interface PendingRequest {
  resolve: (result: WorkerAnalyzeResult) => void;
  reject: (err: Error) => void;
}

const MAX_SCAN_TEXT_LENGTH = 50_000;
const ML_SCAN_TIMEOUT_MS = 30_000;
const PRESET_LOAD_TIMEOUT_MS = 15_000;

/**
 * Main-thread orchestrator for VeilCheck browser inference:
 * - Spawns the dedicated ML Web Worker (Layer 1 + Layer 2A ONNX/TS + Layer 2B MiniLM + Layer 3)
 * - Preloads Tesseract.js English OCR worker + traineddata from same-origin public/tesseract/
 * - Preloads preset QR image blob in memory so DevTools Offline preset scans make 0 requests
 * - Measures Resource Timing network delta for every scan
 */
export class VeilCheckEngine {
  private worker: Worker | null = null;
  private readonly ocr = new SameOriginOcrEngine();
  private readonly pending = new Map<string, PendingRequest>();
  private readonly listeners = new Set<(state: EngineReadiness) => void>();
  private readonly presetBlobCache = new Map<string, Blob>();
  private presetImageAssets: readonly string[] = [];
  private reqCounter = 0;
  private initialized = false;
  private baseUrl = '/';

  private workerStatus: WorkerEngineStatus = {
    l2aState: 'idle',
    l2aMode: 'ts_fallback',
    l2aFallbackReason: null,
    l2aLoadMs: 0,
    l2bState: 'idle',
    l2bError: null,
    l2bLoadMs: 0,
  };

  getReadiness(): EngineReadiness {
    const ocrInfo = this.ocr.getState();
    const l2aReady = this.workerStatus.l2aState === 'ready';
    const l2bDone =
      this.workerStatus.l2bState === 'ready' ||
      this.workerStatus.l2bState === 'fallback';
    const ocrReady = ocrInfo.state === 'ready';
    const presetImagesCached = this.presetImageAssets.every((asset) =>
      this.presetBlobCache.has(asset),
    );

    return {
      worker: this.workerStatus,
      ocrState: ocrInfo.state,
      ocrError: ocrInfo.error,
      ocrLoadMs: ocrInfo.loadMs,
      presetImageCached: presetImagesCached,
      offlineReady: l2aReady && l2bDone && ocrReady && presetImagesCached,
    };
  }

  subscribe(listener: (state: EngineReadiness) => void): () => void {
    this.listeners.add(listener);
    listener(this.getReadiness());
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notify(): void {
    const snapshot = this.getReadiness();
    for (const listener of this.listeners) {
      listener(snapshot);
    }
  }

  start(presetImageAssets: readonly string[] = []): void {
    if (this.initialized) return;
    this.initialized = true;
    this.baseUrl = resolveSameOriginBaseUrl();
    this.presetImageAssets = [...presetImageAssets];

    // 1. Start dedicated ML Web Worker (Layer 1 + 2A + 2B + 3)
    try {
      this.worker = new Worker(new URL('./worker.ts', import.meta.url), {
        type: 'module',
      });
    } catch {
      this.failWorker('The local ML worker could not start.');
      return;
    }
    this.worker.onmessage = (event: MessageEvent<WorkerResponseMessage>) => {
      const msg = event.data;
      if (!msg) return;

      if (msg.type === 'status') {
        this.workerStatus = msg.status;
        this.notify();
      } else if (msg.type === 'result') {
        const req = this.pending.get(msg.result.requestId);
        if (req) {
          this.pending.delete(msg.result.requestId);
          req.resolve(msg.result);
        }
      } else if (msg.type === 'error') {
        if (msg.requestId) {
          const req = this.pending.get(msg.requestId);
          if (req) {
            this.pending.delete(msg.requestId);
            req.reject(new Error(msg.message));
          }
        }
      }
    };
    this.worker.onerror = (err) => {
      const message = err.message || 'ML Web Worker crashed unexpectedly.';
      this.failWorker(message);
    };

    const initMsg: WorkerRequestMessage = {
      type: 'init',
      baseUrl: this.baseUrl,
    };
    try {
      this.worker.postMessage(initMsg);
    } catch {
      this.failWorker('The local ML worker could not initialize.');
      return;
    }

    // 2. Preload Tesseract.js English OCR worker + traineddata (same-origin public/tesseract/)
    this.notify();
    void this.ocr
      .preload(this.baseUrl)
      .then(() => this.notify())
      .catch(() => this.notify());

    // 3. Preload preset images into memory so DevTools Offline preset scans incur 0 network requests
    for (const relPath of presetImageAssets) {
      void this.preloadPresetImage(relPath);
    }
  }

  private failWorker(message: string): void {
    this.worker?.terminate();
    this.worker = null;
    for (const req of this.pending.values()) {
      req.reject(new Error(message));
    }
    this.pending.clear();
    this.workerStatus = {
      ...this.workerStatus,
      l2aState: 'error',
      l2aFallbackReason: message,
      l2bState: 'idle',
    };
    this.notify();
  }

  private async preloadPresetImage(relPath: string): Promise<void> {
    try {
      await this.getPresetImageBlob(relPath);
    } catch {
      // Non-fatal; will retry on demand if online
    }
  }

  async getPresetImageBlob(relPath: string): Promise<Blob> {
    const cached = this.presetBlobCache.get(relPath);
    if (cached) {
      return cached;
    }
    const url = new URL(relPath, this.baseUrl).toString();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PRESET_LOAD_TIMEOUT_MS);
    try {
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) {
        throw new Error(`Failed to load preset image (${res.status}).`);
      }
      const blob = await res.blob();
      this.presetBlobCache.set(relPath, blob);
      this.notify();
      return blob;
    } catch (err) {
      if (controller.signal.aborted) throw new Error('Loading the preset image timed out. Try again online.');
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  private sendAnalyzeToWorker(input: {
    text: string;
    qrPayload?: string | null;
    ocrText?: string | null;
  }): Promise<WorkerAnalyzeResult> {
    const worker = this.worker;
    if (!worker) {
      return Promise.reject(new Error('ML worker is not started.'));
    }

    const textLength = input.text.length + (input.qrPayload?.length ?? 0) + (input.ocrText?.length ?? 0);
    if (textLength > MAX_SCAN_TEXT_LENGTH) {
      return Promise.reject(new Error('Scan text exceeds the 50,000-character limit. Shorten the message or crop the image.'));
    }

    const requestId = `scan-${++this.reqCounter}-${Date.now()}`;
    return new Promise<WorkerAnalyzeResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.failWorker('Local analysis timed out. Reload the page and try a shorter message or a smaller image.');
      }, ML_SCAN_TIMEOUT_MS);
      this.pending.set(requestId, {
        resolve: (result) => {
          clearTimeout(timer);
          resolve(result);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
      const msg: WorkerRequestMessage = {
        type: 'analyze',
        payload: {
          requestId,
          text: input.text,
          qrPayload: input.qrPayload ?? null,
          ocrText: input.ocrText ?? null,
        },
      };
      try {
        worker.postMessage(msg);
      } catch {
        this.failWorker('The scan could not reach the local ML worker. Reload the page to try again.');
      }
    });
  }

  async analyzeText(text: string): Promise<FullScanOutput> {
    const netBefore = takeNetworkSnapshot();
    const analysis = await this.sendAnalyzeToWorker({ text });
    const networkDelta = computeNetworkDelta(netBefore);
    return {
      analysis,
      imageOutcome: null,
      networkDelta,
      notice: null,
    };
  }

  async analyzeImage(
    blob: Blob,
    supplementalText = '',
  ): Promise<FullScanOutput> {
    const netBefore = takeNetworkSnapshot();
    const imageOutcome = await scanImageBlobLocally(blob, this.ocr);
    this.notify();

    if (!imageOutcome.hasContent && supplementalText.trim().length === 0) {
      const networkDelta = computeNetworkDelta(netBefore);
      return {
        analysis: null,
        imageOutcome,
        networkDelta,
        notice: imageOutcome.notice,
      };
    }

    const analysis = await this.sendAnalyzeToWorker({
      text: supplementalText,
      qrPayload: imageOutcome.qrPayload,
      ocrText: imageOutcome.ocr.text,
    });
    const networkDelta = computeNetworkDelta(netBefore);

    return {
      analysis,
      imageOutcome,
      networkDelta,
      notice: imageOutcome.notice,
    };
  }

  async dispose(): Promise<void> {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    for (const req of this.pending.values()) {
      req.reject(new Error('The local ML worker was stopped.'));
    }
    this.pending.clear();
    await this.ocr.terminate();
    this.initialized = false;
  }
}
