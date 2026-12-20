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

    return {
      worker: this.workerStatus,
      ocrState: ocrInfo.state,
      ocrError: ocrInfo.error,
      ocrLoadMs: ocrInfo.loadMs,
      presetImageCached: this.presetBlobCache.size > 0,
      offlineReady: l2aReady && l2bDone && ocrReady,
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

    // 1. Start dedicated ML Web Worker (Layer 1 + 2A + 2B + 3)
    this.worker = new Worker(new URL('./worker.ts', import.meta.url), {
      type: 'module',
    });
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
      for (const [, req] of this.pending) {
        req.reject(new Error(message));
      }
      this.pending.clear();
      this.workerStatus = {
        ...this.workerStatus,
        l2aState: 'error',
        l2aFallbackReason: message,
      };
      this.notify();
    };

    const initMsg: WorkerRequestMessage = {
      type: 'init',
      baseUrl: this.baseUrl,
    };
    this.worker.postMessage(initMsg);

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

  private async preloadPresetImage(relPath: string): Promise<void> {
    try {
      const url = new URL(relPath, this.baseUrl).toString();
      const res = await fetch(url);
      if (res.ok) {
        const blob = await res.blob();
        this.presetBlobCache.set(relPath, blob);
        this.notify();
      }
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
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`Failed to load preset image (${res.status})`);
    }
    const blob = await res.blob();
    this.presetBlobCache.set(relPath, blob);
    return blob;
  }

  private sendAnalyzeToWorker(input: {
    text: string;
    qrPayload?: string | null;
    ocrText?: string | null;
  }): Promise<WorkerAnalyzeResult> {
    if (!this.worker) {
      return Promise.reject(new Error('ML worker is not started.'));
    }

    const requestId = `scan-${++this.reqCounter}-${Date.now()}`;
    return new Promise<WorkerAnalyzeResult>((resolve, reject) => {
      this.pending.set(requestId, { resolve, reject });
      const msg: WorkerRequestMessage = {
        type: 'analyze',
        payload: {
          requestId,
          text: input.text,
          qrPayload: input.qrPayload ?? null,
          ocrText: input.ocrText ?? null,
        },
      };
      this.worker!.postMessage(msg);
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
    await this.ocr.terminate();
    this.pending.clear();
    this.initialized = false;
  }
}
