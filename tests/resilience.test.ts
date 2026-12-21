import { afterEach, describe, expect, it, vi } from 'vitest';
import { createWorker } from 'tesseract.js';
import { decodeImageBlobToCanvas, SameOriginOcrEngine, validateImageBlob } from '../src/core/ocr';
import { VeilCheckEngine } from '../src/ml/engine';
import type { WorkerRequestMessage, WorkerResponseMessage } from '../src/ml/protocol';

vi.mock('tesseract.js', () => ({
  createWorker: vi.fn(),
  OEM: { LSTM_ONLY: 1 },
}));

class LocalWorker {
  static current: LocalWorker;
  readonly postMessage = vi.fn<(message: WorkerRequestMessage) => void>();
  readonly terminate = vi.fn();
  onmessage?: (event: MessageEvent<WorkerResponseMessage>) => void;

  constructor() {
    LocalWorker.current = this;
  }

  markReady() {
    this.onmessage?.(new MessageEvent<WorkerResponseMessage>('message', {
      data: {
        type: 'status',
        status: {
          l2aState: 'ready', l2aMode: 'onnx', l2aLoadMs: 1, l2aFallbackReason: null,
          l2bState: 'ready', l2bLoadMs: 2, l2bError: null,
        },
      },
    }));
  }
}

function stubOcr() {
  const worker = { terminate: vi.fn().mockResolvedValue(undefined), recognize: vi.fn() };
  vi.mocked(createWorker).mockResolvedValue(worker as unknown as Awaited<ReturnType<typeof createWorker>>);
  return worker;
}

afterEach(() => {
  vi.mocked(createWorker).mockReset();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('local scan readiness and request failures', () => {
  it('requires every configured preset image before reporting Offline Ready', async () => {
    stubOcr();
    vi.stubGlobal('window', { location: { origin: 'https://veilcheck.example' } });
    vi.stubGlobal('Worker', LocalWorker);
    const fetch = vi.fn()
      .mockResolvedValueOnce(new Response('image one'))
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(new Response('image two'));
    vi.stubGlobal('fetch', fetch);

    const engine = new VeilCheckEngine();
    engine.start(['one.png', 'two.png']);
    LocalWorker.current.markReady();
    await vi.waitFor(() => expect(engine.getReadiness().ocrState).toBe('ready'));
    expect(engine.getReadiness().offlineReady).toBe(false);
    await engine.getPresetImageBlob('two.png');
    expect(engine.getReadiness().offlineReady).toBe(true);
    await engine.getPresetImageBlob('one.png');
    expect(fetch).toHaveBeenCalledTimes(3);
    await engine.dispose();
  });

  it('rejects text above the input ceiling before posting to the worker', async () => {
    stubOcr();
    vi.stubGlobal('Worker', LocalWorker);
    const engine = new VeilCheckEngine();
    engine.start();
    await expect(engine.analyzeText('a'.repeat(50_001))).rejects.toThrow('50,000-character limit');
    expect(LocalWorker.current.postMessage).toHaveBeenCalledTimes(1);
    await engine.dispose();
  });

  it('rejects the pending scan and resets readiness when the ML worker stalls', async () => {
    vi.useFakeTimers();
    stubOcr();
    vi.stubGlobal('Worker', LocalWorker);
    const engine = new VeilCheckEngine();
    engine.start();
    LocalWorker.current.markReady();

    const result = expect(engine.analyzeText('a'.repeat(50_000))).rejects.toThrow('timed out');
    expect(LocalWorker.current.postMessage).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(30_000);
    await result;
    expect(LocalWorker.current.terminate).toHaveBeenCalledOnce();
    expect(engine.getReadiness().worker.l2aState).toBe('error');
    expect(engine.getReadiness().offlineReady).toBe(false);
    await engine.dispose();
  });

  it('reports a worker construction failure as an engine error', () => {
    vi.stubGlobal('Worker', class {
      constructor() { throw new Error('Worker unavailable'); }
    });
    const engine = new VeilCheckEngine();
    expect(() => engine.start()).not.toThrow();
    expect(engine.getReadiness().worker.l2aState).toBe('error');
  });
});

describe('local image and OCR failures', () => {
  it('rejects empty, unsupported, and oversized files before decoding', () => {
    expect(() => validateImageBlob(new Blob())).toThrow('empty');
    expect(() => validateImageBlob(new Blob(['sample'], { type: 'text/plain' }))).toThrow('image file');
    const bytes = new Uint8Array(16 * 1024 * 1024);
    expect(() => validateImageBlob(new Blob([bytes], { type: 'image/png' }))).not.toThrow();
    expect(() => validateImageBlob(new Blob([bytes, 'a'], { type: 'image/png' }))).toThrow('16 MiB');
  });

  it('rejects an oversized decoded frame before allocating a canvas', async () => {
    const revoke = vi.spyOn(URL, 'revokeObjectURL');
    const createElement = vi.fn();
    vi.stubGlobal('document', { createElement });
    vi.stubGlobal('Image', class {
      naturalWidth = 4001;
      naturalHeight = 4000;
      onload?: () => void;
      set src(_url: string) { this.onload?.(); }
    });
    await expect(decodeImageBlobToCanvas(new Blob(['sample'], { type: 'image/png' })))
      .rejects.toThrow('16 megapixels');
    expect(createElement).not.toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledOnce();
  });

  it('settles when Tesseract reports a failed language load and never resolves creation', async () => {
    vi.mocked(createWorker).mockImplementation((_lang, _oem, options) => {
      options?.errorHandler?.('language load failed');
      return new Promise(() => {});
    });
    const ocr = new SameOriginOcrEngine();
    await expect(ocr.preload('https://veilcheck.example/')).rejects.toThrow('language load failed');
    expect(ocr.getState().state).toBe('error');
  });

  it('ends stalled recognition and allows a new OCR worker on retry', async () => {
    vi.useFakeTimers();
    const stalled = stubOcr();
    stalled.recognize.mockImplementation(() => new Promise(() => {}));
    const ocr = new SameOriginOcrEngine();
    await ocr.preload();

    const result = ocr.recognize(new Blob(['sample']));
    await vi.advanceTimersByTimeAsync(30_000);
    await expect(result).resolves.toMatchObject({ succeeded: false, errorMessage: expect.stringContaining('timed out') });
    expect(stalled.terminate).toHaveBeenCalledOnce();
    expect(ocr.getState().state).toBe('error');

    const recovered = stubOcr();
    recovered.recognize.mockResolvedValue({ data: { text: 'Sample parcel notice', confidence: 95 } });
    await expect(ocr.recognize(new Blob(['sample']))).resolves.toMatchObject({ succeeded: true, text: 'Sample parcel notice' });
    expect(ocr.getState().state).toBe('ready');
    await ocr.terminate();
  });
});
