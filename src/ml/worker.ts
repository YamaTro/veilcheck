/// <reference lib="webworker" />

import {
  AutoModel,
  BertTokenizer,
  env,
  type PreTrainedModel,
  type PreTrainedTokenizer,
} from '@huggingface/transformers';
import { extractFeatures } from '../core/features';
import { computeRiskScore, type TacticScores } from '../core/scoring';
import { configureSameOriginOrtWasm, Layer2ARunner } from './l2a';
import type {
  WorkerAnalyzePayload,
  WorkerEngineStatus,
  WorkerRequestMessage,
  WorkerResponseMessage,
} from './protocol';
import {
  computeTacticScoresFromEmbeddings,
  splitTextIntoSegments,
  TACTIC_DIMENSIONS,
  type AnchorEmbeddingMap,
  type TacticKey,
} from './tactics';

const DEFAULT_L2B_TIMEOUT_MS = 30_000;

const l2aRunner = new Layer2ARunner();
let l2bTokenizer: PreTrainedTokenizer | null = null;
let l2bModel: PreTrainedModel | null = null;
let anchorEmbeddings: AnchorEmbeddingMap | null = null;

let status: WorkerEngineStatus = {
  l2aState: 'idle',
  l2aMode: 'ts_fallback',
  l2aFallbackReason: null,
  l2aLoadMs: 0,
  l2bState: 'idle',
  l2bError: null,
  l2bLoadMs: 0,
};

function emit(message: WorkerResponseMessage): void {
  self.postMessage(message);
}

function updateStatus(patch: Partial<WorkerEngineStatus>): void {
  status = { ...status, ...patch };
  emit({ type: 'status', status });
}

function configureTransformersSameOrigin(baseUrl: string): void {
  const cleanBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;

  // Zero-Trust hard lock: never contact Hugging Face Hub or external CDNs.
  env.allowRemoteModels = false;
  env.allowLocalModels = true;
  env.localModelPath = `${cleanBase}models/`;
  env.useBrowserCache = false;
  if ('useWasmCache' in env) {
    (env as { useWasmCache?: boolean }).useWasmCache = false;
  }

  // Share the exact same single-threaded same-origin WASM binary as Layer 2A.
  configureSameOriginOrtWasm(cleanBase);
  const wasmCfg = env.backends?.onnx?.wasm;
  if (wasmCfg) {
    wasmCfg.numThreads = 1;
    wasmCfg.proxy = false;
    wasmCfg.wasmPaths = {
      mjs: `${cleanBase}ort/ort-wasm-simd-threaded.mjs`,
      wasm: `${cleanBase}ort/ort-wasm-simd-threaded.wasm`,
    };
  }
}

function meanPoolAndNormalize(
  lastHiddenState: { data: ArrayLike<number>; dims: readonly number[] },
  attentionMask: { data: ArrayLike<number | bigint> },
): Float32Array {
  const seqLen = lastHiddenState.dims[1] ?? 0;
  const hiddenSize = lastHiddenState.dims[2] ?? 0;
  const pooled = new Float32Array(hiddenSize);
  let maskSum = 0;

  for (let t = 0; t < seqLen; t += 1) {
    const m = Number(attentionMask.data[t] ?? 0);
    if (m <= 0) continue;
    maskSum += m;
    const base = t * hiddenSize;
    for (let d = 0; d < hiddenSize; d += 1) {
      pooled[d] += Number(lastHiddenState.data[base + d]) * m;
    }
  }

  const denom = Math.max(maskSum, 1e-9);
  let normSq = 0;
  for (let d = 0; d < hiddenSize; d += 1) {
    pooled[d] /= denom;
    normSq += pooled[d] * pooled[d];
  }
  const norm = Math.sqrt(normSq);
  if (norm > 1e-12) {
    for (let d = 0; d < hiddenSize; d += 1) {
      pooled[d] /= norm;
    }
  }
  return pooled;
}

async function embedSingleText(
  tokenizer: PreTrainedTokenizer,
  model: PreTrainedModel,
  text: string,
): Promise<Float32Array> {
  const encoded = tokenizer(text, {
    padding: true,
    truncation: true,
  });
  const outputs = (await model(encoded)) as {
    last_hidden_state?: { data: ArrayLike<number>; dims: readonly number[] };
    token_embeddings?: { data: ArrayLike<number>; dims: readonly number[] };
  };
  const hidden = outputs.last_hidden_state ?? outputs.token_embeddings;
  if (!hidden) {
    throw new Error('MiniLM model did not emit last_hidden_state tensor.');
  }
  const mask = encoded.attention_mask as unknown as {
    data: ArrayLike<number | bigint>;
  };
  return meanPoolAndNormalize(hidden, mask);
}

async function buildAnchorEmbeddings(
  tokenizer: PreTrainedTokenizer,
  model: PreTrainedModel,
): Promise<AnchorEmbeddingMap> {
  const map = {} as Record<TacticKey, Float32Array[]>;
  for (const dim of TACTIC_DIMENSIONS) {
    const vectors: Float32Array[] = [];
    for (const phrase of dim.anchors) {
      vectors.push(await embedSingleText(tokenizer, model, phrase));
    }
    map[dim.key] = vectors;
  }
  return map;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${Math.round(timeoutMs / 1000)}s`));
    }, timeoutMs);

    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

async function initLayer2B(baseUrl: string, timeoutMs: number): Promise<void> {
  updateStatus({ l2bState: 'loading', l2bError: null });
  const t0 = performance.now();

  try {
    configureTransformersSameOrigin(baseUrl);

    const cleanBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
    const loadPipeline = async () => {
      // Fetch tokenizer JSON explicitly from same-origin public/models/ and construct BertTokenizer
      // directly so Transformers.js v4 never probes remote metadata when allowRemoteModels=false.
      const [tokenizerJsonRes, tokenizerConfigRes, model] = await Promise.all([
        fetch(`${cleanBase}models/all-MiniLM-L6-v2/tokenizer.json`),
        fetch(`${cleanBase}models/all-MiniLM-L6-v2/tokenizer_config.json`),
        AutoModel.from_pretrained('all-MiniLM-L6-v2', {
          dtype: 'q8',
          device: 'wasm',
          local_files_only: true,
        }),
      ]);
      if (!tokenizerJsonRes.ok) {
        throw new Error(`Failed to fetch tokenizer.json (HTTP ${tokenizerJsonRes.status})`);
      }
      if (!tokenizerConfigRes.ok) {
        throw new Error(
          `Failed to fetch tokenizer_config.json (HTTP ${tokenizerConfigRes.status})`,
        );
      }
      const [tokenizerJson, tokenizerConfig] = await Promise.all([
        tokenizerJsonRes.json(),
        tokenizerConfigRes.json(),
      ]);
      const tokenizer = new BertTokenizer(tokenizerJson, tokenizerConfig);
      const anchors = await buildAnchorEmbeddings(tokenizer, model);
      return { tokenizer, model, anchors };
    };

    const loaded = await withTimeout(
      loadPipeline(),
      timeoutMs,
      'Layer 2B MiniLM model load',
    );
    l2bTokenizer = loaded.tokenizer;
    l2bModel = loaded.model;
    anchorEmbeddings = loaded.anchors;

    updateStatus({
      l2bState: 'ready',
      l2bError: null,
      l2bLoadMs: Math.round(performance.now() - t0),
    });
  } catch (err) {
    l2bTokenizer = null;
    l2bModel = null;
    anchorEmbeddings = null;
    updateStatus({
      l2bState: 'fallback',
      l2bError:
        err instanceof Error
          ? err.message
          : 'Layer 2B MiniLM unavailable; running in Fast Forensic mode (L1+L2A).',
      l2bLoadMs: Math.round(performance.now() - t0),
    });
  }
}

async function handleInit(baseUrl: string, l2bTimeoutMs: number): Promise<void> {
  updateStatus({ l2aState: 'loading', l2bState: 'loading' });

  try {
    configureTransformersSameOrigin(baseUrl);
    const l2aInfo = await l2aRunner.init(baseUrl);
    updateStatus({
      l2aState: 'ready',
      l2aMode: l2aInfo.mode,
      l2aFallbackReason: l2aInfo.fallbackReason,
      l2aLoadMs: l2aInfo.loadMs,
    });
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'Failed to initialize Layer 2A.';
    updateStatus({
      l2aState: 'error',
      l2aFallbackReason: message,
    });
    emit({ type: 'error', requestId: null, message });
    return;
  }

  // Load Layer 2B asynchronously; Layer 1 + Layer 2A can already serve scans immediately
  void initLayer2B(baseUrl, l2bTimeoutMs);
}

async function handleAnalyze(payload: WorkerAnalyzePayload): Promise<void> {
  const tStart = performance.now();

  if (status.l2aState !== 'ready') {
    emit({
      type: 'error',
      requestId: payload.requestId,
      message: 'Forensic engine is still initializing. Please try again in a moment.',
    });
    return;
  }

  try {
    // Layer 1: Deterministic forensics + 34-dim feature vector
    const tL1 = performance.now();
    const features = extractFeatures({
      text: payload.text,
      qrPayload: payload.qrPayload,
      ocrText: payload.ocrText,
    });
    const l1Ms = Math.round((performance.now() - tL1) * 100) / 100;

    // Layer 2A: Structural Logistic Regression (ONNX Runtime Web or R3 pure-TS fallback)
    const tL2A = performance.now();
    const l2aOut = await l2aRunner.predictRawOnnxProbability(features.vector);
    const l2aMs = Math.round((performance.now() - tL2A) * 100) / 100;

    if (l2aOut.mode !== status.l2aMode) {
      updateStatus({
        l2aMode: l2aOut.mode,
        l2aFallbackReason: l2aRunner.getFallbackReason(),
      });
    }

    // Layer 2B: MiniLM 5-dimension psychological tactic cosine scoring (graceful null fallback)
    const tL2B = performance.now();
    let tactics: TacticScores | null = null;
    if (l2bTokenizer && l2bModel && anchorEmbeddings) {
      const semanticInput = features.debug.normalization.deobfuscatedText.trim();
      const segments = splitTextIntoSegments(semanticInput, 6);
      if (segments.length > 0) {
        const segVecs: Float32Array[] = [];
        for (const seg of segments) {
          segVecs.push(await embedSingleText(l2bTokenizer, l2bModel, seg));
        }
        tactics = computeTacticScoresFromEmbeddings(segVecs, anchorEmbeddings);
      }
    }
    const l2bMs = Math.round((performance.now() - tL2B) * 100) / 100;

    // Layer 3: Attack chain graph + Bayesian log-odds + 20-model bootstrap uncertainty
    const tL3 = performance.now();
    const scoring = computeRiskScore({
      features,
      model: l2aRunner.getWeights(),
      bootstrap: l2aRunner.getBootstrap(),
      tactics,
      l2aOnnxProbability: l2aOut.rawOnnxProbability,
    });
    const l3Ms = Math.round((performance.now() - tL3) * 100) / 100;

    const totalMs = Math.round((performance.now() - tStart) * 100) / 100;

    emit({
      type: 'result',
      result: {
        requestId: payload.requestId,
        features,
        scoring,
        tactics,
        l2aMode: l2aOut.mode,
        l2bLoaded: tactics !== null,
        timings: {
          l1Ms,
          l2aMs,
          l2bMs,
          l3Ms,
          totalMs,
        },
      },
    });
  } catch (err) {
    emit({
      type: 'error',
      requestId: payload.requestId,
      message: err instanceof Error ? err.message : 'Scan failed inside ML worker.',
    });
  }
}

self.onmessage = (event: MessageEvent<WorkerRequestMessage>) => {
  const msg = event.data;
  if (!msg) return;

  if (msg.type === 'init') {
    void handleInit(msg.baseUrl, msg.l2bTimeoutMs ?? DEFAULT_L2B_TIMEOUT_MS);
  } else if (msg.type === 'analyze') {
    void handleAnalyze(msg.payload);
  }
};
