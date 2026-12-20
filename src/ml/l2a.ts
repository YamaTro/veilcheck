import * as ort from 'onnxruntime-web/webgpu';
import {
  calibrateOnnxProbability,
  predictL2AFromWeights,
  type L2ABootstrapModel,
  type L2APrediction,
  type L2AWeightsModel,
} from '../core/scoring';
import type { L2AInferenceMode } from './protocol';

export interface LoadedL2AArtifacts {
  readonly weights: L2AWeightsModel;
  readonly bootstrap: L2ABootstrapModel;
}

/**
 * Extracts the positive-class (index 1) probability from scikit-learn ONNX outputs
 * exported with `zipmap=False` (outputs: [label, probabilities[1, 2]]).
 */
export function extractPositiveProbabilityFromOnnxOutputs(
  outputs: Readonly<Record<string, { data: ArrayLike<number | bigint> }>>,
): number {
  const probTensor =
    outputs.probabilities ??
    outputs.output_probability ??
    Object.values(outputs).find((t) => t.data.length >= 2);

  if (!probTensor || probTensor.data.length < 2) {
    throw new Error('ONNX output did not contain expected 2-class probabilities tensor.');
  }

  const positiveProb = Number(probTensor.data[1]);
  if (!Number.isFinite(positiveProb)) {
    throw new Error('ONNX returned non-finite probability.');
  }
  return Math.max(0, Math.min(1, positiveProb));
}

/**
 * Configures ONNX Runtime Web strictly for single-threaded same-origin WASM execution
 * (zero SharedArrayBuffer / COOP-COEP requirement, zero CDN fetch).
 */
export function configureSameOriginOrtWasm(baseUrl: string): void {
  const cleanBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
  ort.env.wasm.numThreads = 1;
  ort.env.wasm.proxy = false;
  ort.env.wasm.wasmPaths = {
    mjs: `${cleanBase}ort/ort-wasm-simd-threaded.mjs`,
    wasm: `${cleanBase}ort/ort-wasm-simd-threaded.wasm`,
  };
}

/**
 * Layer 2A structural model runner.
 * Runs `public/models/l2a_model.onnx` on shared same-origin ONNX Runtime Web WASM,
 * and seamlessly falls back to pure-TS dot-product (`l2a_weights.json`, R3) if ONNX init fails.
 */
export class Layer2ARunner {
  private weights: L2AWeightsModel | null = null;
  private bootstrap: L2ABootstrapModel | null = null;
  private session: ort.InferenceSession | null = null;
  private inputName = 'float_input';
  private mode: L2AInferenceMode = 'ts_fallback';
  private fallbackReason: string | null = null;

  getMode(): L2AInferenceMode {
    return this.mode;
  }

  getFallbackReason(): string | null {
    return this.fallbackReason;
  }

  getWeights(): L2AWeightsModel {
    if (!this.weights) {
      throw new Error('Layer 2A weights have not been loaded yet.');
    }
    return this.weights;
  }

  getBootstrap(): L2ABootstrapModel | null {
    return this.bootstrap;
  }

  async init(baseUrl: string): Promise<{
    mode: L2AInferenceMode;
    fallbackReason: string | null;
    loadMs: number;
  }> {
    const t0 = performance.now();
    const cleanBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
    const modelsBase = `${cleanBase}models/`;

    const [weightsRes, bootstrapRes] = await Promise.all([
      fetch(`${modelsBase}l2a_weights.json`),
      fetch(`${modelsBase}l2a_bootstrap.json`),
    ]);

    if (!weightsRes.ok) {
      throw new Error(`Failed to fetch l2a_weights.json (HTTP ${weightsRes.status})`);
    }
    if (!bootstrapRes.ok) {
      throw new Error(`Failed to fetch l2a_bootstrap.json (HTTP ${bootstrapRes.status})`);
    }

    this.weights = (await weightsRes.json()) as L2AWeightsModel;
    this.bootstrap = (await bootstrapRes.json()) as L2ABootstrapModel;

    // Attempt ONNX Runtime Web session using shared single-threaded same-origin WASM
    try {
      configureSameOriginOrtWasm(cleanBase);
      const onnxRes = await fetch(`${modelsBase}l2a_model.onnx`);
      if (!onnxRes.ok) {
        throw new Error(`Failed to fetch l2a_model.onnx (HTTP ${onnxRes.status})`);
      }
      const onnxBytes = new Uint8Array(await onnxRes.arrayBuffer());
      const session = await ort.InferenceSession.create(onnxBytes, {
        executionProviders: ['wasm'],
      });

      this.inputName = session.inputNames[0] ?? 'float_input';

      // Parity smoke check against pure-TS weights before enabling ONNX mode
      const probe = new Array<number>(this.weights.coef.length).fill(0);
      const tensor = new ort.Tensor('float32', Float32Array.from(probe), [
        1,
        probe.length,
      ]);
      const outputs = await session.run({ [this.inputName]: tensor });
      const rawProb = extractPositiveProbabilityFromOnnxOutputs(
        outputs as unknown as Record<string, { data: ArrayLike<number | bigint> }>,
      );
      const onnxPred = calibrateOnnxProbability(rawProb, this.weights);
      const tsPred = predictL2AFromWeights(probe, this.weights);
      if (Math.abs(onnxPred.probability - tsPred.probability) > 1e-3) {
        throw new Error(
          `ONNX/TS parity mismatch (${onnxPred.probability} vs ${tsPred.probability})`,
        );
      }

      this.session = session;
      this.mode = 'onnx';
      this.fallbackReason = null;
    } catch (err) {
      this.session = null;
      this.mode = 'ts_fallback';
      this.fallbackReason =
        err instanceof Error ? err.message : 'ONNX session unavailable; using pure-TS fallback (R3)';
    }

    return {
      mode: this.mode,
      fallbackReason: this.fallbackReason,
      loadMs: Math.round((performance.now() - t0) * 10) / 10,
    };
  }

  /**
   * Predicts Layer 2A raw ONNX probability (when in ONNX mode) or returns null
   * so Layer 3 uses pure-TS weights fallback seamlessly.
   */
  async predictRawOnnxProbability(vector: readonly number[]): Promise<{
    rawOnnxProbability: number | null;
    prediction: L2APrediction;
    mode: L2AInferenceMode;
  }> {
    const weights = this.getWeights();
    if (this.session && this.mode === 'onnx') {
      try {
        const tensor = new ort.Tensor('float32', Float32Array.from(vector), [
          1,
          vector.length,
        ]);
        const outputs = await this.session.run({ [this.inputName]: tensor });
        const rawProb = extractPositiveProbabilityFromOnnxOutputs(
          outputs as unknown as Record<string, { data: ArrayLike<number | bigint> }>,
        );
        return {
          rawOnnxProbability: rawProb,
          prediction: calibrateOnnxProbability(rawProb, weights),
          mode: 'onnx',
        };
      } catch (err) {
        // Degrade safely to pure-TS matrix/dot-product without failing the scan
        this.session = null;
        this.mode = 'ts_fallback';
        this.fallbackReason =
          err instanceof Error ? err.message : 'ONNX runtime error; switched to pure-TS fallback';
      }
    }

    return {
      rawOnnxProbability: null,
      prediction: predictL2AFromWeights(vector, weights),
      mode: 'ts_fallback',
    };
  }
}
