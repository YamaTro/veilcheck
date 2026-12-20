import type { FeatureExtractionResult } from '../core/types';
import type { RiskScoringResult, TacticScores } from '../core/scoring';

export type L2AInferenceMode = 'onnx' | 'ts_fallback';

export type SubsystemState = 'idle' | 'loading' | 'ready' | 'fallback' | 'error';

export interface WorkerEngineStatus {
  readonly l2aState: SubsystemState;
  readonly l2aMode: L2AInferenceMode;
  readonly l2aFallbackReason: string | null;
  readonly l2aLoadMs: number;
  readonly l2bState: SubsystemState;
  readonly l2bError: string | null;
  readonly l2bLoadMs: number;
}

export interface ScanTimings {
  readonly l1Ms: number;
  readonly l2aMs: number;
  readonly l2bMs: number;
  readonly l3Ms: number;
  readonly totalMs: number;
}

export interface WorkerAnalyzePayload {
  readonly requestId: string;
  readonly text: string;
  readonly qrPayload?: string | null;
  readonly ocrText?: string | null;
}

export interface WorkerAnalyzeResult {
  readonly requestId: string;
  readonly features: FeatureExtractionResult;
  readonly scoring: RiskScoringResult;
  readonly tactics: TacticScores | null;
  readonly l2aMode: L2AInferenceMode;
  readonly l2bLoaded: boolean;
  readonly timings: ScanTimings;
}

export type WorkerRequestMessage =
  | {
      readonly type: 'init';
      readonly baseUrl: string;
      readonly l2bTimeoutMs?: number;
    }
  | {
      readonly type: 'analyze';
      readonly payload: WorkerAnalyzePayload;
    };

export type WorkerResponseMessage =
  | {
      readonly type: 'status';
      readonly status: WorkerEngineStatus;
    }
  | {
      readonly type: 'result';
      readonly result: WorkerAnalyzeResult;
    }
  | {
      readonly type: 'error';
      readonly requestId: string | null;
      readonly message: string;
    };
