import type { TacticScores } from '../core/scoring';

export type TacticKey = keyof TacticScores;

export interface TacticDimensionMeta {
  readonly key: TacticKey;
  readonly label: string;
  readonly shortLabel: string;
  readonly description: string;
  readonly anchors: readonly string[];
}

/**
 * 5 psychological manipulation tactic dimensions (DESIGN.md §2, Layer 2B).
 * Anchor phrases are embedded once at MiniLM startup and compared via cosine similarity
 * against normalized message segments.
 */
export const TACTIC_DIMENSIONS: readonly TacticDimensionMeta[] = [
  {
    key: 'urgency',
    label: 'Urgency & Threat',
    shortLabel: 'Urgency',
    description: 'Artificial deadlines, threats of suspension, arrest, or immediate loss',
    anchors: [
      'Act immediately or your account will be permanently suspended within hours',
      'Final warning: respond right now to avoid legal action, penalty, or automatic debit',
      'Your access window closes tonight unless you take urgent action immediately',
    ],
  },
  {
    key: 'isolation',
    label: 'Off-Platform Isolation',
    shortLabel: 'Isolation',
    description: 'Diverting the victim away from official channels to private chat or unofficial desks',
    anchors: [
      'Do not reply here; message our private coordinator directly on Telegram or WhatsApp',
      'Contact our unofficial private desk off-platform instead of the official website',
      'Scan this QR code or tap this private link to continue outside the official app',
    ],
  },
  {
    key: 'authority',
    label: 'Authority Impersonation',
    shortLabel: 'Authority',
    description: 'Impersonating banks, security desks, couriers, tech support, or official agencies',
    anchors: [
      'Official security alert from your bank, PayPal, Apple, or Amazon fraud department',
      'Final delivery notice from express customs courier regarding an unpaid parcel fee',
      'Critical account compliance notice from our official support recovery officer',
    ],
  },
  {
    key: 'excessiveReward',
    label: 'Excessive Reward / Lure',
    shortLabel: 'Reward',
    description: 'Unrealistic daily pay, easy remote tasks, guaranteed money, or sudden prizes',
    anchors: [
      'Earn guaranteed high daily pay working just 30 minutes from your smartphone, no experience needed',
      'Congratulations, you were randomly selected to claim a free cash or crypto reward prize',
      'Same-day high income remote task opportunity with instant payout and limited slots',
    ],
  },
  {
    key: 'personalInfo',
    label: 'Credential & Payment Harvest',
    shortLabel: 'Harvest',
    description: 'Demanding passwords, PINs, OTP codes, ID photos, seed phrases, or upfront fees',
    anchors: [
      'Enter your credit card details, bank account number, password, or PIN to verify',
      'Send photos of your government ID card and provide your one-time verification code',
      'Connect your crypto recovery seed phrase or pay a small upfront fee to unlock payout',
    ],
  },
] as const;

export const TACTIC_KEYS: readonly TacticKey[] = TACTIC_DIMENSIONS.map((d) => d.key);

/**
 * Calibration bounds mapping MiniLM cosine similarity into [0, 1].
 * Unrelated/benign English sentences typically score <= 0.24; strong tactic matches score 0.45-0.75.
 */
export const COSINE_FLOOR = 0.20;
export const COSINE_CEIL = 0.62;

function clamp01(v: number): number {
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(1, v));
}

/**
 * Computes cosine similarity between two equal-length vectors.
 * Handles both L2-normalized and unnormalized inputs safely.
 */
export function cosineSimilarity(
  a: ArrayLike<number>,
  b: ArrayLike<number>,
): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;

  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i += 1) {
    const va = a[i];
    const vb = b[i];
    dot += va * vb;
    normA += va * va;
    normB += vb * vb;
  }

  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (!Number.isFinite(denom) || denom <= 1e-12) {
    return 0;
  }
  return Math.max(-1, Math.min(1, dot / denom));
}

/**
 * Splits message text into bounded semantic segments for sentence-level tactic scoring.
 * Preserves full context for short texts while preventing long messages from diluting tactic hits.
 */
export function splitTextIntoSegments(text: string, maxSegments = 8): string[] {
  const cleaned = text.replace(/\s+/g, ' ').trim();
  if (cleaned.length === 0) {
    return [];
  }

  const rawParts = cleaned
    .split(/(?<=[.!?。\n;])\s+|\n+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 8);

  const segments: string[] = [];
  // Include a capped summary of the full text so cross-clause context is captured
  segments.push(cleaned.slice(0, 420));

  for (const part of rawParts) {
    if (segments.length >= maxSegments) break;
    if (part !== segments[0] && part.length >= 12) {
      segments.push(part.slice(0, 280));
    }
  }
  return segments;
}

/**
 * Maps a raw cosine similarity into calibrated [0, 1] tactic intensity.
 */
export function calibrateCosineToTacticScore(cosine: number): number {
  const scaled = (cosine - COSINE_FLOOR) / (COSINE_CEIL - COSINE_FLOOR);
  return Math.round(clamp01(scaled) * 10000) / 10000;
}

export type AnchorEmbeddingMap = Readonly<Record<TacticKey, readonly Float32Array[]>>;

/**
 * Scores all 5 manipulation tactics from precomputed segment embeddings and anchor embeddings.
 * Uses max-over-segments of the top anchor match (blended 80% max + 20% mean of anchors for stability).
 */
export function computeTacticScoresFromEmbeddings(
  segmentEmbeddings: readonly ArrayLike<number>[],
  anchorEmbeddings: AnchorEmbeddingMap,
): TacticScores {
  if (segmentEmbeddings.length === 0) {
    return {
      urgency: 0,
      isolation: 0,
      authority: 0,
      excessiveReward: 0,
      personalInfo: 0,
    };
  }

  const out: Record<TacticKey, number> = {
    urgency: 0,
    isolation: 0,
    authority: 0,
    excessiveReward: 0,
    personalInfo: 0,
  };

  for (const key of TACTIC_KEYS) {
    const anchors = anchorEmbeddings[key];
    if (!anchors || anchors.length === 0) {
      out[key] = 0;
      continue;
    }

    let bestSegmentSim = -1;
    for (const seg of segmentEmbeddings) {
      let maxAnchor = -1;
      let sumAnchor = 0;
      for (const anchor of anchors) {
        const sim = cosineSimilarity(seg, anchor);
        if (sim > maxAnchor) maxAnchor = sim;
        sumAnchor += sim;
      }
      const meanAnchor = sumAnchor / anchors.length;
      const blended = 0.8 * maxAnchor + 0.2 * meanAnchor;
      if (blended > bestSegmentSim) {
        bestSegmentSim = blended;
      }
    }

    out[key] = calibrateCosineToTacticScore(bestSegmentSim);
  }

  return out;
}
