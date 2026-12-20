import { useEffect, useState } from 'react';
import { formatLastScanNetwork, type NetworkDelta } from '../../core/network';
import type { RiskLevel, RiskScoringResult } from '../../core/scoring';
import {
  evaluateStressOutcome,
  generateAdversarialVariants,
  STRESS_ATTACK_SPECS,
  type AdversarialVariant,
  type StressOutcomeEvaluation,
} from '../../core/stressTest';
import type { VeilCheckEngine } from '../../ml/engine';

interface StressTestPanelProps {
  readonly engine: VeilCheckEngine;
  readonly sourceText: string;
  readonly baselineScoring: RiskScoringResult | null;
  readonly disabled: boolean;
  readonly onInspectVariant: (obfuscatedText: string) => void;
}

interface StressRowResult {
  readonly variant: AdversarialVariant;
  readonly score: number;
  readonly halfWidth: number;
  readonly riskLevel: RiskLevel;
  readonly evaluation: StressOutcomeEvaluation;
  readonly totalMs: number;
}

export function StressTestPanel({
  engine,
  sourceText,
  baselineScoring,
  disabled,
  onInspectVariant,
}: StressTestPanelProps) {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rows, setRows] = useState<StressRowResult[]>([]);
  const [sweepNetwork, setSweepNetwork] = useState<NetworkDelta | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Clear stale stress results when the input text changes
  useEffect(() => {
    setRows([]);
    setSweepNetwork(null);
    setError(null);
  }, [sourceText]);

  const trimmed = sourceText.trim();

  async function handleRunStressTest() {
    if (!trimmed) {
      setError('Analyze or paste a message first to run the 6-attack adversarial stress test.');
      return;
    }

    setRunning(true);
    setError(null);
    setRows([]);

    try {
      let baseScore = baselineScoring?.score;
      let baseRisk = baselineScoring?.riskLevel;
      let totalNetReqs = 0;
      let totalNetBytes = 0;

      if (baseScore === undefined || baseRisk === undefined) {
        const baseOut = await engine.analyzeText(trimmed);
        if (!baseOut.analysis) {
          throw new Error('Could not compute baseline risk score.');
        }
        baseScore = baseOut.analysis.scoring.score;
        baseRisk = baseOut.analysis.scoring.riskLevel;
        totalNetReqs += baseOut.networkDelta.requests;
        totalNetBytes += baseOut.networkDelta.bytes;
      }

      const variants = generateAdversarialVariants(trimmed);
      const nextRows: StressRowResult[] = [];

      for (const variant of variants) {
        const out = await engine.analyzeText(variant.transformedText);
        totalNetReqs += out.networkDelta.requests;
        totalNetBytes += out.networkDelta.bytes;

        if (!out.analysis) continue;
        const sc = out.analysis.scoring;
        const evaluation = evaluateStressOutcome(
          baseScore,
          baseRisk,
          sc.score,
          sc.riskLevel,
        );

        nextRows.push({
          variant,
          score: sc.score,
          halfWidth: sc.uncertainty.halfWidth,
          riskLevel: sc.riskLevel,
          evaluation,
          totalMs: out.analysis.timings.totalMs,
        });
      }

      setRows(nextRows);
      setSweepNetwork({
        requests: totalNetReqs,
        bytes: totalNetBytes,
        urls: [],
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Stress test failed.');
    } finally {
      setRunning(false);
    }
  }

  const preservedCount = rows.filter(
    (r) =>
      r.evaluation.status === 'preserved' ||
      r.evaluation.status === 'stable_benign' ||
      r.evaluation.status === 'anomaly_flagged',
  ).length;

  return (
    <section className="vc-panel" aria-label="Adversarial evasion stress test">
      <div className="vc-panel-head">
        <div>
          <h2>Adversarial Evasion Stress Test</h2>
          <p className="vc-panel-sub">
            Applies 6 obfuscation attacks locally to your current message and re-scans every variant to prove score resilience
          </p>
        </div>
        <button
          type="button"
          className="vc-btn-primary"
          disabled={disabled || running || trimmed.length === 0}
          onClick={() => void handleRunStressTest()}
        >
          {running ? 'Running 6 local attacks...' : 'Run 6-Attack Stress Test'}
        </button>
      </div>

      {error && <div className="vc-banner err">{error}</div>}

      {rows.length === 0 ? (
        <div className="vc-stress-intro">
          <p>
            Scammers routinely disguise keywords with Cyrillic lookalikes, invisible zero-width spaces, leetspeak, dot splits, soft euphemisms, and spoofed URLs. Click{' '}
            <strong>Run 6-Attack Stress Test</strong> to mutate the current message and verify whether VeilCheck holds its verdict.
          </p>
          <div className="vc-attack-chips">
            {STRESS_ATTACK_SPECS.map((spec) => (
              <div key={spec.id} className="vc-attack-chip">
                <strong>{spec.name}</strong>
                <span>{spec.layerTested}</span>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <>
          <div className="vc-stress-summary">
            <div className="vc-stress-kpi">
              <span className="vc-stress-kpi-num">
                {preservedCount} / {rows.length}
              </span>
              <span className="vc-stress-kpi-label">
                {baselineScoring?.riskLevel === 'low'
                  ? 'Benign / Injected-Anomaly Behaved as Expected'
                  : 'Evasion Attacks Defeated'}
              </span>
            </div>
            {baselineScoring && (
              <div className="vc-stress-baseline">
                Baseline: <strong>{baselineScoring.score.toFixed(1)}</strong> ({baselineScoring.riskLevel.toUpperCase()})
              </div>
            )}
            {sweepNetwork && (
              <span className={`vc-pill ${sweepNetwork.requests === 0 ? 'net-zero' : 'warn'}`}>
                Stress sweep · {formatLastScanNetwork(sweepNetwork)}
              </span>
            )}
          </div>

          <div className="vc-stress-list">
            {rows.map((row) => {
              const isOpen = expandedId === row.variant.spec.id;
              const deltaSign = row.evaluation.deltaScore >= 0 ? '+' : '';
              return (
                <article
                  key={row.variant.spec.id}
                  className={`vc-stress-row ${row.evaluation.status}`}
                >
                  <div className="vc-stress-row-main">
                    <div className="vc-stress-meta">
                      <div className="vc-stress-name-line">
                        <strong>{row.variant.spec.name}</strong>
                        <span className="vc-stress-layer">
                          {row.variant.spec.layerTested}
                        </span>
                      </div>
                      <p className="vc-stress-summary-txt">{row.variant.summary}</p>
                    </div>

                    <div className="vc-stress-scores">
                      <div className="vc-stress-score-val">
                        <span className={`vc-score-dot ${row.riskLevel}`} />
                        <strong>{row.score.toFixed(1)}</strong>
                        <span className="vc-stress-delta">
                          ({deltaSign}
                          {row.evaluation.deltaScore.toFixed(1)})
                        </span>
                      </div>
                      <span className={`vc-stress-badge ${row.evaluation.status}`}>
                        {row.evaluation.label}
                      </span>
                    </div>

                    <div className="vc-stress-row-actions">
                      <button
                        type="button"
                        className="vc-btn-ghost"
                        onClick={() =>
                          setExpandedId(isOpen ? null : row.variant.spec.id)
                        }
                      >
                        {isOpen ? 'Hide Text' : 'View Text'}
                      </button>
                      <button
                        type="button"
                        className="vc-btn-secondary"
                        onClick={() =>
                          onInspectVariant(row.variant.transformedText)
                        }
                      >
                        Inspect in X-Ray
                      </button>
                    </div>
                  </div>

                  {isOpen && (
                    <div className="vc-stress-expanded">
                      <code>{row.variant.transformedText}</code>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        </>
      )}
    </section>
  );
}
