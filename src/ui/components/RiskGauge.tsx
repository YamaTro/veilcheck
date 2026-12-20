import type { RiskScoringResult } from '../../core/scoring';
import type { PresetSample } from '../../data/presets';
import type { L2AInferenceMode, ScanTimings } from '../../ml/protocol';

interface RiskGaugeProps {
  readonly scoring: RiskScoringResult;
  readonly l2aMode: L2AInferenceMode;
  readonly l2bLoaded: boolean;
  readonly timings: ScanTimings;
  readonly activePreset?: PresetSample | null;
}

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function describeArc(
  cx: number,
  cy: number,
  r: number,
  startAngle: number,
  endAngle: number,
): string {
  const start = polarToCartesian(cx, cy, r, endAngle);
  const end = polarToCartesian(cx, cy, r, startAngle);
  const largeArc = endAngle - startAngle <= 180 ? '0' : '1';
  return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${largeArc} 0 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
}

// Map 0..100 score onto -110deg .. +110deg (220deg instrument sweep)
function scoreToAngle(score: number): number {
  const clamped = Math.max(0, Math.min(100, score));
  return -110 + (clamped / 100) * 220;
}

export function RiskGauge({
  scoring,
  l2aMode,
  l2bLoaded,
  timings,
  activePreset,
}: RiskGaugeProps) {
  const cx = 130;
  const cy = 118;
  const radius = 88;

  const scoreAngle = scoreToAngle(scoring.score);
  const lowerAngle = scoreToAngle(scoring.uncertainty.lowerBound);
  const upperAngle = scoreToAngle(scoring.uncertainty.upperBound);
  const cautionAngle = scoreToAngle(scoring.thresholds.caution);
  const highAngle = scoreToAngle(scoring.thresholds.high);

  const markerPos = polarToCartesian(cx, cy, radius, scoreAngle);
  const cautionOuter = polarToCartesian(cx, cy, radius + 10, cautionAngle);
  const cautionInner = polarToCartesian(cx, cy, radius - 10, cautionAngle);
  const highOuter = polarToCartesian(cx, cy, radius + 10, highAngle);
  const highInner = polarToCartesian(cx, cy, radius - 10, highAngle);
  const cautionLabelPos = polarToCartesian(cx, cy, radius + 21, cautionAngle);
  const highLabelPos = polarToCartesian(cx, cy, radius + 21, highAngle);

  const toneColor =
    scoring.riskLevel === 'high'
      ? 'var(--risk-high)'
      : scoring.riskLevel === 'caution'
        ? 'var(--risk-caution)'
        : 'var(--risk-low)';

  const verdictLabel =
    scoring.riskLevel === 'high'
      ? 'High Scam Risk'
      : scoring.riskLevel === 'caution'
        ? 'Caution — Verify First'
        : 'Low Risk';

  const verdictGuidance =
    scoring.riskLevel === 'high'
      ? 'Strong social-engineering indicators detected. Do not tap links, reply, or share credentials.'
      : scoring.riskLevel === 'caution'
        ? 'Suspicious signals detected. Confirm independently through an official app or known number.'
        : 'No active scam structure detected. Standard caution still applies for unexpected requests.';

  return (
    <section className={`vc-panel vc-risk-panel ${scoring.riskLevel}`} aria-label="Risk assessment">
      <div className="vc-panel-head">
        <div>
          <h2>Risk Assessment</h2>
          <p className="vc-panel-sub">
            Bayesian log-odds fusion with 20-model Bootstrap confidence band
          </p>
        </div>
        <span className={`vc-risk-pill ${scoring.riskLevel}`}>
          {verdictLabel}
        </span>
      </div>

      <div className="vc-gauge-layout">
        <div className="vc-gauge-figure">
          <svg
            viewBox="0 0 260 188"
            className="vc-gauge-svg"
            role="img"
            aria-label={`Risk score ${scoring.score.toFixed(1)} out of 100, plus or minus ${scoring.uncertainty.halfWidth.toFixed(1)}, ${verdictLabel}`}
          >
            {/* Background track segments: Low (0-40), Caution (40-70), High (70-100) */}
            <path
              d={describeArc(cx, cy, radius, -110, cautionAngle - 1.5)}
              fill="none"
              stroke="rgba(45, 212, 160, 0.22)"
              strokeWidth="12"
              strokeLinecap="round"
            />
            <path
              d={describeArc(cx, cy, radius, cautionAngle + 1.5, highAngle - 1.5)}
              fill="none"
              stroke="rgba(240, 168, 48, 0.22)"
              strokeWidth="12"
              strokeLinecap="round"
            />
            <path
              d={describeArc(cx, cy, radius, highAngle + 1.5, 110)}
              fill="none"
              stroke="rgba(240, 82, 82, 0.24)"
              strokeWidth="12"
              strokeLinecap="round"
            />

            {/* Active score arc */}
            {scoring.score > 0.5 && (
              <path
                d={describeArc(cx, cy, radius, -110, scoreAngle)}
                fill="none"
                stroke={toneColor}
                strokeWidth="12"
                strokeLinecap="round"
              />
            )}

            {/* 95% Bootstrap uncertainty interval halo */}
            {upperAngle - lowerAngle > 1.5 && (
              <path
                d={describeArc(cx, cy, radius - 14, lowerAngle, upperAngle)}
                fill="none"
                stroke={toneColor}
                strokeOpacity="0.45"
                strokeWidth="4"
                strokeLinecap="round"
              />
            )}

            {/* Threshold calibration ticks (40 and 70) */}
            <line
              x1={cautionInner.x}
              y1={cautionInner.y}
              x2={cautionOuter.x}
              y2={cautionOuter.y}
              stroke="var(--text-muted)"
              strokeWidth="1.5"
              strokeOpacity="0.7"
            />
            <line
              x1={highInner.x}
              y1={highInner.y}
              x2={highOuter.x}
              y2={highOuter.y}
              stroke="var(--text-muted)"
              strokeWidth="1.5"
              strokeOpacity="0.7"
            />

            {/* Score indicator bead */}
            <circle
              cx={markerPos.x}
              cy={markerPos.y}
              r="7.5"
              fill="var(--surface)"
              stroke={toneColor}
              strokeWidth="3.5"
            />

            {/* Scale labels positioned outside the arc & bead clearance zone */}
            <text x="36" y="174" textAnchor="middle" className="vc-gauge-scale">
              0
            </text>
            <text
              x={cautionLabelPos.x.toFixed(1)}
              y={cautionLabelPos.y.toFixed(1)}
              textAnchor="middle"
              dominantBaseline="middle"
              className="vc-gauge-scale"
            >
              40
            </text>
            <text
              x={highLabelPos.x.toFixed(1)}
              y={highLabelPos.y.toFixed(1)}
              textAnchor="middle"
              dominantBaseline="middle"
              className="vc-gauge-scale"
            >
              70
            </text>
            <text x="224" y="174" textAnchor="middle" className="vc-gauge-scale">
              100
            </text>

            {/* Primary score readout */}
            <text
              x={cx}
              y={cy - 10}
              textAnchor="middle"
              className="vc-gauge-score"
              fill={toneColor}
            >
              {scoring.score.toFixed(1)}
            </text>
            <text
              x={cx}
              y={cy + 13}
              textAnchor="middle"
              className="vc-gauge-unc"
            >
              ± {scoring.uncertainty.halfWidth.toFixed(1)} (95% CI)
            </text>
            <text
              x={cx}
              y={cy + 32}
              textAnchor="middle"
              className="vc-gauge-range"
            >
              Range {scoring.uncertainty.lowerBound.toFixed(0)}–{scoring.uncertainty.upperBound.toFixed(0)} / 100
            </text>
          </svg>
        </div>

        <div className="vc-gauge-details">
          <p className="vc-verdict-copy">{verdictGuidance}</p>

          {activePreset && (
            <div className="vc-preset-expectation">
              <span className="vc-expect-label">Preset #{activePreset.number} expected:</span>{' '}
              <strong>
                {activePreset.expectedRisk === 'high'
                  ? `High Risk (≥${scoring.thresholds.high})`
                  : activePreset.expectedRisk === 'caution'
                    ? `Caution (${scoring.thresholds.caution}–${scoring.thresholds.high - 1})`
                    : `Low Risk (<${scoring.thresholds.caution})`}
              </strong>
              <span
                className={`vc-match-chip ${scoring.riskLevel === activePreset.expectedRisk ? 'pass' : 'warn'}`}
              >
                {scoring.riskLevel === activePreset.expectedRisk
                  ? 'Risk Level Matched'
                  : 'Risk Level Diverged'}
              </span>
            </div>
          )}

          <div className="vc-logit-grid" aria-label="Log-odds contribution breakdown">
            <div className="vc-metric-cell">
              <span className="vc-metric-name">Prior</span>
              <span className="vc-metric-val">{scoring.breakdown.logitPrior.toFixed(2)}</span>
            </div>
            <div className="vc-metric-cell">
              <span className="vc-metric-name">
                L2A ({l2aMode === 'onnx' ? 'ONNX' : 'TS-R3'})
              </span>
              <span className="vc-metric-val">
                {scoring.breakdown.logitL2A >= 0 ? '+' : ''}
                {scoring.breakdown.logitL2A.toFixed(2)}
              </span>
            </div>
            <div className="vc-metric-cell">
              <span className="vc-metric-name">
                L2B ({l2bLoaded ? 'MiniLM' : 'Fallback'})
              </span>
              <span className="vc-metric-val">
                {scoring.breakdown.logitL2B >= 0 ? '+' : ''}
                {scoring.breakdown.logitL2B.toFixed(2)}
              </span>
            </div>
            <div className="vc-metric-cell">
              <span className="vc-metric-name">Chain Boost</span>
              <span className="vc-metric-val">+{scoring.breakdown.logitChain.toFixed(2)}</span>
            </div>
          </div>

          <div className="vc-timing-bar">
            <span>L1 {timings.l1Ms} ms</span>
            <span>L2A {timings.l2aMs} ms</span>
            <span>L2B {timings.l2bMs} ms</span>
            <span className="vc-timing-total">Total {timings.totalMs} ms</span>
          </div>
        </div>
      </div>
    </section>
  );
}
