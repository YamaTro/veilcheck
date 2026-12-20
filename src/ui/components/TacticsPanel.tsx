import type { TacticScores } from '../../core/scoring';
import { TACTIC_DIMENSIONS } from '../../ml/tactics';

interface TacticsPanelProps {
  readonly tactics: TacticScores | null;
  readonly l2bPenalty: number;
}

const RADAR_CX = 110;
const RADAR_CY = 104;
const RADAR_R = 68;

function vertexPoint(index: number, total: number, ratio: number) {
  const angle = -Math.PI / 2 + (index * 2 * Math.PI) / total;
  return {
    x: RADAR_CX + RADAR_R * ratio * Math.cos(angle),
    y: RADAR_CY + RADAR_R * ratio * Math.sin(angle),
  };
}

function polygonPoints(values: readonly number[]): string {
  return values
    .map((v, idx) => {
      const pt = vertexPoint(idx, values.length, Math.max(0.06, Math.min(1, v)));
      return `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
    })
    .join(' ');
}

function tacticTone(value: number): 'high' | 'mid' | 'low' {
  if (value >= 0.65) return 'high';
  if (value >= 0.4) return 'mid';
  return 'low';
}

export function TacticsPanel({ tactics, l2bPenalty }: TacticsPanelProps) {
  const values = TACTIC_DIMENSIONS.map((d) => (tactics ? tactics[d.key] : 0));

  return (
    <section className="vc-panel" aria-label="Psychological manipulation tactics">
      <div className="vc-panel-head">
        <div>
          <h2>Psychological Manipulation Tactics</h2>
          <p className="vc-panel-sub">
            5-dimension semantic similarity via local all-MiniLM-L6-v2 embeddings
          </p>
        </div>
        <span className={`vc-mini-badge ${tactics ? 'active' : 'muted'}`}>
          {tactics ? 'MiniLM Active' : 'Fast Forensic Mode'}
        </span>
      </div>

      {tactics ? (
        <div className="vc-tactics-layout">
          <div className="vc-radar-wrap">
            <svg
              viewBox="0 0 220 208"
              className="vc-radar-svg"
              role="img"
              aria-label="5-axis psychological manipulation radar chart"
            >
              {[0.25, 0.5, 0.75, 1].map((ring) => (
                <polygon
                  key={ring}
                  points={polygonPoints([ring, ring, ring, ring, ring])}
                  fill="none"
                  stroke="var(--border)"
                  strokeWidth="1"
                  strokeDasharray={ring === 0.5 ? '3 3' : undefined}
                />
              ))}

              {TACTIC_DIMENSIONS.map((dim, idx) => {
                const outer = vertexPoint(idx, 5, 1);
                const labelPt = vertexPoint(idx, 5, 1.24);
                return (
                  <g key={dim.key}>
                    <line
                      x1={RADAR_CX}
                      y1={RADAR_CY}
                      x2={outer.x}
                      y2={outer.y}
                      stroke="var(--border)"
                      strokeWidth="1"
                    />
                    <text
                      x={labelPt.x}
                      y={labelPt.y}
                      textAnchor="middle"
                      dominantBaseline="middle"
                      className="vc-radar-label"
                    >
                      {dim.shortLabel}
                    </text>
                  </g>
                );
              })}

              <polygon
                points={polygonPoints(values)}
                fill="rgba(56, 178, 246, 0.22)"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinejoin="round"
              />

              {values.map((v, idx) => {
                const pt = vertexPoint(idx, 5, Math.max(0.06, Math.min(1, v)));
                return (
                  <circle
                    key={TACTIC_DIMENSIONS[idx].key}
                    cx={pt.x}
                    cy={pt.y}
                    r="3.5"
                    fill="var(--accent)"
                  />
                );
              })}
            </svg>
          </div>

          <div className="vc-tactic-bars">
            {TACTIC_DIMENSIONS.map((dim) => {
              const val = tactics[dim.key];
              const pct = Math.round(val * 100);
              const tone = tacticTone(val);
              return (
                <div key={dim.key} className="vc-tactic-item">
                  <div className="vc-tactic-meta">
                    <div>
                      <span className="vc-tactic-name">{dim.label}</span>
                      <span className="vc-tactic-desc">{dim.description}</span>
                    </div>
                    <span className={`vc-tactic-pct ${tone}`}>{pct}%</span>
                  </div>
                  <div className="vc-tactic-track" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={dim.label}>
                    <div
                      className={`vc-tactic-fill ${tone}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        <div className="vc-fallback-note">
          Layer 2B MiniLM embeddings were not yet loaded for this scan. Scoring gracefully fell back to deterministic Layer 1 forensics + Layer 2A structural ONNX model with neutral semantic contribution (<code>logit_L2B = 0</code>) and a <strong>+{l2bPenalty.toFixed(1)}</strong> uncertainty margin. Results auto-refresh once MiniLM finishes loading.
        </div>
      )}
    </section>
  );
}
