import {
  ADVERSARIAL_TYPE_LABELS,
  BENCHMARK_METRICS,
} from '../../data/benchmark';

function fmtPct(v: number): string {
  return `${(v * 100).toFixed(1)}%`;
}

function fmtF1(v: number): string {
  // 4 decimals so the live Evaluation tab renders exactly the values published in
  // data/metrics.json (0.9565 / 0.6748 / 0.8837) instead of a rounded 0.957.
  return v.toFixed(4);
}

function fmtMs(ms: number): string {
  if (ms > 0 && ms < 0.01) {
    return `${ms.toFixed(3)} ms`;
  }
  return `${ms.toFixed(2)} ms`;
}

export function BenchmarkSection() {
  const { dataset, methods, gates } = BENCHMARK_METRICS;
  const baseline = methods.keyword_baseline;
  const det = methods.deterministic_only;
  const hybrid = methods.veilcheck_hybrid_l1_l2a_l3;

  const methodRows = [
    {
      id: 'keyword',
      name: 'Keyword Baseline',
      subtitle: 'Static dictionary threshold (trained on 288 Train split)',
      metrics: baseline,
      highlight: false,
    },
    {
      id: 'deterministic',
      name: 'Deterministic Only (Layer 1)',
      subtitle: 'Unicode X-Ray + URL forensics + attack chain rules',
      metrics: det,
      highlight: false,
    },
    {
      id: 'hybrid',
      name: 'VeilCheck Hybrid (L1 + L2A + L3)',
      subtitle: 'Calibrated ONNX Logistic Regression + Bayesian chain fusion',
      metrics: hybrid,
      highlight: true,
    },
  ];

  const adversarialTypes = Object.keys(hybrid.adversarial_by_type);

  return (
    <section className="vc-panel" aria-label="Offline benchmark results">
      <div className="vc-panel-head">
        <div>
          <h2>Holdout Benchmark & Acceptance Gates</h2>
          <p className="vc-panel-sub">
            Measured on {dataset.total} synthetic samples ({dataset.train} Train / {dataset.holdout} Template-Family Disjoint Holdout incl. {dataset.holdout_adversarial} zero-shot adversarial attacks &amp; {dataset.holdout_hard_negatives} Hard Negatives)
          </p>
        </div>
        <span className="vc-mini-badge active">
          {BENCHMARK_METRICS.leak_assertions_passed
            ? 'Leak Assertions: Passed'
            : 'Leak Check Failed'}
        </span>
      </div>

      {/* 3 Release Gate Cards */}
      <div className="vc-gate-grid">
        <div className={`vc-gate-card ${gates.hybrid_beats_baseline_f1_by_0_15.passed ? 'pass' : 'fail'}`}>
          <span className="vc-gate-label">Hybrid F1 Lift vs Baseline</span>
          <strong className="vc-gate-val">
            +{(gates.hybrid_beats_baseline_f1_by_0_15.actual).toFixed(4)}
          </strong>
          <span className="vc-gate-target">
            Target {gates.hybrid_beats_baseline_f1_by_0_15.target} ·{' '}
            {gates.hybrid_beats_baseline_f1_by_0_15.passed ? 'PASS' : 'FAIL'}
          </span>
        </div>

        <div className={`vc-gate-card ${gates.adversarial_recall_ge_0_80.passed ? 'pass' : 'fail'}`}>
          <span className="vc-gate-label">Zero-Shot Adversarial Recall</span>
          <strong className="vc-gate-val">
            {fmtPct(gates.adversarial_recall_ge_0_80.actual)}
          </strong>
          <span className="vc-gate-target">
            Target ≥ 80.0% · {gates.adversarial_recall_ge_0_80.passed ? 'PASS' : 'FAIL'}
          </span>
        </div>

        <div className={`vc-gate-card ${gates.benign_fpr_le_0_05.passed ? 'pass' : 'fail'}`}>
          <span className="vc-gate-label">Benign False Positive Rate</span>
          <strong className="vc-gate-val">
            {fmtPct(gates.benign_fpr_le_0_05.actual)}
          </strong>
          <span className="vc-gate-target">
            Target ≤ 5.0% · {gates.benign_fpr_le_0_05.passed ? 'PASS' : 'FAIL'}
          </span>
        </div>
      </div>

      {/* Method comparison table */}
      <div className="vc-table-wrap">
        <table className="vc-bench-table">
          <thead>
            <tr>
              <th>Method</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1 Score</th>
              <th>Adversarial Recall</th>
              <th>Benign FPR</th>
              <th>Inference</th>
            </tr>
          </thead>
          <tbody>
            {methodRows.map((row) => (
              <tr key={row.id} className={row.highlight ? 'is-hybrid' : ''}>
                <td>
                  <div className="vc-method-name">{row.name}</div>
                  <div className="vc-method-sub">{row.subtitle}</div>
                </td>
                <td className="num">{fmtPct(row.metrics.precision)}</td>
                <td className="num">{fmtPct(row.metrics.recall)}</td>
                <td className="num">
                  <div className="vc-inline-bar-cell">
                    <strong>{fmtF1(row.metrics.f1)}</strong>
                    <div className="vc-mini-track" aria-hidden="true">
                      <div
                        className={`vc-mini-fill ${row.highlight ? 'hybrid' : ''}`}
                        style={{ width: `${Math.round(row.metrics.f1 * 100)}%` }}
                      />
                    </div>
                  </div>
                </td>
                <td className="num">
                  <div className="vc-inline-bar-cell">
                    <span>{fmtPct(row.metrics.adversarial_recall)}</span>
                    <div className="vc-mini-track" aria-hidden="true">
                      <div
                        className={`vc-mini-fill ${row.highlight ? 'hybrid' : ''}`}
                        style={{
                          width: `${Math.round(row.metrics.adversarial_recall * 100)}%`,
                        }}
                      />
                    </div>
                  </div>
                </td>
                <td className="num">
                  <span
                    className={`vc-fpr-chip ${row.metrics.benign_fpr === 0 ? 'zero' : 'elevated'}`}
                  >
                    {fmtPct(row.metrics.benign_fpr)}
                  </span>
                </td>
                <td className="num">{fmtMs(row.metrics.avg_inference_ms)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Zero-shot adversarial breakdown by 6 types */}
      <div className="vc-adv-section">
        <h3>Zero-Shot Adversarial Recall by Evasion Type (60 Holdout Cases)</h3>
        <div className="vc-adv-grid">
          {adversarialTypes.map((typeKey) => {
            const b = baseline.adversarial_by_type[typeKey];
            const d = det.adversarial_by_type[typeKey];
            const h = hybrid.adversarial_by_type[typeKey];
            const label = ADVERSARIAL_TYPE_LABELS[typeKey] ?? typeKey;
            return (
              <div key={typeKey} className="vc-adv-card">
                <div className="vc-adv-card-head">
                  <strong>{label}</strong>
                  <span className="vc-adv-count">
                    {h.detected}/{h.total} Hybrid
                  </span>
                </div>
                <div className="vc-adv-bars">
                  <div className="vc-adv-bar-row">
                    <span>Keyword</span>
                    <div className="vc-mini-track">
                      <div
                        className="vc-mini-fill muted"
                        style={{ width: `${Math.round(b.recall * 100)}%` }}
                      />
                    </div>
                    <span className="num">{fmtPct(b.recall)}</span>
                  </div>
                  <div className="vc-adv-bar-row">
                    <span>Layer 1</span>
                    <div className="vc-mini-track">
                      <div
                        className="vc-mini-fill"
                        style={{ width: `${Math.round(d.recall * 100)}%` }}
                      />
                    </div>
                    <span className="num">{fmtPct(d.recall)}</span>
                  </div>
                  <div className="vc-adv-bar-row">
                    <span>Hybrid</span>
                    <div className="vc-mini-track">
                      <div
                        className="vc-mini-fill hybrid"
                        style={{ width: `${Math.round(h.recall * 100)}%` }}
                      />
                    </div>
                    <span className="num">{fmtPct(h.recall)}</span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Honest scientific note + 30s Offline Verification instructions */}
      <div className="vc-bench-notes">
        <div className="vc-note-box">
          <strong>Why Layer 2B (MiniLM) runs live in the browser:</strong> The offline Node/Python evaluation above measures Layer 1 + Layer 2A + Layer 3 (<code>F1 = {fmtF1(hybrid.f1)}</code>, <code>ONNX vs Pure-TS max diff = {hybrid.onnx_vs_ts_max_score_diff?.toFixed(1) ?? '0.0'}</code>). Keyword-free euphemistic paraphrases (<code>paraphrase_no_kw</code>) are specifically targeted in live browser sessions by Layer 2B <code>all-MiniLM-L6-v2</code> 5-tactic semantic embeddings.
        </div>
        <div className="vc-note-box">
          <strong>30-Second Zero-Trust Offline Verification:</strong> Wait until the header shows <code>Offline Ready</code>, open browser DevTools → Network → select <strong>Offline</strong>, then click any preset (including <strong>3. Quishing QR</strong>) or run the 6-Attack Stress Test. Watch the counter remain <code>Last scan network requests: 0 (0 B)</code>.
        </div>
      </div>
    </section>
  );
}
