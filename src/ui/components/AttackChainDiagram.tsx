import { Fragment } from 'react';
import type { AttackChainResult, AttackStageId } from '../../core/scoring';

interface AttackChainDiagramProps {
  readonly chain: AttackChainResult;
}

const STAGE_DESCRIPTIONS: Readonly<Record<AttackStageId, string>> = {
  lure: 'Hook via reward, parcel, or prize',
  isolation: 'Pull off official channel / via QR or link',
  pressure: 'Deadline, threat, or authority fear',
  harvest: 'Demand PIN, ID, seed phrase, or fee',
};

export function AttackChainDiagram({ chain }: AttackChainDiagramProps) {
  return (
    <section className="vc-panel" aria-label="Attack chain progression">
      <div className="vc-panel-head">
        <div>
          <h2>Attack Chain State Graph</h2>
          <p className="vc-panel-sub">
            Multi-stage progression bonus activates only when 2+ stages co-occur
          </p>
        </div>
        <div className="vc-chain-summary">
          <span className="vc-inline-stat">
            <strong>{chain.activeCount}/4</strong> active
          </span>
          <span className="vc-inline-stat">
            <strong>{chain.orderedTransitions}/3</strong> ordered links
          </span>
        </div>
      </div>

      <div className="vc-chain-flow">
        {chain.stages.map((stage, idx) => {
          const pct = Math.round(stage.confidence * 100);
          const nextStage = chain.stages[idx + 1];
          const linkActive = Boolean(nextStage && stage.active && nextStage.active);

          return (
            <Fragment key={stage.id}>
              <div className={`vc-chain-node ${stage.active ? 'active' : 'inactive'}`}>
                <div className="vc-chain-node-top">
                  <span className="vc-chain-step">{idx + 1}</span>
                  <span className="vc-chain-title">{stage.label}</span>
                  <span className={`vc-chain-pct ${stage.active ? 'active' : ''}`}>
                    {pct}%
                  </span>
                </div>

                <p className="vc-chain-desc">{STAGE_DESCRIPTIONS[stage.id]}</p>

                <div className="vc-chain-meter" aria-hidden="true">
                  <div
                    className={`vc-chain-meter-fill ${stage.active ? 'active' : ''}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>

                {stage.triggers.length > 0 ? (
                  <ul className="vc-chain-triggers">
                    {stage.triggers.slice(0, 3).map((tr, i) => (
                      <li key={i}>{tr}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="vc-chain-idle">No triggers fired</p>
                )}
              </div>

              {nextStage && (
                <div
                  className={`vc-chain-connector ${linkActive ? 'active' : ''}`}
                  aria-hidden="true"
                  title={
                    linkActive
                      ? `Ordered transition: ${stage.label} to ${nextStage.label}`
                      : 'Inactive transition'
                  }
                >
                  <svg viewBox="0 0 24 16" width="22" height="14">
                    <path
                      d="M2 8h17M14 3l5 5-5 5"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </div>
              )}
            </Fragment>
          );
        })}
      </div>
    </section>
  );
}
