const css = String.raw

const styles = css`
  .incident-card { background: var(--panel); border: 1px solid var(--wire); border-radius: 12px; overflow: hidden; margin-bottom: 12px; }
  .ic-head { background: var(--panel2); padding: 12px 16px; border-bottom: 1px solid var(--wire); display: flex; justify-content: space-between; align-items: center; }
  .ic-head-title { font-family: var(--mono); font-size: 11px; color: var(--text3); }
  .ic-sev { font-family: var(--mono); font-size: 10px; font-weight: 600; padding: 2px 8px; border-radius: 3px; }
  .sev-CONFIRMED_THREAT { background: var(--red-g); color: var(--red); }
  .sev-LIKELY_THREAT { background: rgba(249,115,22,0.1); color: var(--orange); }
  .sev-LIKELY_FALSE_POSITIVE { background: var(--green-g); color: var(--green); }
  .sev-INSUFFICIENT_DATA { background: var(--wire); color: var(--text3); }
  .ic-body { padding: 14px 16px; }
  .ic-row { display: flex; justify-content: space-between; align-items: baseline; padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,0.04); gap: 8px; }
  .ic-row:last-child { border-bottom: none; }
  .ic-key { font-family: var(--mono); font-size: 11px; color: var(--text3); flex-shrink: 0; }
  .ic-val { font-size: 12px; color: var(--text); text-align: right; }
  .ic-val.amber { color: var(--amber); }
  .ic-val.red { color: var(--red); }
  .ic-val.green { color: var(--green); }
  .ic-summary { padding: 14px 16px; background: rgba(239,68,68,0.04); border-top: 1px solid var(--wire); font-size: 12px; color: var(--text2); line-height: 1.6; }
  .ic-actions { padding: 14px 16px; border-top: 1px solid var(--wire); }
  .ic-actions-title { font-family: var(--mono); font-size: 10px; letter-spacing: 0.1em; text-transform: uppercase; color: var(--text3); margin-bottom: 8px; }
  .action-item { font-size: 12px; color: var(--text2); padding: 4px 0; display: flex; gap: 8px; }
  .action-item::before { content: '→'; color: var(--amber); flex-shrink: 0; }
  .approve-btn { width: 100%; margin-top: 12px; padding: 10px; background: var(--red-g); border: 1px solid rgba(239,68,68,0.3); color: var(--red); border-radius: 6px; font-family: var(--mono); font-size: 11px; font-weight: 600; cursor: pointer; }
  .approve-btn:hover { background: rgba(239,68,68,0.2); }
  .approved { background: var(--green-g) !important; border-color: rgba(34,197,94,0.3) !important; color: var(--green) !important; cursor: default !important; }
  .report-btn { width: 100%; margin-top: 8px; padding: 10px; background: var(--blue-g); border: 1px solid rgba(96,165,250,0.3); color: var(--blue); border-radius: 6px; font-family: var(--mono); font-size: 11px; font-weight: 600; cursor: pointer; }
  .report-btn:hover { background: rgba(96,165,250,0.2); }
`

function verdictLabel(verdict) {
  const map = {
    CONFIRMED_THREAT: 'CONFIRMED THREAT',
    LIKELY_THREAT: 'LIKELY THREAT',
    LIKELY_FALSE_POSITIVE: 'LIKELY FALSE POSITIVE',
    INSUFFICIENT_DATA: 'INSUFFICIENT DATA',
  }
  return map[verdict] || verdict
}

import { useState } from 'react'

export default function IncidentCard({ investigation, onReport }) {
  const { alert_id, verdict, confidence, triage_seconds, plain_english_summary,
          recommended_actions, total_cargo_value, shipments_at_risk } = investigation
  const [approved, setApproved] = useState(false)

  if (!verdict) return null

  return (
    <>
      <style>{styles}</style>
      <div className="incident-card">
        <div className="ic-head">
          <span className="ic-head-title">{alert_id} · Verdict</span>
          <span className={`ic-sev sev-${verdict}`}>{verdictLabel(verdict)}</span>
        </div>

        <div className="ic-body">
          <div className="ic-row">
            <span className="ic-key">Confidence</span>
            <span className={`ic-val ${verdict === 'CONFIRMED_THREAT' ? 'red' : 'amber'}`}>
              {Math.round((confidence || 0) * 100)}%
            </span>
          </div>
          {total_cargo_value > 0 && (
            <div className="ic-row">
              <span className="ic-key">Cargo at risk</span>
              <span className="ic-val red">
                {shipments_at_risk.length} shipments · £{total_cargo_value.toLocaleString('en-GB', { maximumFractionDigits: 0 })}
              </span>
            </div>
          )}
          <div className="ic-row">
            <span className="ic-key">Triage time</span>
            <span className="ic-val green">
              {triage_seconds != null ? `${triage_seconds}s` : '< 90 seconds'}
            </span>
          </div>
        </div>

        {plain_english_summary && (
          <div className="ic-summary">{plain_english_summary}</div>
        )}

        {recommended_actions?.length > 0 && (
          <div className="ic-actions">
            <div className="ic-actions-title">Recommended actions</div>
            {recommended_actions.map((a, i) => (
              <div className="action-item" key={i}>{a}</div>
            ))}
            {verdict === 'CONFIRMED_THREAT' && (
              <button
                className={`approve-btn ${approved ? 'approved' : ''}`}
                onClick={() => setApproved(true)}
                disabled={approved}
              >
                {approved ? '✓ Action approved' : 'Approve containment action →'}
              </button>
            )}
            {onReport && (
              <button className="report-btn" onClick={onReport}>
                📄 Generate incident report (PDF)
              </button>
            )}
          </div>
        )}
      </div>
    </>
  )
}
