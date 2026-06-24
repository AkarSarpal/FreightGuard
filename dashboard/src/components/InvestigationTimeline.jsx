const css = String.raw

const styles = css`
  .timeline { background: var(--panel); border: 1px solid var(--wire); border-radius: 12px; overflow: hidden; }
  .tl-header { background: var(--panel2); padding: 12px 18px; border-bottom: 1px solid var(--wire); display: flex; align-items: center; justify-content: space-between; }
  .tl-id { font-family: var(--mono); font-size: 11px; color: var(--text3); }
  .tl-status { font-family: var(--mono); font-size: 10px; font-weight: 600; display: flex; align-items: center; gap: 6px; }
  .tl-status.running { color: var(--amber); }
  .tl-status.complete { color: var(--green); }
  .pulse { width: 6px; height: 6px; border-radius: 50%; background: currentColor; animation: pulse 1.4s ease-in-out infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.3} }
  .tl-body { padding: 18px 20px; }
  .tl-step { display: grid; grid-template-columns: 20px 1fr; gap: 0 12px; margin-bottom: 0; }
  .tl-left { display: flex; flex-direction: column; align-items: center; }
  .tl-dot { width: 12px; height: 12px; border-radius: 50%; flex-shrink: 0; margin-top: 3px; }
  .tl-dot.done { background: var(--green); }
  .tl-dot.active { background: var(--amber); animation: pulse 1.2s ease-in-out infinite; }
  .tl-dot.critical { background: var(--red); }
  .tl-line { width: 1px; flex: 1; background: var(--wire); margin: 3px 0; min-height: 12px; }
  .tl-content { padding-bottom: 16px; }
  .tl-time { font-family: var(--mono); font-size: 10px; color: var(--text3); margin-bottom: 2px; }
  .tl-title { font-size: 12.5px; font-weight: 600; color: var(--text); margin-bottom: 3px; }
  .tl-detail { font-family: var(--mono); font-size: 11px; color: var(--text2); line-height: 1.55; }
  .tl-detail.critical { color: var(--red); }
  .tl-detail.warning { color: var(--amber); }
  .tl-detail.info { color: var(--green); }
  .tl-empty { padding: 32px; text-align: center; color: var(--text3); font-size: 13px; }
  .node-badge { font-family: var(--mono); font-size: 9px; letter-spacing: 0.12em; text-transform: uppercase; margin-bottom: 4px; }
  .node-classifier { color: var(--blue); }
  .node-investigator { color: var(--amber); }
  .node-pivoteer { color: var(--orange); }
  .node-impact_assessor { color: var(--green); }
  .node-verdicteer { color: var(--text3); }
`

function dotClass(step, index, total, isLast) {
  if (step.severity === 'critical') return 'critical'
  if (isLast) return 'active'
  return 'done'
}

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleTimeString('en-GB', { hour12: false })
  } catch { return '—' }
}

export default function InvestigationTimeline({ investigation }) {
  const { alert_id, alert_type, status, steps } = investigation

  return (
    <>
      <style>{styles}</style>
      <div className="timeline">
        <div className="tl-header">
          <span className="tl-id">{alert_id} · {alert_type}</span>
          <span className={`tl-status ${status}`}>
            {status === 'running' && <span className="pulse" />}
            {status === 'running' ? 'Investigating' : status === 'complete' ? '✓ Complete' : status}
          </span>
        </div>

        <div className="tl-body">
          {steps.length === 0 ? (
            <div className="tl-empty">Starting investigation...</div>
          ) : (
            steps.map((step, i) => {
              const isLast = i === steps.length - 1 && status === 'running'
              return (
                <div className="tl-step" key={i}>
                  <div className="tl-left">
                    <span className={`tl-dot ${dotClass(step, i, steps.length, isLast)}`} />
                    {i < steps.length - 1 && <span className="tl-line" />}
                  </div>
                  <div className="tl-content">
                    <div className="tl-time">{formatTime(step.timestamp)}</div>
                    <div className={`node-badge node-${step.node}`}>{step.node}</div>
                    <div className="tl-title">{step.finding}</div>
                    {step.detail && (
                      <div className={`tl-detail ${step.severity || ''}`}>
                        {step.detail}
                      </div>
                    )}
                  </div>
                </div>
              )
            })
          )}
        </div>
      </div>
    </>
  )
}
