import { useState, useRef } from 'react'
import InvestigationTimeline from './components/InvestigationTimeline.jsx'
import IncidentCard from './components/IncidentCard.jsx'

const css = String.raw

const styles = css`
  nav {
    position: sticky; top: 0; z-index: 100;
    background: rgba(10,15,30,0.96); backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--wire);
    padding: 0 40px; height: 50px;
    display: flex; align-items: center; justify-content: space-between;
  }
  .logo { display: flex; align-items: center; gap: 10px; font-family: var(--mono); font-size: 13px; font-weight: 600; }
  .logo-icon { width: 28px; height: 28px; background: var(--amber); border-radius: 5px; display: flex; align-items: center; justify-content: center; font-size: 14px; }
  .nav-badge { font-family: var(--mono); font-size: 10px; background: var(--amber-g); color: var(--amber); border: 1px solid var(--amber-b); padding: 3px 10px; border-radius: 20px; font-weight: 600; }
  main { max-width: 1120px; margin: 0 auto; padding: 40px; }
  h1 { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.03em; margin-bottom: 6px; }
  .subtitle { font-size: 14px; color: var(--text2); margin-bottom: 28px; }
  .demo-buttons { display: flex; gap: 10px; margin-bottom: 28px; flex-wrap: wrap; align-items: center; }
  button { font-family: var(--mono); font-size: 12px; font-weight: 600; cursor: pointer; border: none; border-radius: 6px; padding: 10px 20px; transition: opacity .15s; }
  button:disabled { opacity: 0.5; cursor: default; }
  button:not(:disabled):hover { opacity: 0.85; }
  .btn-crit { background: var(--red); color: #fff; }
  .btn-high { background: var(--amber); color: #0a0f1e; }
  .btn-reset { background: var(--wire); color: var(--text2); }
  .btn-pdf { background: var(--blue-g); color: var(--blue); border: 1px solid rgba(96,165,250,0.3); }
  .content-grid { display: grid; grid-template-columns: 1fr 380px; gap: 20px; align-items: start; }
  .empty-state { background: var(--panel); border: 1px solid var(--wire); border-radius: 12px; padding: 48px; text-align: center; color: var(--text3); font-size: 14px; }
  .empty-icon { font-size: 32px; margin-bottom: 12px; }
  .inv-list { display: flex; flex-direction: column; gap: 4px; margin-bottom: 16px; }
  .inv-tab { font-family: var(--mono); font-size: 11px; background: var(--panel); border: 1px solid var(--wire); border-radius: 6px; padding: 8px 14px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; transition: border-color .15s; }
  .inv-tab.active { border-color: var(--amber); }
  .inv-tab:hover { border-color: var(--wire2); }
  .tab-id { color: var(--text3); }
  .tab-verdict { font-size: 10px; padding: 1px 6px; border-radius: 3px; }
  .tab-verdict.CONFIRMED_THREAT { background: var(--red-g); color: var(--red); }
  .tab-verdict.LIKELY_THREAT { background: var(--orange-g); color: var(--orange); }
  .tab-verdict.running { background: var(--amber-g); color: var(--amber); }
  @media(max-width: 800px) { main { padding: 20px; } .content-grid { grid-template-columns: 1fr; } }
`

export default function App() {
  const [investigations, setInvestigations] = useState([])
  const [activeId, setActiveId] = useState(null)
  const [loading, setLoading] = useState(null)
  const streamRef = useRef(null)

  const startInvestigation = async (scenario) => {
    setLoading(scenario)
    const endpoint = scenario === 1 ? '/api/demo/scenario-1' : '/api/demo/scenario-2'
    const res = await fetch(endpoint, { method: 'POST' })
    const { alert_id } = await res.json()

    const newInv = {
      alert_id,
      alert_type: scenario === 1 ? 'LOGIN_ANOMALY' : 'BEC_EMAIL',
      status: 'running',
      steps: [],
      verdict: null,
      confidence: null,
      triage_seconds: null,
      plain_english_summary: null,
      recommended_actions: [],
      business_impact_summary: null,
      total_cargo_value: 0,
      shipments_at_risk: [],
    }

    setInvestigations(prev => [newInv, ...prev])
    setActiveId(alert_id)
    setLoading(null)

    if (streamRef.current) streamRef.current.close()
    // Direct to backend — Vite proxy buffers SSE
    const es = new EventSource(`http://localhost:8000/api/investigations/${alert_id}/stream`)
    streamRef.current = es

    es.onmessage = (e) => {
      if (e.data === '[DONE]') { es.close(); return }
      try {
        const msg = JSON.parse(e.data)
        setInvestigations(prev => prev.map(inv => {
          if (inv.alert_id !== alert_id) return inv
          if (msg.type === 'step') {
            return { ...inv, steps: [...inv.steps, msg.step] }
          }
          if (msg.type === 'verdict') {
            return {
              ...inv,
              status: 'complete',
              verdict: msg.verdict,
              confidence: msg.confidence,
              triage_seconds: msg.triage_seconds,
              plain_english_summary: msg.plain_english_summary,
              recommended_actions: msg.recommended_actions,
              business_impact_summary: msg.business_impact_summary,
              total_cargo_value: msg.total_cargo_value,
              shipments_at_risk: msg.shipments_at_risk,
              steps: msg.investigation_steps,
            }
          }
          return inv
        }))
      } catch (_) {}
    }
    es.onerror = () => es.close()
  }

  const resetDemo = async () => {
    if (streamRef.current) streamRef.current.close()
    await fetch('http://localhost:8001/api/demo/reset', { method: 'POST' })
    setInvestigations([])
    setActiveId(null)
  }

  const downloadReport = (alert_id) => {
    window.open(`http://localhost:8000/api/investigations/${alert_id}/report`, '_blank')
  }

  const active = investigations.find(i => i.alert_id === activeId)

  return (
    <>
      <style>{styles}</style>
      <nav>
        <div className="logo">
          <span className="logo-icon">🚚</span>
          FreightGuard AI
        </div>
        <span className="nav-badge">SOC Agent · Demo Mode</span>
      </nav>

      <main>
        <h1>Investigation Dashboard</h1>
        <p className="subtitle">Agentic SOC analyst for logistics &amp; supply chain SMBs</p>

        <div className="demo-buttons">
          <button className="btn-crit" onClick={() => startInvestigation(1)} disabled={!!loading}>
            {loading === 1 ? '⏳ Starting...' : '🔴 TMS Credential Stuffing'}
          </button>
          <button className="btn-high" onClick={() => startInvestigation(2)} disabled={!!loading}>
            {loading === 2 ? '⏳ Starting...' : '🟡 BEC Invoice Fraud'}
          </button>
          <button className="btn-reset" onClick={resetDemo}>↺ Reset</button>
          {active?.status === 'complete' && (
            <button className="btn-pdf" onClick={() => downloadReport(active.alert_id)}>
              📄 Generate Report
            </button>
          )}
        </div>

        {investigations.length > 1 && (
          <div className="inv-list">
            {investigations.map(inv => (
              <div
                key={inv.alert_id}
                className={`inv-tab ${inv.alert_id === activeId ? 'active' : ''}`}
                onClick={() => setActiveId(inv.alert_id)}
              >
                <span className="tab-id">{inv.alert_id} · {inv.alert_type}</span>
                <span className={`tab-verdict ${inv.verdict || 'running'}`}>
                  {inv.verdict || 'Investigating...'}
                </span>
              </div>
            ))}
          </div>
        )}

        <div className="content-grid">
          <div>
            {active ? (
              <InvestigationTimeline investigation={active} />
            ) : (
              <div className="empty-state">
                <div className="empty-icon">🔍</div>
                <div>Run a demo scenario to see the investigation timeline</div>
              </div>
            )}
          </div>
          <div>
            {active?.status === 'complete' && (
              <IncidentCard investigation={active} onReport={() => downloadReport(active.alert_id)} />
            )}
          </div>
        </div>
      </main>
    </>
  )
}
