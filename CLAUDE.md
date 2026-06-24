# FreightGuard AI

Agentic SOC analyst built for logistics and supply chain SMBs. Authored by Akar Sarpal, June 2026. 12-week MVP target.

**Target customer:** 50–500 employee freight, 3PL, and distribution companies. No dedicated security analyst. IT team of 1–3 people.
**Business model:** £300–600/month SaaS. Positioned against Darktrace/Rapid7 MDR (£2,000–8,000/month) on price, setup speed, and logistics-specific context.

---

## Architecture

Four layers; every layer has logistics-specific customisation:

| # | Layer | Role | Key tech |
|---|-------|------|----------|
| 01 | Sensory | Telemetry ingestion | Elastic Stack 8, Sysmon + Winlogbeat (endpoints), Microsoft 365 API, TMS webhook/API, EDI gateway logs |
| 02 | Cognitive | LangGraph reasoning agent | LangGraph 0.2, GPT-4o-mini (quality nodes), Llama 3.1 8B via Ollama (cost nodes), Logistics TTP KB as system prompt context |
| 03 | Tool layer | Investigation tools | VirusTotal API, AbuseIPDB API, Shipment Impact Estimator, Carrier Verifier, EDI Baseline Profiler, BEC Email Scorer |
| 04 | Output | Dashboard + human approval | React 18 + Vite, FastAPI + SSE-Starlette (streaming), WeasyPrint + Jinja2 (PDF reports) |

### LangGraph agent — five nodes

```
Classifier → Investigator → Pivoteer → Impact Assessor → Verdicteer
```

- **Classifier** — receives alert, identifies attack class from TTP KB, sets priority
- **Investigator** — calls tools (IP reputation, account history, TMS audit data)
- **Pivoteer** — evaluates evidence quality, routes to deeper tools or forward to Impact Assessor
- **Impact Assessor** — estimates operational consequence: shipments at risk, £ exposure, affected partners
- **Verdicteer** — plain-English verdict + confidence score + containment recommendation

GPT-4o-mini on nodes 4 and 5 (quality matters). Llama 3.1 8B on nodes 1 and 2 (cost matters; runs on M-series Mac without API spend during development).

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Agent framework | LangGraph 0.2 (stateful cyclic graph, node-level SSE streaming, checkpoint replay) |
| LLM — reasoning | GPT-4o-mini + Ollama / Llama 3.1 8B |
| SIEM | Elastic Stack 8 + Kibana (free tier) |
| Endpoint telemetry | Sysmon + Winlogbeat |
| Threat intel | VirusTotal API (500 req/day free), AbuseIPDB API (1000/day free) |
| BEC scorer | dnspython (SPF/DKIM/DMARC), python-whois (domain age), rapidfuzz (Levenshtein lookalike detection) |
| API backend | FastAPI + SSE-Starlette |
| Dashboard | React 18 + Vite + Recharts |
| Report generation | WeasyPrint + Jinja2 (HTML → PDF) |
| Mock TMS (lab) | FastAPI + SQLite + Faker (realistic freight records) |

Runs on Apple Silicon. Local LLM via Ollama.

---

## 12-Week Build Timeline

| Weeks | Focus | Deliverable |
|-------|-------|-------------|
| 1–2 | Logistics TTP KB + lab setup | 20–30 attack patterns (JSON), mock TMS running, Elastic ingesting Sysmon |
| 3–5 | Core LangGraph agent — credential stuffing scenario | Agent triages credential stuffing end-to-end with business impact in verdict |
| 6–7 | BEC email scorer + live dashboard | BEC scorer working, React dashboard with real-time SSE investigation timeline |
| 8–9 | Second demo scenario (BEC) + EDI baseline profiler | Two full attack scenarios, EDI baseline profiler operational |
| 10–11 | Incident PDF generator + false positive tuning | PDF generating, false positive rate <15% on 20-scenario test set |
| 12 | Evaluation + demo rehearsal + documentation | 30-alert structured eval complete, both demo scenarios rehearsed |

### Hard constraints from the plan
- Build **Impact Assessor before Verdicteer** — the business impact number is the most important output
- **No more than 3 days on dashboard styling** — the investigation timeline is the single visual bet
- **Commit to 2 demo scenarios only** — credential stuffing + BEC. Other attack classes exist in the TTP KB but don't need live demo flows
- **Impact Assessor arithmetic must be deterministic** — query mock TMS for actual shipment values; LLM synthesises narrative only

---

## Logistics-Specific Features

### Logistics TTP Knowledge Base (JSON)
Curated attack patterns specific to freight/3PL: TMS credential stuffing, BEC invoice fraud, ransomware via RDP/EDI, cargo theft via route exfiltration, supply chain partner portal compromise, driver app credential harvest. Sources: FBI IC3 BEC reports, CISA logistics advisories, Verizon DBIR transport sector. Specificity must be at signal level (exact event patterns, normal vs. abnormal EDI ratios) — generic descriptions are not enough.

### Shipment Impact Estimator
When TMS account is compromised: query which active shipments that account can access, sum their value, flag high-risk commodity types (electronics, pharma, luxury). Output: "£84,000 in 3 shipments at risk" — not a CVE score.

### BEC Email Scorer
Scores: domain age (python-whois), SPF/DKIM/DMARC (dnspython), lookalike domain distance ≤3 (rapidfuzz), payment instruction language patterns. **Requires multiple signals simultaneously** — domain age alone is insufficient. Tune on 50 legitimate vs. 50 known-BEC emails before demo.

### EDI Baseline Profiler
90-day per-partner statistical baseline: mean daily volume, std deviation, known IP ranges, transaction time windows. Background process. Agent queries during EDI anomaly investigation.

### Human-on-the-Loop Approval
Containment actions require one-click approval. Mobile-friendly UI. Every approval/rejection logged with timestamp and approver identity.

### Incident Report PDF
WeasyPrint + Jinja2. Includes: incident timeline, evidence sources, verdict + confidence, actions taken (with approver), remediation steps, NIS2 notification section. One button on dashboard post-verdict.

---

## Two Demo Scenarios

### Scenario 1 — TMS Credential Stuffing (4 min)
1. Run credential stuffing simulation script
2. Dashboard: alert appears, investigation timeline fills step by step
3. IP lookup → AbuseIPDB 98% malicious (Tor exit node) + VirusTotal 14 feeds
4. Account lookup → dispatcher_mk: 1 successful login at 09:11
5. TMS audit query → compromised account viewed all 3 high-value shipment manifests
6. Impact Assessor → "3 shipments, £84,000, full manifest + collection addresses exposed"
7. Verdict → "87% confidence: Credential Stuffing / Account Takeover"
8. One-click approval → account suspended
9. Talking point: *"A standard SOC alert would say 'credential stuffing detected, priority HIGH'. FreightGuard told you exactly which shipments are at risk and what the attacker now knows."*

### Scenario 2 — BEC Invoice Fraud (3 min)
1. Email arrives: payments@swift-carriers-eu.com — bank account change for carrier "Swift Carriers"
2. BEC scorer fires: domain 12 days old, no SPF, Levenshtein distance 2 from swiftcarriers.eu, payment urgency language 0.87
3. Verdict → "HIGH confidence BEC attempt. Do not process. Verify via phone."
4. Generate incident report PDF — show NIS2 section auto-populated

### Demo Setup
Mock TMS should have 50 Faker-generated freight records with realistic columns: status, carrier, consignee, commodity type, value. Three high-value loads pre-loaded: electronics (£42K), pharmaceuticals (£28K), luxury goods (£14K).

---

## Evaluation Targets
- 30-alert structured test set: 10 true positives, 10 false positives, 10 ambiguous
- Mean triage time: <90 seconds
- False positive rate: <15%
- Research contribution: compare triage accuracy with vs. without logistics context (TTP KB + Impact Estimator)

---

## Key Risks

| Risk | Mitigation |
|------|-----------|
| TTP KB too generic | Specificity at signal level — exact event patterns, not "logistics + generic attack description" |
| Mock TMS looks unconvincing | One day on TMS UI — realistic freight table, Faker data, looks like something worth attacking |
| Impact Assessor shows wrong £ figures | Hard-code from deterministic TMS query; LLM only writes narrative |
| BEC scorer too many false positives | Multiple signals required simultaneously; tune on 100-email test set |
| "Why not just Sentinel?" objection | Agent adapts to slow-and-low attacks that evade rate-based rules — demonstrate with slow-rate credential stuffing variant |
| Scope creep to 3+ scenarios | Commit to 2 demo flows; other attack classes exist in KB but not as live demos |
