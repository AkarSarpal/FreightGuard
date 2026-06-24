# FreightGuard AI

An agentic SOC analyst built for logistics and supply chain SMBs. Automatically triages security alerts, estimates shipment impact in £, and recommends containment actions — all in under 90 seconds.

**Targeted at:** 50–500 employee freight, 3PL, and distribution companies with no dedicated security analyst.  
**Authored by:** Akar Sarpal, June 2026.

---

## What It Does

Standard SIEM tools produce generic alerts like *"credential stuffing detected, priority HIGH."* FreightGuard goes further: it tells you **which shipments are at risk, what the attacker now knows, and what to do next** — in plain English with a confidence score.

The system runs a five-node LangGraph reasoning agent that automatically:

1. **Classifies** the alert against a logistics-specific threat knowledge base (TMS credential stuffing, BEC invoice fraud, ransomware via EDI, cargo theft via route exfiltration, and more)
2. **Investigates** using threat intel APIs (VirusTotal, AbuseIPDB) and internal TMS audit data
3. **Pivots** — evaluates evidence quality and routes to deeper investigation or forward to impact assessment
4. **Assesses operational impact** — queries which shipments the compromised account can access, sums their £ value, flags high-risk commodity types
5. **Delivers a verdict** — plain-English conclusion, confidence score, and specific containment recommendation

Containment actions (e.g. account suspension) require one-click human approval from the dashboard before anything executes.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│  Cognitive Layer      LangGraph agent (5 nodes)                   │
│                                                                    │
│  Classifier → Investigator → Pivoteer → Impact Assessor →        │
│  Verdicteer                                                        │
│                                                                    │
│  Llama 3.1 8B via Ollama (local, free during development)        │
│  Switch to GPT-4o-mini: set USE_OLLAMA=false in backend/.env     │
└───────────┬──────────────────────────┬───────────────────────────┘
            │ tool calls               │ SSE stream
┌───────────▼──────────────┐  ┌───────▼──────────────────────────┐
│  Tool Layer               │  │  Output Layer                     │
│  - VirusTotal API         │  │  - React 18 + Vite dashboard      │
│  - AbuseIPDB API          │  │  - FastAPI + SSE-Starlette        │
│  - Shipment Impact        │  │  - Real-time investigation        │
│    Estimator (TMS)        │  │    timeline                       │
│  - BEC Email Scorer       │  │  - Human-on-the-loop approval     │
│  - EDI Baseline Profiler  │  │  - Incident report PDF            │
└───────────────────────────┘  └───────────────────────────────────┘
```

### Agent Nodes

| Node | Role |
|------|------|
| Classifier | Identifies attack class from logistics TTP KB (FG-001–FG-010), sets priority |
| Investigator | Calls IP reputation, TMS audit log, BEC scorer, EDI baseline profiler |
| Pivoteer | Evaluates evidence quality; routes to deeper investigation or forward |
| Impact Assessor | Queries TMS for actual shipment £ values — deterministic, not LLM arithmetic |
| Verdicteer | Plain-English verdict + confidence score + containment recommendation |

All nodes default to **Llama 3.1 8B via Ollama** (local, no API cost during development). Set `USE_OLLAMA=false` in `backend/.env` to switch to GPT-4o-mini once OpenAI credits are added.

---

## Evaluation Results

30-alert structured test set — 10 true positives, 10 false positives, 10 ambiguous:

| Metric | Result | Target |
|--------|--------|--------|
| Overall accuracy (TP + FP cases) | **90%** | ≥ 80% |
| False positive rate | **10%** | < 15% |
| Mean triage time | **16s** | < 90s |

Run the full evaluation: `cd backend && python3 evaluate.py`

Run the ablation study (logistics context vs. generic baseline): `cd backend && python3 evaluate_ablation.py`

---

## Project Structure

```
Final Project/
├── backend/
│   ├── main.py                    # FastAPI routes + SSE streaming
│   ├── report_generator.py        # PDF incident report (reportlab)
│   ├── evaluate.py                # 30-alert structured evaluation
│   ├── evaluate_ablation.py       # Ablation: with vs. without logistics context
│   ├── agent/
│   │   ├── graph.py               # LangGraph 5-node state machine
│   │   ├── state.py               # InvestigationState TypedDict
│   │   ├── knowledge_base/
│   │   │   └── logistics_ttps.json  # 10 freight-specific attack patterns
│   │   ├── nodes/
│   │   │   ├── _llm.py            # Shared LLM factory (Ollama / OpenAI)
│   │   │   ├── classifier.py
│   │   │   ├── investigator.py
│   │   │   ├── pivoteer.py
│   │   │   ├── impact_assessor.py
│   │   │   └── verdicteer.py
│   │   └── tools/
│   │       ├── ip_reputation.py   # AbuseIPDB + VirusTotal (demo mode built-in)
│   │       ├── tms_query.py       # Mock TMS REST client
│   │       └── bec_scorer.py      # Domain age + SPF/DKIM + lookalike + language
│   ├── .env                       # API keys (not committed)
│   ├── .env.example
│   └── requirements.txt
├── mock_tms/
│   ├── main.py                    # FastAPI TMS server (port 8001)
│   ├── database.py                # SQLite schema
│   ├── seed.py                    # 50 Faker freight records + demo hero shipments
│   └── requirements.txt
├── dashboard/
│   ├── src/
│   │   ├── App.jsx                # Main app — SSE handling, investigation state
│   │   └── components/
│   │       ├── InvestigationTimeline.jsx
│   │       └── IncidentCard.jsx
│   ├── index.html
│   ├── vite.config.js
│   └── package.json
├── start.sh                       # One-command launcher for all three services
└── CLAUDE.md                      # Full project specification
```

---

## Prerequisites

- **Python 3.11+**
- **Node.js 18+**
- **Ollama** with `llama3.1:8b` pulled — required for the default local LLM
- **OpenAI API key** — optional; only needed if switching from Ollama (`USE_OLLAMA=false`)
- **VirusTotal / AbuseIPDB API keys** — optional; both tools have a built-in demo mode for the standard demo scenario

---

## Setup

### 1. Install dependencies

```bash
# Backend
cd backend && pip install -r requirements.txt

# Mock TMS
cd ../mock_tms && pip install -r requirements.txt

# Dashboard
cd ../dashboard && npm install
```

### 2. Pull the local LLM

```bash
ollama pull llama3.1:8b
```

### 3. Configure environment variables

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env` — only `TMS_BASE_URL` is strictly required for demo mode:

```
TMS_BASE_URL=http://localhost:8001
USE_OLLAMA=true

# Optional — only needed for live threat intel lookups
OPENAI_API_KEY=sk-...
ABUSEIPDB_KEY=your_key_here
VIRUSTOTAL_KEY=your_key_here
```

### 4. Seed the mock TMS

```bash
cd mock_tms && python3 seed.py
```

Seeds 50 Faker-generated freight records including three pre-loaded high-value demo shipments:

| PRO Number | Commodity | Value |
|------------|-----------|-------|
| PRO-2026-88001 | Electronics | £42,000 |
| PRO-2026-88002 | Pharmaceuticals | £28,000 |
| PRO-2026-88003 | Luxury goods | £14,000 |

---

## Running

```bash
./start.sh
```

Starts all three services simultaneously:

| Service | URL | Purpose |
|---------|-----|---------|
| Mock TMS | http://localhost:8001/docs | Freight data, audit log, demo injection |
| Backend API | http://localhost:8000/docs | LangGraph agent + SSE stream |
| Dashboard | http://localhost:5173 | Investigation timeline + approvals |

Press **Ctrl+C** to stop all services.

---

## Demo Scenarios

Both are triggered from the dashboard with a single button click.

### Scenario 1 — TMS Credential Stuffing (~4 min)

Simulates an attacker using stolen credentials to access shipment manifests.

1. Alert injected: login from `185.220.101.9` (Tor exit node) into account `dispatcher_mk`
2. IP lookup → AbuseIPDB: 98% malicious; VirusTotal: 14 malicious feeds
3. TMS audit log → `dispatcher_mk` viewed all three high-value shipment manifests
4. Impact Assessor → **"3 shipments, £84,000, full manifest and collection addresses exposed"**
5. Verdict → **87% confidence: Credential Stuffing / Account Takeover**
6. One-click approval → account suspended

**Talking point:** *A standard SOC alert says "credential stuffing detected, priority HIGH." FreightGuard tells you exactly which shipments are at risk and what the attacker now knows.*

### Scenario 2 — BEC Invoice Fraud (~3 min)

Simulates a business email compromise attempt targeting a payment change request.

1. Email arrives from `payments@swift-carriers-eu.com` requesting a bank account change for carrier "Swift Carriers"
2. BEC scorer fires across four signals simultaneously:
   - Domain age: **12 days old**
   - SPF record: **missing**
   - Levenshtein distance from `swiftcarriers.eu`: **2**
   - Payment urgency language score: **0.87**
3. Verdict → **HIGH confidence BEC attempt. Do not process. Verify via phone.**
4. One-click generates incident report PDF with NIS2 notification section auto-populated

---

## Logistics-Specific Features

### Logistics TTP Knowledge Base (`logistics_ttps.json`)

10 attack patterns specific to freight and 3PL, at signal level — exact observable events, not generic descriptions. Covers: TMS credential stuffing, BEC invoice fraud, ransomware via RDP/EDI, cargo theft via route exfiltration, supply chain partner compromise, driver app credential harvest, EDI message injection, TMS API scraping, WMS insider threat, O365 account compromise. Sourced from FBI IC3 BEC reports, CISA logistics advisories, and Verizon DBIR transport sector data.

### Shipment Impact Estimator

When a TMS account is compromised, the Impact Assessor queries which active shipments that account can access, sums their total value, and flags high-risk commodity types (electronics, pharma, luxury). The £ figure is deterministic — it comes from a direct TMS database query. The LLM only writes the narrative sentence.

### BEC Email Scorer

Raises an alert only when multiple signals fire simultaneously — a single signal caps the composite score at 0.35 (below the alert threshold) to avoid false positives on newly-registered legitimate carrier domains. Signals: domain age (python-whois), SPF/DKIM/DMARC records (dnspython), lookalike domain detection with Levenshtein distance ≤3 (rapidfuzz), payment instruction language patterns.

### EDI Baseline Profiler

90-day per-partner statistical baseline: mean daily transaction volume, standard deviation, known source IP ranges, transaction time windows. Queried by the Investigator node during EDI anomaly investigations.

### Incident Report PDF

One-button PDF export post-verdict. Includes: incident timeline, evidence sources, verdict and confidence score, actions taken with approver identity and timestamp, remediation steps, and a NIS2/UK NIS notification section auto-populated from the verdict data. Generated with reportlab (pure Python, no system dependencies).

### Human-on-the-Loop Approval

Containment actions require one-click approval from the dashboard. Every approval/rejection is logged with timestamp and approver identity. The approval button locks after use.

---

## Research Contribution

The ablation study (`evaluate_ablation.py`) quantifies the value of logistics domain context. It runs the same 30-case test set twice — once with the full FreightGuard stack (logistics TTP KB + TMS Impact Assessor), once with a generic baseline (no TTP KB, no TMS data) — and compares accuracy and false positive rate.

```bash
cd backend
python3 evaluate.py           # run full evaluation first
python3 evaluate_ablation.py  # compare with generic baseline
```

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Agent framework | LangGraph 0.2 (stateful cyclic graph, node-level SSE streaming) |
| LLM — local dev | Llama 3.1 8B via Ollama |
| LLM — production | GPT-4o-mini (set `USE_OLLAMA=false`) |
| Threat intel | VirusTotal API, AbuseIPDB API |
| BEC detection | dnspython, python-whois, rapidfuzz |
| API backend | FastAPI + SSE-Starlette |
| Dashboard | React 18 + Vite |
| Report generation | reportlab (pure Python PDF) |
| Mock TMS | FastAPI + SQLite + Faker |

Runs on Apple Silicon. Local LLM via Ollama — no API cost during development.

---

## Pricing Context

FreightGuard is positioned at £300–600/month against enterprise MDR solutions (Darktrace, Rapid7) at £2,000–8,000/month. The differentiation is price, setup speed (no 6-week onboarding), and logistics-specific context that generic SOC tools lack.
