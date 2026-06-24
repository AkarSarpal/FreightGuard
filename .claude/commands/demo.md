Walk the user through one of the two FreightGuard AI live demo scenarios. Ask which scenario they want to run, then guide them step by step through the full demo script including setup, talking points, pause moments, and the action to take at each step.

---

## How to use this command

Ask the user:

> **Which scenario do you want to run?**
> 1. TMS Credential Stuffing — account takeover via brute-force (4 min)
> 2. BEC Invoice Fraud — carrier impersonation via lookalike domain (3 min)

Then walk through the steps below for the chosen scenario. For each step, tell the user:
- What to **do** (click, run script, show screen)
- What to **say** (talking points and quotes are in italics)
- When to **pause** (marked with ⏸)

---

## Pre-demo checklist (run before either scenario)

- [ ] Mock TMS running at localhost (FastAPI + SQLite)
- [ ] Elastic Stack ingesting logs
- [ ] FreightGuard dashboard open in browser (React dev server)
- [ ] Three high-value shipments pre-loaded: Electronics £42K, Pharmaceuticals £28K, Luxury goods £14K
- [ ] Second screen or split view ready: TMS on left, FreightGuard dashboard on right
- [ ] Mobile device open to dashboard approval URL (for Scenario 1 step 3)

---

## Scenario 1 — TMS Credential Stuffing (4 min)

### Setup (1 min)
**Do:** Show the mock FreightCo TMS on screen — dispatcher portal with shipment records, carrier accounts, login audit log.
**Say:** *"This is a simulated freight company TMS. These are the same kind of systems used by thousands of 3PLs and freight forwarders across the UK — mostly cloud-hosted, often without MFA, always under attack."*
Point out the three high-value shipments and their values. Switch to the FreightGuard dashboard — show it empty, waiting.

### Alert fires (30 sec)
**Do:** Run the credential stuffing simulation script.
**Watch:** The alert card appears on the dashboard. The investigation timeline starts filling in — step by step, with timestamps.

### Investigation unfolds (2 min)
Watch the agent work through each node. Narrate as each step appears:

- **IP lookup fires** → *"AbuseIPDB: 98% confidence — Tor exit node. VirusTotal: flagged in 14 threat feeds."*
- **Account lookup** → *"One successful login at 09:11 from the same IP range. Account: dispatcher_mk, last normal login 3 days ago."*
- **TMS audit query** → *"The compromised account viewed the full shipment manifest for all three high-value loads — including collection addresses."*
- **Impact Assessor fires** → *"£84,000 across 3 shipments. Full cargo details and collection addresses are now in the attacker's hands."*
- **Verdict card appears** → "87% confidence: Credential Stuffing / Account Takeover. Recommend: suspend account immediately, notify carrier contacts for affected shipments."

⏸ **Pause here.** Say: *"A standard SOC alert would say 'credential stuffing detected, priority HIGH'. FreightGuard told you exactly which shipments are at risk and what the attacker now knows. That's the difference."*

### Human approval (30 sec)
**Do:** Show the approval button: "Suspend dispatcher_mk account? YES / NO". Click YES — ideally from the mobile device.
**Watch:** Confirmation appears: "Action taken: account suspended. Approved by: [name]. 09:14:38."
**Say:** *"The IT manager approved this from their phone while on site. Every action is logged with who approved it and when — that's your audit trail."*

---

## Scenario 2 — BEC Invoice Fraud (3 min)

### Alert fires (30 sec)
**Do:** Trigger the BEC scenario — an inbound email arrives to accounts@freightco.com from payments@swift-carriers-eu.com requesting a bank account change for carrier "Swift Carriers".
**Watch:** BEC scorer fires on the dashboard.

### BEC scorer results (1.5 min)
Walk through each signal as it appears:
- **Domain age:** *"Registered 12 days ago."*
- **SPF/DKIM:** *"No SPF record. DKIM missing."*
- **Lookalike detection:** *"Levenshtein distance of 2 from swiftcarriers.eu — the real carrier domain in our database."*
- **Language pattern:** *"Payment urgency framing detected. BEC score: 0.87 / 1.0."*

### Verdict (30 sec)
**Watch:** Verdict card appears: "HIGH confidence BEC attempt. This email is likely impersonating Swift Carriers EU. Do not process payment instruction. Verify via phone using the number on file."
**Say:** *"Average BEC loss in freight is £150–500K per incident. This one took 28 seconds to catch."*

### Incident report (30 sec)
**Do:** Click "Generate Report" on either incident. Show the PDF — two pages, incident timeline, evidence, actions taken, NIS2 Notification Requirements section auto-populated.
**Say:** *"This report took 0 seconds to generate. Without FreightGuard, this document would take a non-security IT manager 6–8 hours to write after an incident — if they wrote it at all."*
Consider printing a physical copy to hand to the examiner.

---

## After both scenarios — closing line

*"FreightGuard doesn't replace a SOC analyst — it gives a 200-person freight company something they've never had: a Tier-1 analyst that's always on, knows what their TMS looks like, and can tell their ops director exactly what's at risk in terms they understand."*
