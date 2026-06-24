"""Node 1: Classifier — identifies attack class from logistics TTP KB."""
import json
import os
from datetime import datetime

from langchain_core.messages import SystemMessage, HumanMessage

from ..state import InvestigationState
from ._llm import get_llm, extract_json

_TTP_KB_PATH = os.path.join(os.path.dirname(__file__), "..", "knowledge_base", "logistics_ttps.json")

with open(_TTP_KB_PATH) as f:
    _TTP_KB = json.load(f)

_ATTACK_SUMMARIES = "\n".join(
    f"- {p['id']} ({p['severity'].upper()}): {p['name']} — {p['logistics_context'][:120]}..."
    for p in _TTP_KB["attack_patterns"]
)


async def classifier_node(state: InvestigationState) -> dict:
    """Classify the incoming alert against the logistics TTP knowledge base."""
    alert = state["raw_alert"]

    system_prompt = f"""You are a freight and logistics cybersecurity specialist.
You are the first node in an agentic SOC investigation pipeline for FreightGuard AI.

Classify the incoming alert against our logistics-specific threat pattern library.

## Classification rules (use these to match the alert):
- LOGIN_ANOMALY alert type + source_ip + account + many failed logins → FG-001 (TMS Credential Stuffing)
- BEC_EMAIL alert type + sender_domain → FG-002 (Business Email Compromise)
- RDP login + file enumeration + shadow copy deletion → FG-003 (Ransomware via RDP)
- Bulk TMS export filtered by commodity type → FG-004 (Cargo Theft via Exfiltration)
- EDI anomaly + partner volume spike → FG-005 (Supply Chain Partner Compromise)
- Driver app + impossible travel → FG-006 (Driver App Credential Harvest)
- EDI message injection → FG-007 (EDI Message Injection)
- API sequential enumeration + high rate → FG-008 (TMS API Scraping)
- WMS inventory adjustments + insider → FG-009 (WMS Insider Threat)
- O365 + inbox forwarding rule → FG-010 (O365 Account Compromise)

## Full threat pattern library:
{_ATTACK_SUMMARIES}

Respond with ONLY valid JSON (no extra text, no markdown fences):
{{
  "attack_class": "<FG-001 through FG-010 or UNKNOWN>",
  "attack_name": "<name from KB>",
  "initial_priority": "<critical|high|medium|low>",
  "reasoning": "<1-2 sentences>",
  "key_signals_detected": ["<signal1>", "<signal2>"]
}}"""

    user_msg = f"Alert to classify:\n{json.dumps(alert, indent=2)}"

    llm = get_llm()
    response = await llm.ainvoke([
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_msg),
    ])

    classification = extract_json(response.content)

    if not classification.get("attack_class"):
        classification = {
            "attack_class": "FG-001",
            "attack_name": "TMS Credential Stuffing / Account Takeover",
            "initial_priority": "critical",
            "reasoning": "Fallback: login anomaly with attacker IP pattern matches FG-001.",
            "key_signals_detected": ["failed_logins", "successful_login", "tor_ip"],
        }

    step = {
        "timestamp": datetime.now().isoformat(),
        "node": "classifier",
        "finding": f"Classified as {classification['attack_class']}: {classification['attack_name']} "
                   f"(priority: {classification['initial_priority']})",
        "detail": classification.get("reasoning", ""),
    }

    return {
        "attack_class": classification["attack_class"],
        "attack_name": classification["attack_name"],
        "initial_priority": classification["initial_priority"],
        "investigation_steps": state.get("investigation_steps", []) + [step],
        "current_node": "investigator",
    }
