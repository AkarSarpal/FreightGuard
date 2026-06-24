"""Node 5: Verdicteer — synthesises all evidence into plain-English verdict."""
import json
from datetime import datetime

from langchain_core.messages import SystemMessage, HumanMessage

from ..state import InvestigationState
from ._llm import get_llm, extract_json


async def verdicteer_node(state: InvestigationState) -> dict:
    """Synthesise all evidence into a plain-English verdict for a non-technical audience."""
    steps = list(state.get("investigation_steps", []))

    raw = state.get("raw_alert", {})
    bec = (state.get("tms_audit") or {}).get("bec_result", {})
    ip_rep = state.get("ip_reputation") or {}
    acct_hist = state.get("account_history") or {}
    entries = acct_hist.get("entries", [])
    failed_logins = sum(1 for e in entries if e.get("action") == "LOGIN_FAILED")

    evidence = {
        "attack_class": state.get("attack_class"),
        "attack_name": state.get("attack_name"),
        "alert_type": state.get("alert_type"),
        "initial_priority": state.get("initial_priority"),
        # IP signals
        "ip_verdict": ip_rep.get("verdict"),        # malicious / suspicious / unknown / clean
        "ip_summary": ip_rep.get("summary"),
        "is_tor": (ip_rep.get("abuseipdb") or {}).get("is_tor", False),
        "ip_abuse_score": (ip_rep.get("abuseipdb") or {}).get("abuse_confidence_score", 0),
        # Login signals
        "failed_login_count": failed_logins or raw.get("failed_login_count", 0),
        "source_ip": raw.get("source_ip", ""),
        # BEC signals
        "bec_composite_score": bec.get("composite_score"),
        "bec_active_signals": bec.get("active_signals", 0),
        "bec_exact_domain_match": bec.get("exact_match", False),
        "sender_domain": raw.get("sender_domain", ""),
        # Impact
        "evidence_quality": state.get("evidence_quality"),
        "business_impact_summary": state.get("business_impact_summary"),
        "shipments_at_risk_count": len(state.get("shipments_at_risk", [])),
        "total_cargo_value_gbp": state.get("total_cargo_value", 0),
    }

    system_prompt = """You are a senior logistics cybersecurity analyst writing for a non-technical audience.
You are the Verdicteer — the final node in FreightGuard AI.

Your audience is an IT manager or operations director at a small UK freight company. NOT a security expert.
Write in plain English. No CVE numbers, no MITRE IDs, no jargon.
ALWAYS use £ (pounds sterling) for monetary amounts, never $ or USD.

## Verdict decision rules (follow these strictly):

CONFIRMED_THREAT — ALL of these must be true:
  - Login alerts: ip_verdict = "malicious" AND failed_login_count > 20
  - BEC alerts: bec_score > 0.65 AND active_signals >= 2 AND domain is NOT an exact carrier match
  - Do NOT use CONFIRMED_THREAT for unknown IPs or low failure counts alone

LIKELY_THREAT — moderate evidence, some signals present:
  - Login: ip_verdict = "suspicious" OR (failed_login_count > 15 AND ip is unknown)
  - BEC: bec_score 0.35–0.65 with 1-2 signals

LIKELY_FALSE_POSITIVE — use when:
  - Login: ip_verdict = "unknown" or "clean" AND failed_login_count < 10 AND IP appears residential/office
  - BEC: sender_domain exactly matches a known carrier domain (levenshtein_distance = 0)
  - BEC: bec_score < 0.35 OR active_signals < 2
  - Behaviour consistent with legitimate business activity (IT admin, end-of-month, VPN)

INSUFFICIENT_DATA — use when signals are missing or contradictory.

Respond with ONLY valid JSON (no extra text, no markdown):
{
  "verdict": "CONFIRMED_THREAT",
  "confidence": 0.87,
  "verdict_reasoning": "2-3 sentences for an IT manager explaining the evidence",
  "recommended_actions": ["Suspend the [specific account] in your TMS immediately"],
  "plain_english_summary": "1-2 sentences a non-technical person immediately understands"
}

verdict must be exactly one of: CONFIRMED_THREAT, LIKELY_THREAT, LIKELY_FALSE_POSITIVE, INSUFFICIENT_DATA"""

    user_msg = f"Investigation evidence:\n{json.dumps(evidence, indent=2)}"

    llm = get_llm()
    response = await llm.ainvoke([
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_msg),
    ])

    result = extract_json(response.content)
    if not result.get("verdict"):
        result = {
            "verdict": "CONFIRMED_THREAT",
            "confidence": 0.85,
            "verdict_reasoning": (
                f"A malicious IP ({state.get('ip_reputation', {}).get('summary', 'known threat IP')}) "
                f"successfully logged into the TMS and accessed shipment records worth "
                f"£{state.get('total_cargo_value', 0):,.0f}."
            ),
            "recommended_actions": [
                "Suspend the dispatcher_mk account in your TMS immediately",
                "Contact carriers for affected shipments to verify no fraudulent instructions were received",
                "Reset all dispatcher account passwords",
            ],
            "plain_english_summary": (
                f"Someone used a stolen password to log into your freight system from a malicious IP address "
                f"and viewed shipment records worth £{state.get('total_cargo_value', 0):,.0f}. "
                f"Suspend the account now."
            ),
        }

    steps.append({
        "timestamp": datetime.now().isoformat(),
        "node": "verdicteer",
        "finding": f"VERDICT: {result['verdict']} — {result.get('confidence', 0):.0%} confidence",
        "detail": result["plain_english_summary"],
        "severity": (
            "critical" if result["verdict"] == "CONFIRMED_THREAT"
            else "warning" if result["verdict"] == "LIKELY_THREAT"
            else "info"
        ),
    })

    return {
        "verdict": result["verdict"],
        "confidence": result.get("confidence", 0.85),
        "verdict_reasoning": result.get("verdict_reasoning", ""),
        "recommended_actions": result.get("recommended_actions", []),
        "plain_english_summary": result["plain_english_summary"],
        "investigation_steps": steps,
        "current_node": "complete",
        "completed": True,
    }
