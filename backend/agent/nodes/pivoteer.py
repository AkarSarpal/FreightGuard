"""Node 3: Pivoteer — evaluates evidence quality and routes the investigation."""
import json
from datetime import datetime

from langchain_core.messages import SystemMessage, HumanMessage

from ..state import InvestigationState
from ._llm import get_llm, extract_json


async def pivoteer_node(state: InvestigationState) -> dict:
    """Evaluate evidence collected so far and decide: proceed to impact assessment or gather more."""
    steps = list(state.get("investigation_steps", []))

    alert_type = state["raw_alert"].get("alert_type", "")
    is_bec = alert_type == "BEC_EMAIL" or state.get("attack_class") == "FG-002"

    evidence_summary = {
        "attack_class": state.get("attack_class"),
        "attack_name": state.get("attack_name"),
        "alert_type": alert_type,
        "ip_verdict": state.get("ip_reputation", {}).get("verdict") if state.get("ip_reputation") else None,
        "account_events": (
            len(state.get("account_history", {}).get("entries", []))
            if state.get("account_history") else 0
        ),
    }
    if is_bec:
        evidence_summary["bec_score"] = (
            state.get("tms_audit", {}).get("bec_result", {}).get("composite_score")
            if state.get("tms_audit") else None
        )

    # Build the rule that applies to this specific alert type only
    alert_type_rule = {
        "LOGIN_ANOMALY": "sufficient if ip_verdict=malicious AND account_events > 10",
        "BEC_EMAIL": "sufficient if bec_score > 0.5 with 2+ active signals",
        "EDI_ANOMALY": "sufficient if volume deviation is documented",
    }.get(alert_type, "sufficient if primary signals are present and consistent")

    system_prompt = f"""You are a senior freight logistics cybersecurity analyst.
You are the Pivoteer node in a 5-node investigation agent.

This alert is type: {alert_type}. Evaluate ONLY the rule for this alert type.
Be conservative — false positives damage trust with SMB customers.

Rule for {alert_type}:
  {alert_type_rule}

General rule (any type): inconclusive if signals contradict each other.

Respond with ONLY valid JSON (no extra text, no markdown):
{{
  "evidence_quality": "<sufficient|needs_more|inconclusive>",
  "pivot_notes": "<1-2 sentences specific to this alert type>",
  "confidence_so_far": 0.0
}}"""

    user_msg = f"Evidence so far:\n{json.dumps(evidence_summary, indent=2)}"

    llm = get_llm()
    response = await llm.ainvoke([
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_msg),
    ])

    result = extract_json(response.content)
    if not result.get("evidence_quality"):
        result = {
            "evidence_quality": "sufficient",
            "pivot_notes": "Proceeding to impact assessment based on available evidence.",
            "confidence_so_far": 0.7,
        }

    steps.append({
        "timestamp": datetime.now().isoformat(),
        "node": "pivoteer",
        "finding": f"Evidence quality: {result['evidence_quality'].upper()} — {result['pivot_notes']}",
        "detail": f"Confidence so far: {result.get('confidence_so_far', 0):.0%}",
        "severity": "info",
    })

    return {
        "evidence_quality": result["evidence_quality"],
        "pivot_notes": result["pivot_notes"],
        "investigation_steps": steps,
        "current_node": "impact_assessor",
    }
