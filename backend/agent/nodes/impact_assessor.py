"""Node 4: Impact Assessor — estimates business consequence.
Numbers come from deterministic TMS queries, not LLM arithmetic."""
from datetime import datetime

from ..state import InvestigationState
from ..tools.tms_query import get_shipments_accessed_by_account


HIGH_RISK_COMMODITIES = {
    "electronics", "pharmaceuticals", "luxury goods",
    "medical devices", "jewellery", "jewelry", "precious metals",
}


async def impact_assessor_node(state: InvestigationState) -> dict:
    """Query TMS for actual business impact. Numbers are deterministic."""
    steps = list(state.get("investigation_steps", []))
    alert = state["raw_alert"]
    attack_class = state.get("attack_class", "UNKNOWN")

    shipments_at_risk = []
    total_cargo_value = 0.0
    high_risk_commodities = []
    business_impact_summary = ""

    # ── Account takeover / credential stuffing (FG-001) ───────────────────────
    account = alert.get("account") or alert.get("username")
    if account:
        steps.append({
            "timestamp": datetime.now().isoformat(),
            "node": "impact_assessor",
            "finding": f"Querying TMS for shipments accessed by {account}...",
            "detail": "Checking which shipment manifests the compromised account viewed",
        })

        try:
            result = await get_shipments_accessed_by_account(account, since_minutes=60)
            shipments_at_risk = result.get("shipments", [])
            total_cargo_value = result.get("total_cargo_value", 0.0)
            high_risk_commodities = list({
                s["commodity_type"] for s in result.get("high_risk_shipments", [])
            })

            if shipments_at_risk:
                commodity_list = ", ".join(high_risk_commodities) if high_risk_commodities else "standard cargo"
                business_impact_summary = (
                    f"{len(shipments_at_risk)} shipment{'s' if len(shipments_at_risk) != 1 else ''} "
                    f"totalling £{total_cargo_value:,.0f} may have been exposed. "
                    f"High-risk cargo types: {commodity_list}. "
                    f"Collection addresses and carrier contacts are now potentially known to the attacker."
                )
            else:
                business_impact_summary = (
                    f"No shipment records accessed by {account} in the past hour. "
                    f"Business impact limited to account compromise — no cargo data exposed."
                )

            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "impact_assessor",
                "finding": (
                    f"{len(shipments_at_risk)} shipments at risk · "
                    f"£{total_cargo_value:,.0f} combined value"
                ),
                "detail": business_impact_summary,
                "severity": "critical" if total_cargo_value > 10000 else "warning",
            })

        except Exception as e:
            business_impact_summary = f"Impact assessment unavailable: {e}"
            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "impact_assessor",
                "finding": f"TMS impact query failed: {e}",
                "severity": "error",
            })

    # ── BEC email fraud (FG-002) ───────────────────────────────────────────────
    elif attack_class == "FG-002":
        payment_amount = alert.get("payment_amount", 0)
        carrier_name = alert.get("carrier_name", "unknown carrier")
        business_impact_summary = (
            f"If processed, payment instruction from {alert.get('sender_domain')} "
            f"would redirect payment to attacker-controlled account. "
            f"Estimated financial exposure: £{payment_amount:,.0f} for carrier {carrier_name}."
            if payment_amount
            else
            f"Payment instruction email flagged as BEC attempt targeting carrier {carrier_name}. "
            f"Do not process any bank account changes until verified by phone."
        )

        steps.append({
            "timestamp": datetime.now().isoformat(),
            "node": "impact_assessor",
            "finding": f"BEC impact: payment fraud attempt targeting {carrier_name}",
            "detail": business_impact_summary,
            "severity": "critical",
        })

    # ── Generic fallback ───────────────────────────────────────────────────────
    else:
        business_impact_summary = (
            f"Impact assessment for {attack_class}: manual review recommended. "
            f"Insufficient structured data to estimate financial exposure automatically."
        )
        steps.append({
            "timestamp": datetime.now().isoformat(),
            "node": "impact_assessor",
            "finding": "Impact estimate requires manual review",
            "detail": business_impact_summary,
            "severity": "info",
        })

    return {
        "shipments_at_risk": shipments_at_risk,
        "total_cargo_value": total_cargo_value,
        "high_risk_commodities": high_risk_commodities,
        "business_impact_summary": business_impact_summary,
        "investigation_steps": steps,
        "current_node": "verdicteer",
    }
