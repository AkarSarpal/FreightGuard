"""LangGraph state schema for FreightGuard investigation agent."""
from typing import TypedDict, Optional, Any


class InvestigationState(TypedDict):
    # Input
    alert_id: str
    alert_type: str          # e.g. "LOGIN_ANOMALY", "BEC_EMAIL", "EDI_ANOMALY"
    raw_alert: dict          # raw alert payload from SIEM or TMS

    # Classifier output
    attack_class: str        # FG-001 through FG-010
    attack_name: str
    initial_priority: str    # critical / high / medium / low

    # Investigator output
    investigation_steps: list[dict]   # [{timestamp, step, tool, result, finding}]
    ip_reputation: Optional[dict]
    account_history: Optional[dict]
    tms_audit: Optional[dict]

    # Pivoteer output
    evidence_quality: str    # sufficient / needs_more / inconclusive
    pivot_notes: str

    # Impact Assessor output
    shipments_at_risk: list[dict]
    total_cargo_value: float
    high_risk_commodities: list[str]
    business_impact_summary: str

    # Verdicteer output
    verdict: str             # CONFIRMED_THREAT / LIKELY_THREAT / LIKELY_FP / INSUFFICIENT_DATA
    confidence: float        # 0.0–1.0
    verdict_reasoning: str
    recommended_actions: list[str]
    plain_english_summary: str

    # Stream control
    current_node: str
    completed: bool
    error: Optional[str]
