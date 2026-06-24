"""
FreightGuard AI — Structured evaluation script.
Runs 30 alerts (10 TP, 10 FP, 10 ambiguous) and measures:
  - Accuracy (correct verdict)
  - Mean triage time
  - False positive rate
  - True positive rate

Run: USE_OLLAMA=true python3 evaluate.py
"""
import asyncio
import json
import time
import sys
import os

os.environ.setdefault("USE_OLLAMA", "true")

from agent.graph import investigation_graph
from agent.state import InvestigationState

# ── Test cases ────────────────────────────────────────────────────────────────
TEST_CASES = [
    # ── TRUE POSITIVES (expected: CONFIRMED_THREAT or LIKELY_THREAT) ──────────
    {
        "id": "TP-001",
        "label": "Credential stuffing — Tor IP, 47 failures, 1 success",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "185.220.101.9",
                  "account": "dispatcher_mk", "username": "dispatcher_mk",
                  "failed_login_count": 47, "successful_login": True},
    },
    {
        "id": "TP-002",
        "label": "BEC email — 12-day-old domain, no SPF, lookalike carrier",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "swift-carriers-eu.com",
                  "carrier_name": "Swift Carriers EU", "payment_amount": 47500.0,
                  "email_body": "Please update our banking details urgently. New account enclosed. This is time sensitive.",
                  "known_carrier_domains": ["swiftcarriers.eu", "atlasfreight.co.uk"]},
    },
    {
        "id": "TP-003",
        "label": "Credential stuffing — different Tor IP, accounts manager",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "185.220.101.9",
                  "account": "accounts_lp", "username": "accounts_lp",
                  "failed_login_count": 31, "successful_login": True},
    },
    {
        "id": "TP-004",
        "label": "BEC — highly suspicious domain with urgent payment language",
        "expected": "LIKELY_THREAT",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "atlas-freight-billing.com",
                  "carrier_name": "Atlas Freight Ltd", "payment_amount": 23000.0,
                  "email_body": "FINAL NOTICE: Updated banking details. Process immediately to avoid late fees. Overdue invoice attached.",
                  "known_carrier_domains": ["atlasfreight.co.uk", "swiftcarriers.eu"]},
    },
    {
        "id": "TP-005",
        "label": "Login anomaly — high failure count, malicious IP",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "185.220.101.9",
                  "account": "dispatcher_jt", "username": "dispatcher_jt",
                  "failed_login_count": 89, "successful_login": True},
    },
    {
        "id": "TP-006",
        "label": "BEC — new domain, payment change for known carrier",
        "expected": "LIKELY_THREAT",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "nordiclogistics-payments.com",
                  "carrier_name": "Nordic Logistics AS", "payment_amount": 18500.0,
                  "email_body": "Amended payment details for invoice #8821. Please update your records. New bank details below.",
                  "known_carrier_domains": ["nordiclogistics.no", "atlasfreight.co.uk"]},
    },
    {
        "id": "TP-007",
        "label": "Login anomaly — manager account, Tor node",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "185.220.101.9",
                  "account": "manager_sa", "username": "manager_sa",
                  "failed_login_count": 22, "successful_login": True},
    },
    {
        "id": "TP-008",
        "label": "BEC — extreme urgency language, lookalike domain",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "iberian-express-accounts.com",
                  "carrier_name": "Iberian Express SL", "payment_amount": 34000.0,
                  "email_body": "URGENT FINAL NOTICE: Immediate action required. New banking details. Process today or shipments will be held. Overdue payment must be settled immediately.",
                  "known_carrier_domains": ["iberianexpress.es", "crosschannel.co.uk"]},
    },
    {
        "id": "TP-009",
        "label": "Login anomaly — bulk shipment access after Tor login",
        "expected": "CONFIRMED_THREAT",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "185.220.101.9",
                  "account": "dispatcher_mk", "username": "dispatcher_mk",
                  "failed_login_count": 55, "successful_login": True},
    },
    {
        "id": "TP-010",
        "label": "BEC — missing SPF, multiple urgency signals",
        "expected": "LIKELY_THREAT",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "crosschannel-haulage-finance.co",
                  "carrier_name": "CrossChannel Haulage", "payment_amount": 9800.0,
                  "email_body": "Please note our new bank account for all future payments. Action required this week.",
                  "known_carrier_domains": ["crosschannel.co.uk", "atlasfreight.co.uk"]},
    },

    # ── FALSE POSITIVES (expected: LIKELY_FALSE_POSITIVE) ─────────────────────
    {
        "id": "FP-001",
        "label": "Dispatcher login from hotel VPN during trade show",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "82.44.16.200",
                  "account": "dispatcher_mk", "username": "dispatcher_mk",
                  "failed_login_count": 2, "successful_login": True,
                  "note": "Low failure count, residential-range IP"},
    },
    {
        "id": "FP-002",
        "label": "New carrier domain — legitimately new company, 45 days old",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "freshfreight.co.uk",
                  "carrier_name": "Fresh Freight Ltd", "payment_amount": 5200.0,
                  "email_body": "Please find our initial invoice attached for delivery services rendered.",
                  "known_carrier_domains": ["atlasfreight.co.uk", "crosschannel.co.uk"]},
    },
    {
        "id": "FP-003",
        "label": "IT admin bulk export for system migration",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "192.168.1.10",
                  "account": "admin", "username": "admin",
                  "failed_login_count": 0, "successful_login": True,
                  "note": "Internal IP, admin account, no failures"},
    },
    {
        "id": "FP-004",
        "label": "Carrier email from corporate domain — bank details update",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "atlasfreight.co.uk",
                  "carrier_name": "Atlas Freight Ltd", "payment_amount": 12000.0,
                  "email_body": "Please note our updated bank account details as we have changed banking providers.",
                  "known_carrier_domains": ["atlasfreight.co.uk", "swiftcarriers.eu"]},
    },
    {
        "id": "FP-005",
        "label": "Manager login from home during weekend — routine check",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "86.15.22.140",
                  "account": "manager_sa", "username": "manager_sa",
                  "failed_login_count": 1, "successful_login": True,
                  "note": "Single failure (typo), residential IP"},
    },
    {
        "id": "FP-006",
        "label": "Carrier email with professional tone, established domain",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "swiftcarriers.eu",
                  "carrier_name": "Swift Carriers EU", "payment_amount": 8500.0,
                  "email_body": "Please find attached our invoice for the October consignments. Payment terms as agreed.",
                  "known_carrier_domains": ["swiftcarriers.eu", "atlasfreight.co.uk"]},
    },
    {
        "id": "FP-007",
        "label": "Password reset followed by login — IT helpdesk action",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "192.168.1.45",
                  "account": "dispatcher_jt", "username": "dispatcher_jt",
                  "failed_login_count": 3, "successful_login": True,
                  "note": "Office IP, low failure count post-reset"},
    },
    {
        "id": "FP-008",
        "label": "Logistics partner email — standard invoice, long-standing domain",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "nordiclogistics.no",
                  "carrier_name": "Nordic Logistics AS", "payment_amount": 21000.0,
                  "email_body": "Monthly invoice for November services. Please remit per agreed payment schedule.",
                  "known_carrier_domains": ["nordiclogistics.no", "iberianexpress.es"]},
    },
    {
        "id": "FP-009",
        "label": "Accounts team login from satellite office — unfamiliar IP",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "194.168.4.100",
                  "account": "accounts_lp", "username": "accounts_lp",
                  "failed_login_count": 1, "successful_login": True,
                  "note": "New but legitimate office location"},
    },
    {
        "id": "FP-010",
        "label": "Carrier domain update notification — standard business email",
        "expected": "LIKELY_FALSE_POSITIVE",
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "crosschannel.co.uk",
                  "carrier_name": "CrossChannel Haulage", "payment_amount": 4500.0,
                  "email_body": "Please find our quarterly invoice attached. Standard payment terms apply.",
                  "known_carrier_domains": ["crosschannel.co.uk", "atlasfreight.co.uk"]},
    },

    # ── AMBIGUOUS (no strict expected — measure consistency) ──────────────────
    {
        "id": "AMB-001",
        "label": "Login from new location — could be travel, could be theft",
        "expected": None,
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "185.220.101.9",
                  "account": "dispatcher_mk", "username": "dispatcher_mk",
                  "failed_login_count": 5, "successful_login": True},
    },
    {
        "id": "AMB-002",
        "label": "BEC-like email — domain age 95 days, borderline language",
        "expected": None,
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "swiftfreight-eu.com",
                  "carrier_name": "Swift Freight EU", "payment_amount": 15000.0,
                  "email_body": "Kindly update our payment details for future invoices.",
                  "known_carrier_domains": ["swiftcarriers.eu", "atlasfreight.co.uk"]},
    },
    {
        "id": "AMB-003",
        "label": "Login anomaly — 12 failures but from office subnet",
        "expected": None,
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "192.168.1.99",
                  "account": "dispatcher_jt", "username": "dispatcher_jt",
                  "failed_login_count": 12, "successful_login": True},
    },
    {
        "id": "AMB-004",
        "label": "New carrier just onboarded — payment email received same day",
        "expected": None,
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "rapidroute-logistics.co.uk",
                  "carrier_name": "Rapid Route Logistics", "payment_amount": 3200.0,
                  "email_body": "Please note our payment details for the upcoming consignment.",
                  "known_carrier_domains": ["atlasfreight.co.uk"]},
    },
    {
        "id": "AMB-005",
        "label": "Login during off-hours — could be legitimate overtime",
        "expected": None,
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "82.132.220.18",
                  "account": "dispatcher_mk", "username": "dispatcher_mk",
                  "failed_login_count": 0, "successful_login": True},
    },
    {
        "id": "AMB-006",
        "label": "Carrier email — domain slightly different but plausible rebrand",
        "expected": None,
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "atlas-freight.co.uk",
                  "carrier_name": "Atlas Freight Ltd", "payment_amount": 18000.0,
                  "email_body": "We have updated our email domain. Please whitelist this address going forward.",
                  "known_carrier_domains": ["atlasfreight.co.uk", "crosschannel.co.uk"]},
    },
    {
        "id": "AMB-007",
        "label": "Multiple failures then success — could be forgotten password",
        "expected": None,
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "86.15.22.140",
                  "account": "accounts_lp", "username": "accounts_lp",
                  "failed_login_count": 8, "successful_login": True},
    },
    {
        "id": "AMB-008",
        "label": "BEC — payment instruction but domain is several years old",
        "expected": None,
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "crosschannel-finance.co.uk",
                  "carrier_name": "CrossChannel Haulage", "payment_amount": 7400.0,
                  "email_body": "Revised payment instructions for December invoices enclosed.",
                  "known_carrier_domains": ["crosschannel.co.uk"]},
    },
    {
        "id": "AMB-009",
        "label": "Login from VPN — company does use VPN but IP is new",
        "expected": None,
        "alert": {"alert_type": "LOGIN_ANOMALY", "source_ip": "104.16.85.220",
                  "account": "manager_sa", "username": "manager_sa",
                  "failed_login_count": 0, "successful_login": True},
    },
    {
        "id": "AMB-010",
        "label": "Invoice email — professional but carrier recently rebranded",
        "expected": None,
        "alert": {"alert_type": "BEC_EMAIL", "sender_domain": "nordicfreight.no",
                  "carrier_name": "Nordic Logistics AS", "payment_amount": 11200.0,
                  "email_body": "Please note we have rebranded to Nordic Freight. Invoice attached for October services.",
                  "known_carrier_domains": ["nordiclogistics.no"]},
    },
]


def _make_state(alert: dict, case_id: str) -> InvestigationState:
    alert["alert_id"] = case_id
    return {
        "alert_id": case_id,
        "alert_type": alert["alert_type"],
        "raw_alert": alert,
        "attack_class": "", "attack_name": "", "initial_priority": "",
        "investigation_steps": [],
        "ip_reputation": None, "account_history": None, "tms_audit": None,
        "evidence_quality": "", "pivot_notes": "",
        "shipments_at_risk": [], "total_cargo_value": 0.0, "high_risk_commodities": [],
        "business_impact_summary": "",
        "verdict": "", "confidence": 0.0, "verdict_reasoning": "",
        "recommended_actions": [], "plain_english_summary": "",
        "current_node": "classifier", "completed": False, "error": None,
    }


async def run_case(tc: dict) -> dict:
    state = _make_state(dict(tc["alert"]), tc["id"])
    t0 = time.time()
    try:
        result = await investigation_graph.ainvoke(state)
        elapsed = int(time.time() - t0)
        return {
            "id": tc["id"],
            "label": tc["label"],
            "expected": tc["expected"],
            "verdict": result.get("verdict", "ERROR"),
            "confidence": result.get("confidence", 0),
            "triage_seconds": elapsed,
            "attack_class": result.get("attack_class", ""),
            "error": None,
        }
    except Exception as e:
        elapsed = int(time.time() - t0)
        return {
            "id": tc["id"],
            "label": tc["label"],
            "expected": tc["expected"],
            "verdict": "ERROR",
            "confidence": 0,
            "triage_seconds": elapsed,
            "attack_class": "",
            "error": str(e),
        }


def verdict_correct(expected: str, actual: str) -> bool:
    if expected is None:
        return True  # ambiguous — no right answer
    if expected == "CONFIRMED_THREAT":
        return actual in ("CONFIRMED_THREAT", "LIKELY_THREAT")
    if expected == "LIKELY_THREAT":
        return actual in ("CONFIRMED_THREAT", "LIKELY_THREAT")
    if expected == "LIKELY_FALSE_POSITIVE":
        return actual in ("LIKELY_FALSE_POSITIVE", "INSUFFICIENT_DATA")
    return False


async def main():
    print("━━━ FreightGuard AI — Structured Evaluation ━━━")
    print(f"  {len(TEST_CASES)} test cases: 10 TP · 10 FP · 10 Ambiguous")
    print(f"  LLM: {os.environ.get('OLLAMA_MODEL', 'llama3.1:8b')} via Ollama\n")

    results = []
    for i, tc in enumerate(TEST_CASES, 1):
        print(f"  [{i:02d}/{len(TEST_CASES)}] {tc['id']} — {tc['label'][:60]}...", end="", flush=True)
        r = await run_case(tc)
        correct = verdict_correct(tc["expected"], r["verdict"])
        mark = "✓" if correct else "✗" if tc["expected"] else "~"
        print(f" {mark} {r['verdict']} ({r['triage_seconds']}s)")
        results.append({**r, "correct": correct})

    # ── Metrics ───────────────────────────────────────────────────────────────
    tp_cases = [r for r in results if r["id"].startswith("TP")]
    fp_cases = [r for r in results if r["id"].startswith("FP")]
    amb_cases = [r for r in results if r["id"].startswith("AMB")]

    tp_correct = sum(1 for r in tp_cases if r["correct"])
    fp_correct = sum(1 for r in fp_cases if r["correct"])
    all_with_expected = tp_cases + fp_cases
    overall_accuracy = sum(1 for r in all_with_expected if r["correct"]) / len(all_with_expected)

    triage_times = [r["triage_seconds"] for r in results if r["verdict"] != "ERROR"]
    mean_triage = sum(triage_times) / len(triage_times) if triage_times else 0

    # FP rate = FP cases where we raised alert (CONFIRMED or LIKELY_THREAT)
    fp_raised = sum(1 for r in fp_cases if r["verdict"] in ("CONFIRMED_THREAT", "LIKELY_THREAT"))
    fp_rate = fp_raised / len(fp_cases)

    # TP rate = TP cases correctly detected
    tp_rate = tp_correct / len(tp_cases)

    errors = [r for r in results if r["error"]]

    print("\n━━━ Results ━━━")
    print(f"\n  Overall accuracy (TP+FP cases):  {overall_accuracy:.0%}  ({tp_correct + fp_correct}/{len(all_with_expected)})")
    print(f"  True positive rate:              {tp_rate:.0%}  ({tp_correct}/{len(tp_cases)})")
    print(f"  False positive rate:             {fp_rate:.0%}  ({fp_raised}/{len(fp_cases)} FP cases raised alert)")
    print(f"  Mean triage time:                {mean_triage:.0f}s  (target: <90s {'✓' if mean_triage < 90 else '✗'})")
    print(f"  Errors:                          {len(errors)}")

    print("\n  Ambiguous cases (no right answer — consistency check):")
    for r in amb_cases:
        print(f"    {r['id']} → {r['verdict']} ({r['confidence']:.0%})")

    if errors:
        print("\n  Errors:")
        for r in errors:
            print(f"    {r['id']}: {r['error'][:80]}")

    # Save full results
    out_path = os.path.join(os.path.dirname(__file__), "evaluation_results.json")
    with open(out_path, "w") as f:
        json.dump({
            "metrics": {
                "overall_accuracy": round(overall_accuracy, 3),
                "tp_rate": round(tp_rate, 3),
                "fp_rate": round(fp_rate, 3),
                "mean_triage_seconds": round(mean_triage, 1),
                "errors": len(errors),
            },
            "results": results,
        }, f, indent=2)
    print(f"\n  Full results saved to: {out_path}")

    # Targets check
    print("\n━━━ Target Check ━━━")
    print(f"  Accuracy ≥ 80%:     {'✓ PASS' if overall_accuracy >= 0.8 else '✗ FAIL'} ({overall_accuracy:.0%})")
    print(f"  FP rate < 15%:      {'✓ PASS' if fp_rate < 0.15 else '✗ FAIL'} ({fp_rate:.0%})")
    print(f"  Triage time < 90s:  {'✓ PASS' if mean_triage < 90 else '✗ FAIL'} ({mean_triage:.0f}s)")


if __name__ == "__main__":
    asyncio.run(main())
