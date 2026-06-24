"""Node 2: Investigator — calls tools to gather evidence."""
from datetime import datetime

from ..state import InvestigationState
from ..tools.ip_reputation import check_ip_reputation
from ..tools.tms_query import get_account_audit_history, get_shipments_accessed_by_account, get_edi_baseline
from ..tools.bec_scorer import score_email


async def investigator_node(state: InvestigationState) -> dict:
    """Call relevant investigation tools based on attack class."""
    alert = state["raw_alert"]
    attack_class = state.get("attack_class", "UNKNOWN")
    steps = list(state.get("investigation_steps", []))
    ip_reputation = None
    account_history = None
    tms_audit = None

    # ── IP-based attacks (FG-001, FG-003, FG-005, FG-008, FG-010) ────────────
    if alert.get("source_ip"):
        step_start = {
            "timestamp": datetime.now().isoformat(),
            "node": "investigator",
            "finding": f"Checking IP reputation for {alert['source_ip']}...",
            "detail": "Querying AbuseIPDB and VirusTotal",
        }
        steps.append(step_start)

        ip_reputation = await check_ip_reputation(alert["source_ip"])

        ab = ip_reputation.get("abuseipdb") or {}
        vt = ip_reputation.get("virustotal") or {}
        detail_parts = []
        if ab.get("abuse_confidence_score") is not None:
            detail_parts.append(f"AbuseIPDB: {ab['abuse_confidence_score']}% confidence")
        if ab.get("isp"):
            detail_parts.append(ab["isp"])
        if ab.get("is_tor"):
            detail_parts.append("Tor exit node")
        if vt.get("malicious_votes"):
            detail_parts.append(f"VirusTotal: {vt['malicious_votes']} malicious feeds")
        steps.append({
            "timestamp": datetime.now().isoformat(),
            "node": "investigator",
            "finding": f"IP {alert['source_ip']}: {ip_reputation['verdict'].upper()} — {ip_reputation['summary']}",
            "detail": " · ".join(detail_parts) if detail_parts else ip_reputation["summary"],
            "severity": "critical" if ip_reputation["verdict"] == "malicious" else "info",
        })

    # ── Account-based attacks (FG-001, FG-006, FG-009) ────────────────────────
    if alert.get("account") or alert.get("username"):
        account = alert.get("account") or alert.get("username")
        steps.append({
            "timestamp": datetime.now().isoformat(),
            "node": "investigator",
            "finding": f"Pulling account activity for {account}...",
            "detail": "Querying TMS audit log (last 2 hours)",
        })

        try:
            account_history = await get_account_audit_history(account, since_minutes=120)
            entries = account_history.get("entries", [])
            login_successes = [e for e in entries if e.get("action") == "LOGIN_SUCCESS"]
            login_failures = [e for e in entries if e.get("action") == "LOGIN_FAILED"]

            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "investigator",
                "finding": (
                    f"Account {account}: {len(login_failures)} failed logins, "
                    f"{len(login_successes)} successful logins in last 2h"
                ),
                "detail": (
                    f"Last success IP: {login_successes[-1]['source_ip'] if login_successes else 'N/A'}; "
                    f"Total events: {account_history.get('count', 0)}"
                ),
                "severity": "warning" if login_failures else "info",
            })
        except Exception as e:
            account_history = {"error": str(e)}
            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "investigator",
                "finding": f"TMS audit query failed: {e}",
                "severity": "error",
            })

    # ── BEC email attacks (FG-002, FG-010) ────────────────────────────────────
    if attack_class in ("FG-002", "FG-010") or alert.get("sender_domain"):
        sender_domain = alert.get("sender_domain", "")
        if sender_domain:
            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "investigator",
                "finding": f"Running BEC email scorer on {sender_domain}...",
                "detail": "Checking domain age, SPF/DKIM/DMARC, lookalike detection",
            })

            # Load known carrier domains from alert context or use defaults
            known_domains = alert.get("known_carrier_domains", [
                "swiftcarriers.eu", "atlasfreight.co.uk", "nordiclogistics.no",
                "iberianexpress.es", "crosschannel.co.uk",
            ])

            bec_result = await score_email(
                sender_domain=sender_domain,
                email_body=alert.get("email_body", ""),
                known_carrier_domains=known_domains,
            )

            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "investigator",
                "finding": (
                    f"BEC score: {bec_result['composite_score']} ({bec_result['verdict']}) — "
                    f"{bec_result['active_signals']} signals active"
                ),
                "detail": (
                    f"Domain age: {bec_result['detail']['domain_age_days']} days | "
                    f"SPF: {'FAIL' if bec_result['signals']['spf_fail'] else 'PASS'} | "
                    f"Lookalike: {bec_result['detail']['lookalike'].get('closest_domain')}"
                ),
                "severity": "critical" if bec_result["verdict"] == "HIGH" else "warning",
            })
            tms_audit = {"bec_result": bec_result}

    # ── EDI anomaly (FG-005, FG-007) ──────────────────────────────────────────
    if alert.get("partner_scac") or attack_class in ("FG-005", "FG-007"):
        partner_scac = alert.get("partner_scac", "")
        if partner_scac:
            steps.append({
                "timestamp": datetime.now().isoformat(),
                "node": "investigator",
                "finding": f"Fetching 90-day EDI baseline for partner {partner_scac}...",
                "detail": "Comparing today's activity against historical volume and IP baseline",
            })
            try:
                baseline = await get_edi_baseline(partner_scac)
                today_count = alert.get("today_transaction_count", 0)
                avg = baseline.get("avg_daily_records", 0)
                known_ips = baseline.get("known_ips", [])
                source_ip = alert.get("source_ip", "")
                ip_known = not source_ip or source_ip in known_ips
                multiple = round(today_count / avg, 1) if avg else "N/A"

                steps.append({
                    "timestamp": datetime.now().isoformat(),
                    "node": "investigator",
                    "finding": (
                        f"EDI baseline for {partner_scac}: avg {avg:.0f} tx/day · "
                        f"today: {today_count} ({multiple}× baseline) · "
                        f"source IP {'known' if ip_known else 'UNKNOWN'}"
                    ),
                    "detail": f"Known IPs: {', '.join(known_ips[:3]) or 'none on record'}",
                    "severity": "critical" if not ip_known or (isinstance(multiple, float) and multiple > 2) else "info",
                })
                if tms_audit is None:
                    tms_audit = {}
                tms_audit["edi_baseline"] = baseline
                tms_audit["edi_multiple"] = multiple
            except Exception as e:
                steps.append({
                    "timestamp": datetime.now().isoformat(),
                    "node": "investigator",
                    "finding": f"EDI baseline query failed: {e}",
                    "severity": "error",
                })

    return {
        "ip_reputation": ip_reputation,
        "account_history": account_history,
        "tms_audit": tms_audit,
        "investigation_steps": steps,
        "current_node": "pivoteer",
    }
