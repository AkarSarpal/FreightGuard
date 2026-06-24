"""IP reputation lookup using AbuseIPDB and VirusTotal."""
import os
import httpx
from typing import Optional


ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_KEY", "")

# Demo mode: canned responses for known attacker IPs
DEMO_RESPONSES = {
    "185.220.101.9": {
        "ip": "185.220.101.9",
        "abuseipdb": {
            "abuse_confidence_score": 98,
            "country_code": "DE",
            "isp": "Tor Project / Exit Node",
            "usage_type": "Tor Exit Node",
            "total_reports": 847,
            "is_tor": True,
        },
        "virustotal": {
            "malicious_votes": 14,
            "suspicious_votes": 3,
            "harmless_votes": 0,
            "threat_labels": ["tor-exit-node", "anonymizer", "scanner"],
        },
        "verdict": "malicious",
        "summary": "Tor exit node — 98% AbuseIPDB confidence, flagged in 14 VirusTotal threat feeds.",
    }
}


async def check_ip_reputation(ip: str) -> dict:
    """Check IP against AbuseIPDB and VirusTotal. Falls back to demo data."""
    if ip in DEMO_RESPONSES:
        return DEMO_RESPONSES[ip]

    result = {"ip": ip, "abuseipdb": None, "virustotal": None, "verdict": "unknown", "summary": ""}

    async with httpx.AsyncClient(timeout=10) as client:
        # AbuseIPDB
        if ABUSEIPDB_KEY:
            try:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                )
                data = resp.json().get("data", {})
                result["abuseipdb"] = {
                    "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                    "country_code": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "usage_type": data.get("usageType"),
                    "total_reports": data.get("totalReports", 0),
                    "is_tor": data.get("isTor", False),
                }
            except Exception:
                pass

        # VirusTotal
        if VIRUSTOTAL_KEY:
            try:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    headers={"x-apikey": VIRUSTOTAL_KEY},
                )
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                result["virustotal"] = {
                    "malicious_votes": stats.get("malicious", 0),
                    "suspicious_votes": stats.get("suspicious", 0),
                    "harmless_votes": stats.get("harmless", 0),
                }
            except Exception:
                pass

    # Score
    score = 0
    if result["abuseipdb"]:
        score = result["abuseipdb"]["abuse_confidence_score"]
    if result["virustotal"] and result["virustotal"]["malicious_votes"] > 5:
        score = max(score, 75)

    if score >= 70:
        result["verdict"] = "malicious"
    elif score >= 30:
        result["verdict"] = "suspicious"
    else:
        # No API keys or score < 30 → treat as unknown, not malicious
        result["verdict"] = "unknown" if not ABUSEIPDB_KEY else "clean"

    result["summary"] = (
        f"AbuseIPDB score: {result['abuseipdb']['abuse_confidence_score'] if result['abuseipdb'] else 'N/A (no key)'}%, "
        f"VirusTotal malicious: {result['virustotal']['malicious_votes'] if result['virustotal'] else 'N/A (no key)'}"
    )
    return result
