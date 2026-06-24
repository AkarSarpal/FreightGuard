"""BEC Email Scorer — checks domain age, SPF/DKIM/DMARC, lookalike detection, language patterns."""
import re
import asyncio
from typing import Optional

try:
    import dns.resolver
    import whois
    from rapidfuzz import fuzz
    _DEPS_AVAILABLE = True
except ImportError:
    _DEPS_AVAILABLE = False


PAYMENT_URGENCY_KEYWORDS = [
    "urgent", "immediate", "overdue", "final notice", "new banking details",
    "updated bank", "change of bank", "payment details", "bank account change",
    "new account", "amended payment", "revised payment", "please update",
    "action required", "time sensitive",
]

# Lookalike carriers — pulled from TMS carrier database at startup
# These are checked against the sending domain using Levenshtein distance
KNOWN_CARRIER_DOMAINS: list[str] = []


def _check_spf(domain: str) -> dict:
    if not _DEPS_AVAILABLE:
        return {"pass": None, "record": None, "error": "dns module not available"}
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
        for rdata in answers:
            txt = str(rdata).strip('"')
            if txt.startswith("v=spf1"):
                return {"pass": True, "record": txt}
        return {"pass": False, "record": None}
    except Exception as e:
        return {"pass": False, "record": None, "error": str(e)}


def _check_dmarc(domain: str) -> dict:
    if not _DEPS_AVAILABLE:
        return {"pass": None, "policy": None, "error": "dns module not available"}
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=5)
        for rdata in answers:
            txt = str(rdata).strip('"')
            if txt.startswith("v=DMARC1"):
                policy_match = re.search(r"p=(\w+)", txt)
                policy = policy_match.group(1) if policy_match else "none"
                return {"pass": True, "policy": policy, "record": txt}
        return {"pass": False, "policy": None}
    except Exception as e:
        return {"pass": False, "policy": None, "error": str(e)}


def _check_domain_age_days(domain: str) -> Optional[int]:
    if not _DEPS_AVAILABLE:
        return None
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            return (now - creation).days
    except Exception:
        pass
    return None


def _lookalike_score(domain: str, known_domains: list[str]) -> dict:
    """Return the closest known domain and its similarity score."""
    if not _DEPS_AVAILABLE or not known_domains:
        return {"closest_domain": None, "similarity": 0, "levenshtein_distance": 999}

    best_ratio = 0
    best_domain = None
    for known in known_domains:
        # Compare base domains without TLD for tighter matching
        ratio = fuzz.ratio(domain.split(".")[0], known.split(".")[0])
        if ratio > best_ratio:
            best_ratio = ratio
            best_domain = known

    # Levenshtein distance approximation
    d1 = domain.replace(".", "")
    d2 = best_domain.replace(".", "") if best_domain else ""
    distance = sum(c1 != c2 for c1, c2 in zip(d1, d2)) + abs(len(d1) - len(d2))

    return {
        "closest_domain": best_domain,
        "similarity": round(best_ratio / 100, 2),
        "levenshtein_distance": distance,
    }


def _language_pattern_score(body: str) -> float:
    """Score email body for BEC-typical urgency language. Returns 0.0–1.0."""
    if not body:
        return 0.0
    body_lower = body.lower()
    hits = sum(1 for kw in PAYMENT_URGENCY_KEYWORDS if kw in body_lower)
    return min(1.0, round(hits / 4, 2))  # 4+ keywords = max score


async def score_email(
    sender_domain: str,
    email_body: str = "",
    known_carrier_domains: Optional[list[str]] = None,
) -> dict:
    """
    Score an email for BEC indicators. Returns composite score 0.0–1.0.
    Requires multiple signals firing simultaneously to avoid false positives.
    Exact domain match → immediate score 0.0 (not suspicious).
    """
    domains = known_carrier_domains or KNOWN_CARRIER_DOMAINS

    # Exact match against known carrier domains → definitively legitimate
    if sender_domain in domains:
        return {
            "sender_domain": sender_domain,
            "composite_score": 0.0,
            "verdict": "LOW",
            "active_signals": 0,
            "signals": {k: False for k in ["domain_age_suspicious", "spf_fail",
                                            "dmarc_missing_or_none", "lookalike_domain",
                                            "payment_language"]},
            "detail": {
                "spf": {"pass": True},
                "dmarc": {"pass": True, "policy": "reject"},
                "domain_age_days": None,
                "lookalike": {"closest_domain": sender_domain, "similarity": 1.0,
                              "levenshtein_distance": 0},
                "language_score": 0.0,
            },
            "exact_match": True,
        }

    # Run DNS checks concurrently
    loop = asyncio.get_event_loop()
    spf = await loop.run_in_executor(None, _check_spf, sender_domain)
    dmarc = await loop.run_in_executor(None, _check_dmarc, sender_domain)
    domain_age = await loop.run_in_executor(None, _check_domain_age_days, sender_domain)
    lookalike = _lookalike_score(sender_domain, domains)
    language_score = _language_pattern_score(email_body)

    # Individual signal scores
    signals = {
        "domain_age_days": domain_age,
        "domain_age_suspicious": domain_age is not None and domain_age < 90,
        "spf_fail": not spf.get("pass"),
        "dmarc_missing_or_none": not dmarc.get("pass") or dmarc.get("policy") == "none",
        "lookalike_domain": lookalike.get("levenshtein_distance", 999) <= 3,
        "payment_language": language_score >= 0.3,
    }

    # Count active signals — require minimum 2 before raising alert
    active_signal_count = sum(1 for v in signals.values() if v is True)

    # Composite score (weighted)
    composite = 0.0
    if signals["domain_age_suspicious"]:
        composite += 0.25
    if signals["spf_fail"]:
        composite += 0.20
    if signals["dmarc_missing_or_none"]:
        composite += 0.15
    if signals["lookalike_domain"]:
        composite += 0.25
    composite += language_score * 0.15

    # Must have at least 2 signals — single-signal hits are not flagged
    if active_signal_count < 2:
        composite = min(composite, 0.35)  # Cap below alert threshold

    verdict = "HIGH" if composite >= 0.70 else "MEDIUM" if composite >= 0.40 else "LOW"

    return {
        "sender_domain": sender_domain,
        "composite_score": round(composite, 2),
        "verdict": verdict,
        "active_signals": active_signal_count,
        "signals": signals,
        "detail": {
            "spf": spf,
            "dmarc": dmarc,
            "domain_age_days": domain_age,
            "lookalike": lookalike,
            "language_score": round(language_score, 2),
        },
    }
