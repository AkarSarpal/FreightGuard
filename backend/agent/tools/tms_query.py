"""Tool for querying the mock TMS API."""
import os
import httpx

TMS_BASE_URL = os.getenv("TMS_BASE_URL", "http://localhost:8001")
TMS_TOKEN = "mock-token-admin"


async def get_account_audit_history(username: str, since_minutes: int = 120) -> dict:
    """Fetch recent audit log entries for an account."""
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            f"{TMS_BASE_URL}/api/audit-log",
            headers={"Authorization": f"Bearer {TMS_TOKEN}"},
            params={"username_filter": username, "since_minutes": since_minutes, "limit": 100},
        )
        resp.raise_for_status()
        return resp.json()


async def get_shipments_accessed_by_account(username: str, since_minutes: int = 60) -> dict:
    """Fetch shipments accessed by a specific account (for impact assessment)."""
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            f"{TMS_BASE_URL}/api/shipments/by-account/{username}",
            headers={"Authorization": f"Bearer {TMS_TOKEN}"},
            params={"since_minutes": since_minutes},
        )
        resp.raise_for_status()
        return resp.json()


async def lookup_carrier_by_domain(domain: str) -> dict:
    """Check if a domain matches a known carrier (exact or fuzzy)."""
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            f"{TMS_BASE_URL}/api/carriers/lookup",
            headers={"Authorization": f"Bearer {TMS_TOKEN}"},
            params={"domain": domain},
        )
        resp.raise_for_status()
        return resp.json()


async def get_edi_baseline(partner_scac: str) -> dict:
    """Fetch 90-day EDI transaction baseline for a trading partner."""
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            f"{TMS_BASE_URL}/api/edi/baseline/{partner_scac}",
            headers={"Authorization": f"Bearer {TMS_TOKEN}"},
        )
        resp.raise_for_status()
        return resp.json()
