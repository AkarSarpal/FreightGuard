"""Mock FreightCo TMS — FastAPI server for FreightGuard AI demo environment."""
import hashlib
import json
import os
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from database import get_db, init_db

app = FastAPI(title="FreightCo TMS (Mock)", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Auth ──────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


def hash_password(pwd: str) -> str:
    return hashlib.sha256(pwd.encode()).hexdigest()


def _log_audit(conn, username: str, action: str, resource_type: str,
               resource_id: str, source_ip: str, details: str = ""):
    conn.execute(
        """INSERT INTO audit_log (username, action, resource_type, resource_id, source_ip, details)
           VALUES (?,?,?,?,?,?)""",
        (username, action, resource_type, resource_id, source_ip, details)
    )
    conn.commit()


@app.on_event("startup")
def startup():
    init_db()
    # Auto-seed if empty
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    if count == 0:
        import subprocess, sys
        subprocess.run([sys.executable, "seed.py"], cwd=os.path.dirname(__file__))


@app.post("/api/auth/login")
async def login(req: LoginRequest, request: Request):
    source_ip = request.client.host
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?", (req.username,)
    ).fetchone()

    if not user or user["password_hash"] != hash_password(req.password):
        _log_audit(conn, req.username, "LOGIN_FAILED", "auth", "-", source_ip)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    conn.execute(
        "UPDATE users SET last_seen_ip = ? WHERE username = ?",
        (source_ip, req.username)
    )
    _log_audit(conn, req.username, "LOGIN_SUCCESS", "auth", "-", source_ip)
    conn.close()

    return {
        "success": True,
        "username": user["username"],
        "role": user["role"],
        "token": f"mock-token-{user['username']}",
    }


# ── Dependency: require auth token ───────────────────────────────────────────

def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer mock-token-"):
        raise HTTPException(status_code=401, detail="Not authenticated")
    username = authorization.replace("Bearer mock-token-", "")
    return username


# ── Shipments ─────────────────────────────────────────────────────────────────

@app.get("/api/shipments")
async def list_shipments(
    request: Request,
    status: Optional[str] = None,
    commodity_type: Optional[str] = None,
    limit: int = 50,
    username: str = Depends(get_current_user),
):
    conn = get_db()
    query = "SELECT * FROM shipments WHERE 1=1"
    params = []
    if status:
        query += " AND status = ?"
        params.append(status)
    if commodity_type:
        types = [t.strip() for t in commodity_type.split(",")]
        placeholders = ",".join("?" * len(types))
        query += f" AND commodity_type IN ({placeholders})"
        params.extend(types)
    query += f" LIMIT ?"
    params.append(limit)

    rows = conn.execute(query, params).fetchall()
    result = [dict(r) for r in rows]

    _log_audit(conn, username, "LIST_SHIPMENTS", "shipment", "-",
               request.client.host,
               f"filters=status:{status},commodity:{commodity_type},limit:{limit},returned:{len(result)}")
    conn.close()
    return {"shipments": result, "count": len(result)}


@app.get("/api/shipments/{pro_number}")
async def get_shipment(
    pro_number: str,
    request: Request,
    username: str = Depends(get_current_user),
):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM shipments WHERE pro_number = ?", (pro_number,)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Shipment not found")

    _log_audit(conn, username, "VIEW_SHIPMENT", "shipment", pro_number,
               request.client.host, "full manifest view")
    conn.close()
    return dict(row)


@app.get("/api/shipments/by-account/{account_username}")
async def shipments_accessed_by_account(
    account_username: str,
    since_minutes: int = 60,
    username: str = Depends(get_current_user),
):
    """Return shipments accessed by a specific account in the last N minutes.
    Used by the Shipment Impact Estimator tool."""
    conn = get_db()
    rows = conn.execute(
        """SELECT DISTINCT s.*
           FROM shipments s
           JOIN audit_log a ON a.resource_id = s.pro_number
           WHERE a.username = ?
             AND a.action IN ('VIEW_SHIPMENT', 'LIST_SHIPMENTS')
             AND a.timestamp >= datetime('now', ? || ' minutes')
           ORDER BY s.cargo_value DESC""",
        (account_username, f"-{since_minutes}")
    ).fetchall()

    result = [dict(r) for r in rows]
    total_value = sum(r["cargo_value"] for r in result)
    conn.close()

    return {
        "account": account_username,
        "since_minutes": since_minutes,
        "shipments": result,
        "count": len(result),
        "total_cargo_value": total_value,
        "high_risk_shipments": [
            r for r in result
            if r["commodity_type"] in ("electronics", "pharmaceuticals", "luxury goods",
                                       "medical devices", "jewellery")
        ],
    }


# ── Audit Log ─────────────────────────────────────────────────────────────────

@app.get("/api/audit-log")
async def get_audit_log(
    username_filter: Optional[str] = None,
    since_minutes: int = 60,
    limit: int = 100,
    current_user: str = Depends(get_current_user),
):
    conn = get_db()
    query = """SELECT * FROM audit_log WHERE timestamp >= datetime('now', ? || ' minutes')"""
    params = [f"-{since_minutes}"]
    if username_filter:
        query += " AND username = ?"
        params.append(username_filter)
    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    rows = conn.execute(query, params).fetchall()
    conn.close()
    return {"entries": [dict(r) for r in rows], "count": len(rows)}


# ── Carriers ──────────────────────────────────────────────────────────────────

@app.get("/api/carriers")
async def list_carriers(current_user: str = Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute("SELECT * FROM carriers").fetchall()
    conn.close()
    return {"carriers": [dict(r) for r in rows]}


@app.get("/api/carriers/lookup")
async def lookup_carrier_by_domain(
    domain: str,
    current_user: str = Depends(get_current_user),
):
    """Check if a domain matches a known carrier. Used by BEC scorer and carrier verifier."""
    conn = get_db()
    # Exact match
    row = conn.execute(
        "SELECT * FROM carriers WHERE domain = ?", (domain,)
    ).fetchone()
    if row:
        conn.close()
        return {"found": True, "match_type": "exact", "carrier": dict(row), "levenshtein": 0}

    # Fuzzy match using Python (rapidfuzz not available here — return all for agent to score)
    all_carriers = [dict(r) for r in conn.execute("SELECT * FROM carriers").fetchall()]
    conn.close()
    return {"found": False, "match_type": "none", "all_carriers": all_carriers}


# ── EDI ───────────────────────────────────────────────────────────────────────

@app.get("/api/edi/baseline/{partner_scac}")
async def get_edi_baseline(
    partner_scac: str,
    current_user: str = Depends(get_current_user),
):
    """Return 90-day EDI transaction statistics for a partner. Used by EDI Baseline tool."""
    conn = get_db()
    stats = conn.execute(
        """SELECT
             COUNT(*) as total_transactions,
             AVG(record_count) as avg_daily_records,
             MAX(record_count) as max_daily_records,
             COUNT(DISTINCT source_ip) as known_ip_count,
             GROUP_CONCAT(DISTINCT source_ip) as known_ips
           FROM edi_transactions
           WHERE partner_scac = ?
             AND timestamp >= datetime('now', '-90 days')""",
        (partner_scac,)
    ).fetchone()

    if not stats or stats["total_transactions"] == 0:
        conn.close()
        return {"found": False, "partner_scac": partner_scac}

    # Transaction time distribution
    hours = conn.execute(
        """SELECT CAST(strftime('%H', timestamp) AS INTEGER) as hour, COUNT(*) as cnt
           FROM edi_transactions WHERE partner_scac = ?
           GROUP BY hour ORDER BY hour""",
        (partner_scac,)
    ).fetchall()
    conn.close()

    return {
        "found": True,
        "partner_scac": partner_scac,
        "total_transactions": stats["total_transactions"],
        "avg_daily_records": round(stats["avg_daily_records"] or 0, 1),
        "max_daily_records": stats["max_daily_records"],
        "known_ips": (stats["known_ips"] or "").split(","),
        "transaction_hours": {str(h["hour"]): h["cnt"] for h in hours},
    }


# ── Demo scenario injection ────────────────────────────────────────────────────

@app.post("/api/demo/inject-credential-stuffing")
async def inject_credential_stuffing():
    """Inject audit log entries simulating a credential stuffing attack on dispatcher_mk.
    Call this to trigger Demo Scenario 1."""
    conn = get_db()
    attacker_ip = "185.220.101.9"
    ts_base = datetime.now()

    # 47 failed logins
    for i in range(47):
        ts = ts_base.strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """INSERT INTO audit_log (timestamp, username, action, resource_type,
               resource_id, source_ip, details)
               VALUES (?,?,?,?,?,?,?)""",
            (ts, "dispatcher_mk", "LOGIN_FAILED", "auth", "-", attacker_ip,
             f"failed attempt {i+1}")
        )

    # 1 successful login
    ts_success = ts_base.strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """INSERT INTO audit_log (timestamp, username, action, resource_type,
           resource_id, source_ip, details)
           VALUES (?,?,?,?,?,?,?)""",
        (ts_success, "dispatcher_mk", "LOGIN_SUCCESS", "auth", "-", attacker_ip,
         "successful login after credential stuffing burst")
    )

    # Access to 3 hero shipments
    for pro in ["PRO-2026-88001", "PRO-2026-88002", "PRO-2026-88003"]:
        conn.execute(
            """INSERT INTO audit_log (timestamp, username, action, resource_type,
               resource_id, source_ip, details)
               VALUES (?,?,?,?,?,?,?)""",
            (ts_success, "dispatcher_mk", "VIEW_SHIPMENT", "shipment", pro,
             attacker_ip, "full manifest view including collection address")
        )

    conn.commit()
    conn.close()
    return {
        "injected": True,
        "scenario": "credential_stuffing",
        "attacker_ip": attacker_ip,
        "account": "dispatcher_mk",
        "failed_logins": 47,
        "successful_login": True,
        "shipments_accessed": ["PRO-2026-88001", "PRO-2026-88002", "PRO-2026-88003"],
    }


@app.post("/api/demo/reset")
async def reset_demo():
    """Remove demo-injected audit log entries to reset to clean state."""
    conn = get_db()
    conn.execute(
        "DELETE FROM audit_log WHERE source_ip = '185.220.101.9'"
    )
    conn.commit()
    conn.close()
    return {"reset": True}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8001, reload=True)
