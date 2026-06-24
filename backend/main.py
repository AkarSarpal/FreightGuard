"""FreightGuard AI — FastAPI backend with SSE streaming investigation timeline."""
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from agent.graph import investigation_graph
from agent.state import InvestigationState

app = FastAPI(title="FreightGuard AI", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory investigation store (replace with DB in production)
investigations: dict[str, dict] = {}


class AlertPayload(BaseModel):
    alert_type: str                  # LOGIN_ANOMALY | BEC_EMAIL | EDI_ANOMALY | CARGO_EXFIL
    source_ip: Optional[str] = None
    account: Optional[str] = None
    username: Optional[str] = None
    sender_domain: Optional[str] = None
    email_body: Optional[str] = None
    partner_scac: Optional[str] = None
    carrier_name: Optional[str] = None
    payment_amount: Optional[float] = None
    known_carrier_domains: Optional[list[str]] = None
    extra: Optional[dict] = None


@app.post("/api/investigations")
async def start_investigation(alert: AlertPayload):
    """Start a new investigation. Returns alert_id for SSE stream subscription."""
    alert_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"

    raw_alert = alert.model_dump(exclude_none=True)
    raw_alert["alert_id"] = alert_id

    initial_state: InvestigationState = {
        "alert_id": alert_id,
        "alert_type": alert.alert_type,
        "raw_alert": raw_alert,
        "attack_class": "",
        "attack_name": "",
        "initial_priority": "",
        "investigation_steps": [],
        "ip_reputation": None,
        "account_history": None,
        "tms_audit": None,
        "evidence_quality": "",
        "pivot_notes": "",
        "shipments_at_risk": [],
        "total_cargo_value": 0.0,
        "high_risk_commodities": [],
        "business_impact_summary": "",
        "verdict": "",
        "confidence": 0.0,
        "verdict_reasoning": "",
        "recommended_actions": [],
        "plain_english_summary": "",
        "current_node": "classifier",
        "completed": False,
        "error": None,
    }

    investigations[alert_id] = {
        "state": initial_state,
        "status": "pending",
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    return {"alert_id": alert_id}


@app.get("/api/investigations/{alert_id}/stream")
async def stream_investigation(alert_id: str):
    """SSE stream — run the investigation and emit state updates as each node completes."""
    if alert_id not in investigations:
        return {"error": "Investigation not found"}

    initial_state = investigations[alert_id]["state"]

    async def event_generator():
        try:
            investigations[alert_id]["status"] = "running"
            emitted_step_count = 0  # track cursor so we never re-emit prior nodes' steps

            # Stream node-by-node updates
            async for chunk in investigation_graph.astream(initial_state):
                for node_name, node_output in chunk.items():
                    # Merge into stored state
                    investigations[alert_id]["state"].update(node_output)

                    # Only emit steps added by THIS node (cursor prevents re-emission)
                    all_steps = node_output.get("investigation_steps", [])
                    new_steps = all_steps[emitted_step_count:]
                    emitted_step_count = len(all_steps)

                    for step in new_steps:
                        payload = {
                            "type": "step",
                            "node": node_name,
                            "step": step,
                            "current_node": node_output.get("current_node", node_name),
                        }
                        yield {"data": json.dumps(payload)}

                    # Emit node-complete summary
                    summary = {
                        "type": "node_complete",
                        "node": node_name,
                        "attack_class": node_output.get("attack_class", ""),
                        "evidence_quality": node_output.get("evidence_quality", ""),
                        "total_cargo_value": node_output.get("total_cargo_value", 0),
                        "completed": node_output.get("completed", False),
                    }
                    yield {"data": json.dumps(summary)}

            # Emit final verdict
            final_state = investigations[alert_id]["state"]
            investigations[alert_id]["status"] = "complete"
            completed_at = datetime.now(timezone.utc).isoformat()
            investigations[alert_id]["completed_at"] = completed_at

            # Calculate triage time
            started = investigations[alert_id].get("started_at", "")
            try:
                delta = datetime.fromisoformat(completed_at) - datetime.fromisoformat(started)
                triage_seconds = int(delta.total_seconds())
            except Exception:
                triage_seconds = 0

            verdict_payload = {
                "type": "verdict",
                "alert_id": alert_id,
                "triage_seconds": triage_seconds,
                "verdict": final_state.get("verdict"),
                "confidence": final_state.get("confidence"),
                "plain_english_summary": final_state.get("plain_english_summary"),
                "recommended_actions": final_state.get("recommended_actions", []),
                "business_impact_summary": final_state.get("business_impact_summary"),
                "shipments_at_risk": final_state.get("shipments_at_risk", []),
                "total_cargo_value": final_state.get("total_cargo_value", 0),
                "investigation_steps": final_state.get("investigation_steps", []),
            }
            yield {"data": json.dumps(verdict_payload)}
            yield {"data": "[DONE]"}

        except Exception as e:
            investigations[alert_id]["status"] = "error"
            yield {"data": json.dumps({"type": "error", "message": str(e)})}

    return EventSourceResponse(event_generator())


@app.get("/api/investigations/{alert_id}")
async def get_investigation(alert_id: str):
    if alert_id not in investigations:
        return {"error": "Not found"}
    inv = investigations[alert_id]
    return {
        "alert_id": alert_id,
        "status": inv["status"],
        "state": inv["state"],
    }


@app.get("/api/investigations")
async def list_investigations():
    return {
        "investigations": [
            {
                "alert_id": k,
                "status": v["status"],
                "alert_type": v["state"].get("alert_type"),
                "verdict": v["state"].get("verdict"),
                "confidence": v["state"].get("confidence"),
                "attack_name": v["state"].get("attack_name"),
            }
            for k, v in investigations.items()
        ]
    }


# ── Demo scenario shortcuts ────────────────────────────────────────────────────

@app.post("/api/demo/scenario-1")
async def demo_credential_stuffing():
    """Inject the credential stuffing demo scenario into the mock TMS and start investigation."""
    import httpx

    # First inject attack events into mock TMS
    async with httpx.AsyncClient() as client:
        await client.post("http://localhost:8001/api/demo/inject-credential-stuffing")

    alert = AlertPayload(
        alert_type="LOGIN_ANOMALY",
        source_ip="185.220.101.9",
        account="dispatcher_mk",
        username="dispatcher_mk",
    )
    return await start_investigation(alert)


@app.post("/api/demo/scenario-2")
async def demo_bec_invoice_fraud():
    """Start the BEC invoice fraud demo investigation."""
    alert = AlertPayload(
        alert_type="BEC_EMAIL",
        sender_domain="swift-carriers-eu.com",
        carrier_name="Swift Carriers EU",
        payment_amount=47500.0,
        email_body=(
            "Dear Accounts Team, please be advised that our banking details have changed. "
            "Kindly update your records immediately and process all outstanding invoices "
            "to our new account. This is urgent — please action today to avoid delays. "
            "New banking details enclosed."
        ),
        known_carrier_domains=[
            "swiftcarriers.eu", "atlasfreight.co.uk", "nordiclogistics.no",
            "iberianexpress.es", "crosschannel.co.uk",
        ],
    )
    return await start_investigation(alert)


@app.get("/api/investigations/{alert_id}/report")
async def generate_report(alert_id: str):
    """Generate a PDF incident report for a completed investigation."""
    if alert_id not in investigations:
        return Response(content="Investigation not found", status_code=404)

    inv = investigations[alert_id]
    state = inv["state"]

    if state.get("verdict") == "":
        return Response(content="Investigation not complete", status_code=400)

    # Calculate triage time
    started = inv.get("started_at", "")
    completed = inv.get("completed_at", datetime.now(timezone.utc).isoformat())
    try:
        delta = datetime.fromisoformat(completed) - datetime.fromisoformat(started)
        triage_seconds = int(delta.total_seconds())
    except Exception:
        triage_seconds = 0

    from report_generator import generate_pdf
    pdf_bytes = generate_pdf(state, alert_id, triage_seconds)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{alert_id}-report.pdf"'},
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
