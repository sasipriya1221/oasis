"""OASIS runtime security gateway and demonstration dashboard.

Run with: python -m uvicorn main:app --reload --port 8001
"""

import os
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from auth import AgentIdentity, optional_v1_auth, require_agent_auth
from gateway_graph import run_gateway
from retriever import ScopeAccessError, get_default_retriever
from scanners import GuardScanners

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
app = FastAPI(
    title="OASIS - AI Agent Security Guard",
    description="Runtime policy enforcement for autonomous AI-agent actions.",
    version="1.0.0",
)

SPLUNK_HOST = os.getenv("SPLUNK_HOST", "localhost")
SPLUNK_HEC_PORT = os.getenv("SPLUNK_HEC_PORT", "8088")
SPLUNK_HEC_URL = f"https://{SPLUNK_HOST}:{SPLUNK_HEC_PORT}/services/collector/event"
SPLUNK_TOKEN = os.getenv("SPLUNK_HEC_TOKEN", "")
SPLUNK_INDEX = os.getenv("SPLUNK_INDEX", "main")
SPLUNK_SOURCETYPE = os.getenv("SPLUNK_SOURCETYPE", "sentinelguard")

scanner = GuardScanners()


class AgentEvent(BaseModel):
    agent_id: str
    text: str
    action: str
    evidence: str


def send_to_splunk(event: dict) -> bool:
    """Send a verdict to Splunk when HEC is configured."""
    if not SPLUNK_TOKEN:
        print("  Splunk token not configured - running in local mode")
        return False

    payload = {
        "event": event,
        "sourcetype": SPLUNK_SOURCETYPE,
        "index": SPLUNK_INDEX,
    }
    headers = {"Authorization": f"Splunk {SPLUNK_TOKEN}"}
    try:
        response = requests.post(
            SPLUNK_HEC_URL,
            json=payload,
            headers=headers,
            verify=False,
            timeout=3,
        )
        response.raise_for_status()
        print("  Sent to Splunk")
        return True
    except requests.RequestException:
        print("  Splunk not connected - running in local mode")
        return False


@app.get("/", include_in_schema=False)
def dashboard():
    """Serve the OASIS presentation dashboard."""
    return FileResponse(BASE_DIR / "dashboard.html")


@app.get("/health")
def health():
    return {"project": "OASIS", "status": "online", "version": "1.0.0"}


@app.post("/check_decision")
def check_decision(
    form: AgentEvent,
    _identity: AgentIdentity | None = Depends(optional_v1_auth),
):
    inj = scanner.check_for_fake_notes(form.text)
    hall = scanner.check_for_hallucination(form.text, form.evidence)
    perm = scanner.check_permissions(form.agent_id, form.action)

    checks = [inj, hall, perm]
    is_blocked = any(result["result"] in {"BLOCKED", "FLAGGED"} for result in checks)
    verdict = "BLOCKED" if is_blocked else "APPROVED"

    splunk_event = {
        "timestamp": datetime.now().isoformat(),
        "agent_id": form.agent_id,
        "action": form.action,
        "input_text": form.text[:120],
        "final_verdict": verdict,
        "injection": inj,
        "hallucination": hall,
        "permissions": perm,
    }
    splunk_logged = send_to_splunk(splunk_event)

    return {
        "status": verdict,
        "checks": checks,
        "agent_id": form.agent_id,
        "action": form.action,
        "timestamp": splunk_event["timestamp"],
        "splunk_logged": splunk_logged,
    }


class AgentEventV2(BaseModel):
    agent_id: str | None = None
    text: str
    action: str
    evidence: str = ""
    tool_args: dict[str, Any] = Field(default_factory=dict)


class RetrieveRequestV2(BaseModel):
    query: str
    requested_scopes: list[str] | None = None
    top_k: int = Field(default=3, ge=1, le=20)


@app.post("/v2/check_decision")
def check_decision_v2(
    form: AgentEventV2,
    identity: AgentIdentity = Depends(require_agent_auth),
):
    """Run an authenticated agent decision through the LangGraph security gateway."""
    if form.agent_id and form.agent_id != identity.agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Authenticated agent '{identity.agent_id}' cannot impersonate "
                f"agent '{form.agent_id}'."
            ),
        )

    result = run_gateway(
        agent_id=identity.agent_id,
        role=identity.role,
        text=form.text,
        action=form.action,
        evidence=form.evidence,
        tool_args=form.tool_args,
    )
    return {
        "verdict": result.get("final_verdict", "BLOCKED"),
        "status": result.get("final_verdict", "BLOCKED"),
        "agent_id": result.get("agent_id", identity.agent_id),
        "role": result.get("role", identity.role),
        "auth_method": identity.auth_method,
        "action": result.get("tool_name", form.action),
        "node_outcomes": result.get("node_outcomes", []),
        "tool_output": result.get("tool_output"),
        "denial_message": result.get("denial_message", ""),
        "block_node": result.get("block_node"),
        "block_reason": result.get("block_reason"),
        "escalated": bool(result.get("escalated", False)),
        "escalation_record": result.get("escalation_record"),
        "output_guard_findings": result.get("output_guard_findings", []),
        "total_latency_ms": result.get("total_latency_ms", 0.0),
        "telemetry_sent_count": result.get("telemetry_sent_count", 0),
        "checks": result.get("checks", {}),
    }


@app.post("/v2/retrieve")
def retrieve_runbooks_v2(
    req: RetrieveRequestV2,
    identity: AgentIdentity = Depends(require_agent_auth),
):
    """Retrieve security runbook chunks strictly within the authenticated agent's scopes."""
    retriever = get_default_retriever()
    try:
        data = retriever.retrieve(
            req.query,
            agent_id=identity.agent_id,
            role=identity.role,
            requested_scopes=req.requested_scopes,
            top_k=req.top_k,
        )
    except ScopeAccessError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": str(exc),
                "agent_id": exc.agent_id,
                "allowed_scopes": exc.allowed_scopes,
                "requested_scopes": exc.requested_scopes,
            },
        ) from exc

    return {
        **data,
        "auth_method": identity.auth_method,
    }

