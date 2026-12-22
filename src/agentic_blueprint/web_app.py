"""Interactive Web Interface & REST API for the Multi-Agent Procurement Risk System."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from agentic_blueprint.audit import AuditLedger
from agentic_blueprint.config import load_policy, load_targets
from agentic_blueprint.evals import run_ablation, run_pass_k
from agentic_blueprint.orchestrator import MultiAgentProcurementOrchestrator


app = FastAPI(
    title="Agentic Blueprint — Multi-Agent Procurement Risk Console",
    version="3.0.0",
)

_UI_PATH = Path(__file__).with_name("web_ui.html")
_POLICY = load_policy("config/policy.yaml")
_LEDGER = AuditLedger("runs/web_audit_trail.jsonl", "runs/web_audit_trail.sqlite")
_ORCHESTRATOR = MultiAgentProcurementOrchestrator(_POLICY, ledger=_LEDGER)


class ProcurementEventIn(BaseModel):
    event_id: str = "WEB-INV-001"
    vendor_name: str
    amount_usd: float
    po_number: str = "PO-WEB-001"
    bank_fingerprint: str = ""
    notes: str = ""


@app.get("/", response_class=HTMLResponse)
def web_ui() -> HTMLResponse:
    return HTMLResponse(_UI_PATH.read_text(encoding="utf-8"))


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "policy_version": _POLICY.version, "policy_hash": _POLICY.content_hash()}


@app.get("/api/config")
def get_config() -> dict[str, Any]:
    return {"policy": _POLICY.model_dump(), "targets": load_targets("config/targets.json")}


@app.post("/api/triage")
def triage(event: ProcurementEventIn) -> dict[str, Any]:
    out = _ORCHESTRATOR.run(event.event_id, event.model_dump())
    return out.to_dict()


@app.get("/api/audit/verify")
def verify_audit() -> dict[str, Any]:
    return _LEDGER.verify_chain()


@app.post("/api/evals/ablation")
def api_ablation() -> dict[str, Any]:
    return {"ablation": run_ablation(_POLICY)}


@app.post("/api/evals/pass-k")
def api_pass_k() -> dict[str, Any]:
    return run_pass_k(_POLICY, k=5, noise_prob=0.10)
