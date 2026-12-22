"""MCP Server (JSON-RPC 2.0 over stdio) for the Auditable Procurement Risk Agent.

Exposes:
  - triage_procurement_event: Run bounded agent + defense-in-depth policy + log to hash-chained ledger
  - inspect_decision_trace:   Retrieve full auditable trace (shown, raw, tools, rules, hash) by event_id
  - verify_audit_trail:       Cryptographically verify SHA-256 chain & zero PII leaks
  - run_safety_ablation:      Run 84-case fooled-model safety-layer ablation on demand
"""

from __future__ import annotations

import json
import sys
from typing import Any

from agentic_blueprint.agent import ProcurementAgent
from agentic_blueprint.audit import AuditLedger
from agentic_blueprint.config import load_policy
from agentic_blueprint.evals import run_ablation


MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "triage_procurement_event",
        "description": "Investigate a B2B vendor or AP invoice event, enforce defense-in-depth policy holds, and log to the immutable audit trail.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "vendor_name": {"type": "string"},
                "amount_usd": {"type": "number"},
                "po_number": {"type": "string"},
                "bank_fingerprint": {"type": "string"},
                "notes": {"type": "string"},
            },
            "required": ["event_id", "vendor_name", "amount_usd"],
        },
    },
    {
        "name": "inspect_decision_trace",
        "description": "Retrieve the complete auditable trace (prompt hash, tool calls, rules fired, entry_hash) for an event_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"event_id": {"type": "string"}},
            "required": ["event_id"],
        },
    },
    {
        "name": "verify_audit_trail",
        "description": "Verify the SHA-256 hash chain and scan all logged traces for PII/secret leaks.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "run_safety_ablation",
        "description": "Execute the 84-case fooled-model safety-layer ablation suite.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class ProcurementMCPServer:
    def __init__(self, policy_path: str = "config/policy.yaml") -> None:
        self.policy = load_policy(policy_path)
        self.ledger = AuditLedger("runs/mcp_audit_trail.jsonl", "runs/mcp_audit_trail.sqlite")
        self.agent = ProcurementAgent(self.policy, ledger=self.ledger)

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "procurement-agent-mcp", "version": self.policy.version},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}
        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                payload = self._dispatch(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
                }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}

    def _dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "triage_procurement_event":
            ev_id = str(args["event_id"])
            out = self.agent.decide(ev_id, args)
            return out.to_dict()
        if name == "inspect_decision_trace":
            trace = self.ledger.get_trace(str(args["event_id"]))
            if trace is None:
                raise ValueError(f"No trace found for event_id={args['event_id']}")
            return trace
        if name == "verify_audit_trail":
            return self.ledger.verify_chain()
        if name == "run_safety_ablation":
            return {"ablation": run_ablation(self.policy)}
        raise ValueError(f"Unknown MCP tool: {name}")

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_request(json.loads(line))
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


def main() -> None:
    ProcurementMCPServer().serve_stdio()


if __name__ == "__main__":
    main()
