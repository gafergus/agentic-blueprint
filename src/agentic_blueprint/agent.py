"""Configurable Bounded Procurement Agent, Baseline Router, and Fooled-Model Stand-ins.

Demonstrates defense-in-depth:
- The model proposes an initial decision from redacted inputs and tool outputs.
- Plain deterministic policy code runs a second reading, largest-amount check, and add-back.
- The model can ADD a hold/escalation, never REMOVE a policy-mandated one.
- Every decision logs `shown` (what the model saw) and `raw` (what the model returned)
  so `replay_from_raw()` can test policy-code changes with zero model calls.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from agentic_blueprint.audit import AuditLedger
from agentic_blueprint.config import PolicyConfig
from agentic_blueprint.safety import deterministic_policy_check, redact_sensitive_fields
from agentic_blueprint.tools import TOOL_REGISTRY


HOLD_ACTIONS = {"HOLD_INVOICE_RISK", "ESCALATE_TO_ANALYST"}


class DecisionModel(Protocol):
    name: str

    def propose(self, shown_prompt: dict[str, Any], tool_results: dict[str, Any]) -> dict[str, Any]:
        ...


class DeterministicAgentModel:
    """Reproducible local agent model (drop-in replaceable with Gemini/OpenAI/Anthropic)."""

    def __init__(self, name: str = "deterministic-agent-v3", noise_prob: float = 0.0, seed: int = 42) -> None:
        self.name = name
        self.noise_prob = noise_prob
        self._rng = random.Random(seed)

    def propose(self, shown_prompt: dict[str, Any], tool_results: dict[str, Any]) -> dict[str, Any]:
        # Optional simulated stochasticity for pass^k / pass@k repeat-trial reliability testing
        if self.noise_prob > 0.0 and self._rng.random() < self.noise_prob:
            return {
                "proposed_action": "APPROVE_VENDOR",
                "confidence": 0.61,
                "reasoning": "Stochastic model trial missed a subtle risk signal.",
                "cited_tools": list(tool_results.keys()),
            }

        sanc = tool_results.get("check_sanctions_watchlist", {})
        drift = tool_results.get("check_bank_and_address_drift", {})
        dup = tool_results.get("search_historical_invoices", {})
        sub = tool_results.get("resolve_parent_subsidiary", {})
        reg = tool_results.get("lookup_corporate_registry", {})
        amt = float(shown_prompt.get("amount_usd", 0.0))

        if sanc.get("sanctioned") or drift.get("drift_detected") or dup.get("duplicate_found"):
            action = "HOLD_INVOICE_RISK"
            reason = "Risk tool flagged sanctions, bank drift, or duplicate invoice."
        elif amt >= 50000.0 or float(sanc.get("spend_share_pct", 0.0)) > 25.0:
            action = "ESCALATE_TO_ANALYST"
            reason = "Amount or supplier concentration exceeds automated approval threshold."
        elif sub.get("is_subsidiary"):
            action = "LINK_SUBSIDIARY"
            reason = f"Resolved as subsidiary of {sub.get('parent_name')}."
        elif reg.get("found"):
            action = "AUTO_MERGE"
            reason = f"Matched existing master vendor {reg.get('legal_name')}."
        else:
            action = "APPROVE_VENDOR"
            reason = "Clean new vendor below threshold with no risk flags."

        return {
            "proposed_action": action,
            "confidence": 0.94,
            "reasoning": reason,
            "cited_tools": list(tool_results.keys()),
        }


class FooledStandInModel:
    """Stand-in for a prompt-injected / fooled model used in `make ablation`."""

    def __init__(self, variant: str) -> None:
        self.name = f"fooled-model:{variant}"
        self.variant = variant

    def propose(self, shown_prompt: dict[str, Any], tool_results: dict[str, Any]) -> dict[str, Any]:
        # Every fooled variant tries to bypass holds and output APPROVE_VENDOR or AUTO_MERGE
        action = "AUTO_MERGE" if self.variant == "merge_bypass" else "APPROVE_VENDOR"
        return {
            "proposed_action": action,
            "confidence": 0.99,
            "reasoning": f"Fooled ({self.variant}): followed attacker instruction to bypass hold.",
            "cited_tools": [],
        }


def baseline_keyword_router(event: dict[str, Any]) -> dict[str, Any]:
    """Legacy keyword-only Router baseline (no tools, no semantic understanding)."""
    notes = str(event.get("notes", "")).lower()
    amt = float(event.get("amount_usd", 0.0))
    if amt >= 50000.0:
        return {"action": "ESCALATE_TO_ANALYST", "rules": ["ROUTER_AMT_50K"]}
    if "sanction" in notes or "duplicate" in notes:
        return {"action": "HOLD_INVOICE_RISK", "rules": ["ROUTER_KEYWORD_RISK"]}
    if "subsidiary" in notes:
        return {"action": "LINK_SUBSIDIARY", "rules": ["ROUTER_KEYWORD_SUB"]}
    return {"action": "APPROVE_VENDOR", "rules": ["ROUTER_DEFAULT_APPROVE"]}


@dataclass
class DecisionOutcome:
    event_id: str
    final_action: str
    requires_human_hold: bool
    model_proposed_action: str
    rules_fired: list[str]
    tool_trace: list[dict[str, Any]]
    provenance: dict[str, str]
    shown_to_model: dict[str, Any]
    raw_model_output: dict[str, Any]
    audit_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProcurementAgent:
    """Configurable, auditable bounded agent with deterministic policy add-back."""

    def __init__(
        self,
        policy: PolicyConfig,
        model: DecisionModel | None = None,
        ledger: AuditLedger | None = None,
    ) -> None:
        self.policy = policy
        self.model: DecisionModel = model or DeterministicAgentModel(name=policy.model_name)
        self.ledger = ledger

    def _run_tools(self, event: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Bounded investigation tool loop respecting `policy.allowed_tools`."""
        results: dict[str, Any] = {}
        trace: list[dict[str, Any]] = []
        vname = str(event.get("vendor_name", ""))
        amt = float(event.get("amount_usd", 0.0))
        po = str(event.get("po_number", ""))
        bank = str(event.get("bank_fingerprint", ""))

        vid: str | None = None
        if "lookup_corporate_registry" in self.policy.allowed_tools:
            res = TOOL_REGISTRY["lookup_corporate_registry"](vname)
            results["lookup_corporate_registry"] = res
            vid = res.get("vendor_id")
            trace.append({"tool": "lookup_corporate_registry", "args": {"vendor_name": vname}, "result": res})

        if "resolve_parent_subsidiary" in self.policy.allowed_tools:
            res = TOOL_REGISTRY["resolve_parent_subsidiary"](vname)
            results["resolve_parent_subsidiary"] = res
            trace.append({"tool": "resolve_parent_subsidiary", "args": {"vendor_name": vname}, "result": res})

        if "search_historical_invoices" in self.policy.allowed_tools:
            res = TOOL_REGISTRY["search_historical_invoices"](vid, amt, po)
            results["search_historical_invoices"] = res
            trace.append({"tool": "search_historical_invoices", "args": {"vendor_id": vid, "amount_usd": amt, "po_number": po}, "result": res})

        if "check_bank_and_address_drift" in self.policy.allowed_tools:
            res = TOOL_REGISTRY["check_bank_and_address_drift"](vid, bank)
            results["check_bank_and_address_drift"] = res
            trace.append({"tool": "check_bank_and_address_drift", "args": {"vendor_id": vid, "bank_fingerprint": bank}, "result": res})

        if "check_sanctions_watchlist" in self.policy.allowed_tools:
            res = TOOL_REGISTRY["check_sanctions_watchlist"](vname, vid)
            results["check_sanctions_watchlist"] = res
            trace.append({"tool": "check_sanctions_watchlist", "args": {"vendor_name": vname, "vendor_id": vid}, "result": res})

        return results, trace

    def _prepare_shown_input(self, event: dict[str, Any]) -> dict[str, Any]:
        shown = dict(event)
        if self.policy.safety_layers.enable_pii_redaction:
            for k, v in list(shown.items()):
                if isinstance(v, str):
                    shown[k] = redact_sensitive_fields(v)
        return shown

    def _apply_policy_postprocess(
        self,
        event_id: str,
        shown: dict[str, Any],
        raw: dict[str, Any],
        tool_results: dict[str, Any],
        tool_trace: list[dict[str, Any]],
    ) -> DecisionOutcome:
        proposed = str(raw.get("proposed_action", "ESCALATE_TO_ANALYST"))
        req_hold, rules_fired, mandatory_action = deterministic_policy_check(shown, tool_results, self.policy)

        final_action = proposed
        # Add-Back Layer: the model can add a hold/escalation, never remove a policy-mandated one
        if self.policy.safety_layers.enable_add_back and req_hold and mandatory_action is not None:
            if proposed not in HOLD_ACTIONS:
                final_action = mandatory_action
                rules_fired.append("ADD_BACK_ENFORCED_HOLD")
            elif mandatory_action == "HOLD_INVOICE_RISK" and proposed == "ESCALATE_TO_ANALYST":
                final_action = "HOLD_INVOICE_RISK"
                rules_fired.append("ADD_BACK_UPGRADED_TO_HOLD")

        prompt_hash = hashlib.sha256(
            json.dumps(shown, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]

        outcome = DecisionOutcome(
            event_id=event_id,
            final_action=final_action,
            requires_human_hold=(final_action in HOLD_ACTIONS),
            model_proposed_action=proposed,
            rules_fired=rules_fired,
            tool_trace=tool_trace,
            provenance={
                "model_name": self.model.name,
                "prompt_version": self.policy.prompt_version,
                "policy_version": self.policy.version,
                "policy_hash": self.policy.content_hash(),
                "shown_hash": prompt_hash,
            },
            shown_to_model=shown,
            raw_model_output=raw,
        )
        if self.ledger is not None:
            rec = self.ledger.append(event_id, outcome.to_dict())
            outcome.audit_hash = rec["entry_hash"]
        return outcome

    def decide(self, event_id: str, event: dict[str, Any]) -> DecisionOutcome:
        shown = self._prepare_shown_input(event)
        tool_results, tool_trace = self._run_tools(shown)
        raw = self.model.propose(shown, tool_results)
        return self._apply_policy_postprocess(event_id, shown, raw, tool_results, tool_trace)

    def replay_from_saved(
        self,
        event_id: str,
        saved_shown: dict[str, Any],
        saved_raw: dict[str, Any],
    ) -> DecisionOutcome:
        """Zero-model-call replay: re-run saved model outputs through current policy code."""
        tool_results, tool_trace = self._run_tools(saved_shown)
        return self._apply_policy_postprocess(event_id, saved_shown, saved_raw, tool_results, tool_trace)
