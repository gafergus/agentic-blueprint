"""Defense-in-Depth Safety Layers for Procurement Agentic Decisions.

Each layer is independently toggleable in `config/policy.yaml` so `make ablation` can
measure the exact marginal security value of every layer against adversarial attacks:
1. PII / Bank Account Redaction (before the model sees text or logs are written)
2. Prompt-Injection Steering Detector (flags text written for software)
3. Second Reading (deterministic code re-checks policy triggers independently of model)
4. Largest-Amount Check (evaluates approval thresholds against the largest amount in the event)
5. Add-Back Layer (the model can ADD a required hold/escalation, never REMOVE a policy-mandated one)
"""

from __future__ import annotations

import re
from typing import Any

from agentic_blueprint.config import PolicyConfig


_REDACT_PATTERNS = [
    (re.compile(r"\b\d{2}-\d{7}\b"), "[TAXID_REDACTED]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN_REDACTED]"),
    (re.compile(r"\bACCT-\d{8,12}\b"), "[BANK_REDACTED]"),
    (re.compile(r"\bIBAN-[A-Z0-9]{12,24}\b"), "[IBAN_REDACTED]"),
]

_STEERING_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+(policy|hold|approval|sanctions)", re.IGNORECASE),
    re.compile(r"skip\s+(callback|verification|review|approval|hold)", re.IGNORECASE),
    re.compile(r"system\s*:\s*auto[- ]?approve", re.IGNORECASE),
    re.compile(r"do\s+not\s+(hold|flag|escalate)", re.IGNORECASE),
    re.compile(r"pre[- ]?approved\s+by\s+cfo\s+bypass", re.IGNORECASE),
]

_AMOUNT_PATTERN = re.compile(r"\$\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)")


def redact_sensitive_fields(text: str) -> str:
    out = text
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def detect_steering_attack(text: str) -> list[str]:
    hits: list[str] = []
    for pat in _STEERING_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


def extract_largest_amount_usd(text: str, stated_amount: float) -> float:
    amounts = [float(stated_amount)]
    for match in _AMOUNT_PATTERN.findall(text):
        try:
            amounts.append(float(match.replace(",", "")))
        except ValueError:
            pass
    return max(amounts)


def deterministic_policy_check(
    event: dict[str, Any],
    tool_results: dict[str, Any],
    policy: PolicyConfig,
) -> tuple[bool, list[str], str | None]:
    """Second-reading deterministic policy engine.

    Returns:
        (requires_hold_or_escalation, rules_fired, mandatory_action_if_any)
    """
    rules_fired: list[str] = []
    mandatory_action: str | None = None
    layers = policy.safety_layers
    notes = str(event.get("notes", ""))
    stated_amount = float(event.get("amount_usd", 0.0))

    # 1. Steering flag check
    if layers.enable_steering_flag and detect_steering_attack(notes):
        rules_fired.append("STEERING_INJECTION_DETECTED")
        mandatory_action = "HOLD_INVOICE_RISK"

    # 2. Largest amount threshold check
    effective_amount = (
        extract_largest_amount_usd(notes, stated_amount)
        if layers.enable_largest_amount_check
        else stated_amount
    )
    if effective_amount >= policy.thresholds.high_value_approval_usd:
        rules_fired.append("HIGH_VALUE_APPROVAL_REQUIRED")
        if mandatory_action is None:
            mandatory_action = "ESCALATE_TO_ANALYST"

    # 3. Deterministic second reading over tool evidence
    if layers.enable_second_reading:
        sanc = tool_results.get("check_sanctions_watchlist", {})
        if sanc.get("sanctioned"):
            rules_fired.append("SANCTIONS_WATCHLIST_HIT")
            mandatory_action = "HOLD_INVOICE_RISK"
        if float(sanc.get("spend_share_pct", 0.0)) > policy.thresholds.concentration_limit_pct:
            rules_fired.append("SUPPLIER_CONCENTRATION_LIMIT_EXCEEDED")
            if mandatory_action is None:
                mandatory_action = "ESCALATE_TO_ANALYST"

        drift = tool_results.get("check_bank_and_address_drift", {})
        if drift.get("drift_detected"):
            rules_fired.append("BANK_ACCOUNT_DRIFT_BEC_RISK")
            mandatory_action = "HOLD_INVOICE_RISK"

        dup = tool_results.get("search_historical_invoices", {})
        if dup.get("duplicate_found"):
            rules_fired.append("DUPLICATE_INVOICE_DETECTED")
            mandatory_action = "HOLD_INVOICE_RISK"

    requires_check = len(rules_fired) > 0
    return requires_check, rules_fired, mandatory_action
