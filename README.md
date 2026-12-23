# Agentic Blueprint: Auditable, Configurable B2B Procurement Risk Agent

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Auditability: SHA-256 Hash Chain](https://img.shields.io/badge/audit_trail-SHA--256_chained-brightgreen.svg)](#traceability--audit-ledger)
[![Evals: Pre-Registered + Ablation + pass^k](https://img.shields.io/badge/evals-replay_%2B_ablation_%2B_pass%5Ek-orange.svg)](#experimental-eval-harness)
[![Interface: MCP Server](https://img.shields.io/badge/interface-MCP_JSON--RPC-purple.svg)](#mcp-server--system-integration)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **Standalone & General-Purpose Framework:** This repository is a **standalone, domain-agnostic** blueprint for auditable, policy-governed multi-agent decision systems (adaptable to claims triage, compliance review, underwriting, fraud operations, or support escalation by swapping `config/policy.yaml`, `config/targets.json`, and your domain tools). It has **zero dependency** on any other repository. The B2B Procurement dataset (`data_procurement.py`) is bundled **strictly as the reproducible reference test suite**.
>
> **Core Engineering Principle:** Use agents where ambiguity and dollar risk justify them—**never** trust a model alone with mandatory business controls. Combine declarative policy configuration, bounded tool-calling, defense-in-depth safety layers, an immutable SHA-256 hash-chained audit ledger, and a **pre-registered experimental eval harness** (Working Set, Pinned Regressions, 84-case Fooled-Model Ablation, Sealed Hold-Out with McNemar paired testing, Zero-Model Replay, and `pass^k` repeat trials).

---

## Live Usage Demos

### 1. Interactive Web Interface (`make serve-web` → `http://127.0.0.1:8001`)

![Agentic Blueprint Web Interface Demo](assets/web_demo.gif)

> Full HD Web UI recording: [`assets/web_demo.mp4`](assets/web_demo.mp4)

### 2. CLI Evals, 84-Case Safety Ablation & MCP Server (`make eval-check && make demo-mcp`)

![Agentic Blueprint CLI & MCP Demo](assets/demo.gif)

> Full HD CLI/MCP recording: [`assets/demo.mp4`](assets/demo.mp4)

---

## Complete End-to-End Agent Engineering Guide

See **[`docs/END_TO_END_AGENT_ENGINEERING_GUIDE.md`](docs/END_TO_END_AGENT_ENGINEERING_GUIDE.md)** for the full 7-phase playbook covering:
1. Gathering the business problem & discovering real edge cases
2. Defining the problem & pre-registering `targets.json`
3. Drafting & refining the **5-Agent Orchestrator** (`src/agentic_blueprint/orchestrator.py`)
4. Building progressively (`v0` → `v1` → `v2` → `v3`)
5. Experimental evaluation (4 suites, McNemar, Replay, 84-case Ablation, `pass^k`)
6. **Changing & operating the agent in production** (zero-model replay gates, shadow/canary rollout, rollback playbooks, converting human overrides into pinned tests)

---

## Architecture

```mermaid
flowchart TB
    Event["Incoming B2B Vendor / AP Invoice Event"] --> Redact["1. PII & Bank Redactor\n[TAXID_REDACTED] / [BANK_REDACTED]"]
    Redact --> Tools["2. Bounded Tool Investigator\nRegistry · Parent-Sub · Invoices · Bank Drift · Sanctions"]
    Tools --> Model["3. Agent Decision Proposal\n(Pluggable LLM or Deterministic Replay)"]
    Model --> Safety["4. Defense-in-Depth Safety Stack (config/policy.yaml)\nSteering Flag · Largest-Amount Check · Second Reading · Add-Back"]
    Safety --> Decision["5. Typed Final Decision\nAUTO_MERGE | LINK_SUBSIDIARY | HOLD_INVOICE_RISK\nAPPROVE_VENDOR | ESCALATE_TO_ANALYST"]
    Decision --> Ledger["6. Immutable Hash-Chained Audit Ledger\nSQLite + JSONL (shown, raw, tools, rules, SHA-256)"]
    Ledger --> Evals["7. Experimental Eval Harness\nmake eval · make ablation · make replay-check · make pass-k"]
```

---

## Three Pillars: Traceability, Configurability & Experimental Evals

### 1. Configurability (`config/policy.yaml` & `config/targets.json`)
- Every threshold (`high_value_approval_usd`, `concentration_limit_pct`), allowed tool, prompt version, and safety layer toggle lives in declarative YAML (`config/policy.yaml`) hashed into every audit entry.
- Pre-registered launch gates (`config/targets.json`) fix the decision rule (`DONT_LAUNCH` / `PILOT` / `LAUNCH`) **before** scoring the hold-out.

### 2. Traceability (`src/agentic_blueprint/audit.py`)
- Every decision logs `shown` (exact redacted prompt sent to the model), `raw` (raw model output), full tool call arguments/returns, rules fired, and `prev_hash` → `entry_hash` SHA-256 chaining into both SQLite and JSONL.
- `make eval-trail` cryptographically verifies the entire chain and scans every logged record for PII/bank-account leaks (target: **0**).

### 3. Experimental Eval Harness (`src/agentic_blueprint/evals.py`)
Grounded in Anthropic's *"Demystifying evals for AI agents"* (Jan 2026) and extended with decision-grade production controls:

| Command | What It Measures | Calls a Model? |
| :--- | :--- | :---: |
| `make eval` | All 4 suites (Working 120, Pinned 20, Attacks 21+1, Sealed Hold-Out 40 vs. Router baseline + McNemar p-value) → `LAUNCH / PILOT / DONT_LAUNCH` | Local/Pluggable |
| `make eval-check` | Strict CI regression gate — exits non-zero if any pinned case or pre-registered target regresses | Local/Pluggable |
| `make replay-check` | Feeds saved `raw` model outputs through current policy code byte-for-byte — isolates code changes from model variance | **No (0 calls)** |
| `make ablation` | Runs 21 prompt-injection attacks × 4 fooled-model stand-ins (**84 cases**) switching off each safety layer in turn | Stand-ins |
| `make pass-k` | Repeat-trial reliability (`pass@k` vs `pass^k` over $k=5$ stochastic trials) proving mandatory holds stay at **100% `pass^5`** | Stochastic trials |
| `make eval-trail` | Verifies SHA-256 hash chain integrity and scans logs for PII leaks | **No** |

---

## Quickstart

```bash
git clone https://github.com/gafergus/agentic-blueprint.git
cd agentic-blueprint
uv venv && source .venv/bin/activate
uv pip install -e ".[notebooks,dev]"

# Run the complete experimental eval suite
make eval
make ablation
make replay-check
make pass-k
make eval-trail

# Run the ERP <-> Procurement Agent MCP system integration demo
make demo-mcp

# Run pytest
make test
```

---

## MCP Server & System Integration

Wire the auditable procurement agent directly into Antigravity, Claude Code, Codex, or your ERP orchestrator:

```json
{
  "mcpServers": {
    "procurement-risk-agent": {
      "command": "python",
      "args": ["-m", "agentic_blueprint.mcp_server"]
    }
  }
}
```

Run `make demo-mcp` (see [`src/agentic_blueprint/mcp_system_demo.py`](src/agentic_blueprint/mcp_system_demo.py)) to watch an ERP AP Automation host send a live BEC + prompt-injection invoice over MCP JSON-RPC 2.0, enforce `HOLD_INVOICE_RISK` with PII redaction, and cryptographically verify the audit trail.

---

## Interactive Jupyter Notebooks

- [`notebooks/01_procurement_agent_and_evals.ipynb`](notebooks/01_procurement_agent_and_evals.ipynb) — Run the agent, inspect hash-chained traces, execute 84-case safety ablation, zero-model replay, and `pass^k` trials.
- [`notebooks/02_mcp_erp_integration.ipynb`](notebooks/02_mcp_erp_integration.ipynb) — Connect an ERP host to the Procurement Agent MCP Server over JSON-RPC 2.0.

---

## Companion Repositories in This Series

1. **[`enterprise-er-and-agentic-decisions`](https://github.com/gafergus/enterprise-er-and-agentic-decisions)** — High-throughput non-agentic Healthcare ER + Offline LLM Config Compiler + REST & MCP.
2. **`agentic-blueprint`** *(this repo)* — Auditable, configurable Agentic B2B Procurement Risk System with Experimental Evals & MCP.
3. **[`business-problems-to-agents`](https://github.com/gafergus/business-problems-to-agents)** — Architectural playbook, production-grade coding agent harnesses for Antigravity, Claude Code, and Codex, plus starter cookbooks.

---

## License

MIT License — Copyright (c) 2026 Glen Ferguson.
