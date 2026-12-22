.PHONY: test eval eval-check replay-check ablation pass-k eval-trail demo-mcp serve-mcp serve-web demo-orchestrator

PYTHON ?= .venv/bin/python

test:
	$(PYTHON) -m pytest -v

eval:
	$(PYTHON) -m agentic_blueprint.evals --mode eval

eval-check:
	$(PYTHON) -m agentic_blueprint.evals --mode eval-check

replay-check:
	$(PYTHON) -m agentic_blueprint.evals --mode replay-check

ablation:
	$(PYTHON) -m agentic_blueprint.evals --mode ablation

pass-k:
	$(PYTHON) -m agentic_blueprint.evals --mode pass-k --k 5

eval-trail:
	$(PYTHON) -m agentic_blueprint.evals --mode eval-trail

demo-mcp:
	$(PYTHON) -m agentic_blueprint.mcp_system_demo

serve-mcp:
	$(PYTHON) -m agentic_blueprint.mcp_server

serve-web:
	$(PYTHON) -m uvicorn agentic_blueprint.web_app:app --host 127.0.0.1 --port 8001

demo-orchestrator:
	$(PYTHON) -m agentic_blueprint.orchestrator
