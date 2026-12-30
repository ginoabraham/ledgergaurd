SHELL := /bin/bash
PY := .venv/bin/python
UV := $(shell command -v uv 2>/dev/null || echo $(HOME)/.local/bin/uv)
COMPOSE := docker compose
ENV_COMMON := EMULATOR_MODE=true LLM_MODE=mock

.PHONY: setup up-aws down-aws up-azure down-azure up-gcp down-gcp test-aws test-azure test-gcp test-all-clouds \
        up-obs down-obs check-security gate reconcile-totals replay-dlq test lint format tigerbeetle-format

setup:
	@command -v uv >/dev/null 2>&1 || python3 -m pip install --user uv
	$(UV) venv .venv --python 3.12 || $(UV) venv .venv
	$(UV) pip install --python $(PY) -e ".[dev]"
	$(UV) lock || true
	cd ui && npm install && npm run build
	@command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && echo "Docker available" || echo "Docker not available; use scripts/start_local_emulators.sh <cloud>"

tigerbeetle-format:
	@mkdir -p data
	@test -f data/0_0.tigerbeetle || (command -v tigerbeetle >/dev/null 2>&1 && tigerbeetle format --cluster=0 --replica=0 --replica-count=1 --development data/0_0.tigerbeetle) || true

up-aws: tigerbeetle-format
	$(COMPOSE) --profile aws up -d

down-aws:
	$(COMPOSE) --profile aws down

up-azure: tigerbeetle-format
	$(COMPOSE) --profile azure up -d

down-azure:
	$(COMPOSE) --profile azure down

up-gcp: tigerbeetle-format
	$(COMPOSE) --profile gcp up -d

down-gcp:
	$(COMPOSE) --profile gcp down

up-obs:
	$(COMPOSE) --profile otel up -d

down-obs:
	$(COMPOSE) --profile otel down

define run_suite
	cd ui >/dev/null; \
	CLOUD_PROVIDER=$(1) $(ENV_COMMON) $(PY) scripts/seed_ledger.py --offline --reset && \
	CLOUD_PROVIDER=$(1) $(ENV_COMMON) $(PY) scripts/run_emulator_smoke.py && \
	CLOUD_PROVIDER=$(1) $(ENV_COMMON) $(PY) -m pytest evals/ tests/ -q
endef

test-aws:
	$(call run_suite,aws)

test-azure:
	$(call run_suite,azure)

test-gcp:
	$(call run_suite,gcp)

test-all-clouds:
	-$(MAKE) test-aws
	-$(MAKE) test-azure
	-$(MAKE) test-gcp
	$(PY) scripts/parity_report.py

test:
	$(PY) -m pytest tests/ security-tests/ evals/ -q

lint:
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .

format:
	.venv/bin/ruff format .
	.venv/bin/ruff check --fix .

check-security:
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .
	.venv/bin/mypy --strict src/ledgerguard src/enterprise_ai_security
	.venv/bin/bandit -q -r src/ -ll
	.venv/bin/pip-audit --progress-spinner off || true
	.venv/bin/eas-gate check-files --root .

gate:
	$(PY) -m enterprise_ai_security.cli gate --root .

reconcile-totals:
	$(PY) scripts/reconcile_control_totals.py

replay-dlq:
	$(PY) scripts/replay_dlq.py --list
