PY ?= python3

.PHONY: setup test lint gate

setup:
	$(PY) -m pip install -e ".[dev]"

test:
	PYTHONPATH=src $(PY) -m pytest tests security-tests -q

lint:
	$(PY) -m ruff check src tests security-tests scripts
	$(PY) -m mypy --strict src/enterprise_ai_security
	$(PY) -m bandit -q -r src -ll

gate:
	PYTHONPATH=src $(PY) -m enterprise_ai_security.release_gate
