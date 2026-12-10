.PHONY: help setup lint test test-all train lab-up lab-down report clean

UV ?= uv

help:
	@echo "AIShield DDoS — Development & Demo Commands"
	@echo "  make setup      Sync Python 3.12 environment via uv"
	@echo "  make lint       Run Ruff linter and format check"
	@echo "  make test       Run dry-run unit & integration test suite"
	@echo "  make train      Train local Isolation Forest model & export metrics"
	@echo "  make lab-up     Provision isolated Linux network namespaces (sudo)"
	@echo "  make lab-down   Tear down isolated network namespaces (sudo)"
	@echo "  make report     Compile LaTeX report in docs/report/ to PDF"
	@echo "  make clean      Remove caches and temporary build files"

setup:
	$(UV) sync --python 3.12

lint:
	$(UV) run ruff check src tests scripts

test:
	$(UV) run pytest tests/ -m "not privileged" -v

test-all:
	$(UV) run pytest tests/ -v

train:
	$(UV) run python scripts/train_ml_model.py

lab-up:
	sudo bash scripts/setup_lab.sh

lab-down:
	sudo bash scripts/teardown_lab.sh

report:
	bash scripts/build_report.sh

clean:
	rm -rf .pytest_cache .ruff_cache docs/report/build
	find . -type d -name "__pycache__" -exec rm -rf {} +
