# Everything CI runs, locally: `make check`. Needs python3, shellcheck, and docker (for the Python 3.15 run and gitleaks).
PY ?= .venv/bin/python
DOCKER_PY ?= python:3.15-slim

.PHONY: help
help: ## This list
	@echo "usage: make <target> [VAR=value]"
	@awk 'BEGIN {FS = ":.*## "} /^[a-z][a-z0-9-]*:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: venv lint test test-315 secrets cbom check hooks ship
venv: ## Create .venv with the test tools
	python3 -m venv .venv && .venv/bin/pip install -q -r requirements-dev.txt
lint: venv ## ruff and shellcheck
	.venv/bin/ruff check .
	shellcheck run.sh scripts/*.sh hooks/pre-commit
test: venv ## The tests on this machine's Python (3.13 is the supported Debian one)
	$(PY) -m pytest -q tests
test-315: ## The tests on Python 3.15, in a container
	docker run --rm -v "$$PWD":/src:ro -w /src $(DOCKER_PY) sh -ec 'cp -r /src /tmp/w && cd /tmp/w && pip install -q -r requirements-dev.txt && python -m pytest -q -p no:cacheprovider tests'
secrets: ## gitleaks over every commit and the working tree
	scripts/secrets.sh history
	scripts/secrets.sh tree
cbom: ## The kit on its own code (needs CodeQL); what CI's cbom job runs
	./run.sh --check
check: lint test test-315 secrets cbom ## Everything CI runs
hooks: ## Turn on the pre-commit secret scan for this clone
	git config core.hooksPath hooks
ship: ## Squash-merge when ready: make ship PR=<number>
	@test -n "$(PR)" || { echo 'usage: make ship PR=<number>'; exit 2; }
	scripts/ship.sh $(PR)
