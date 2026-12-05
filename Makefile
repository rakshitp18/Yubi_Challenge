# Yubi Problem 4 — Voice Agent Safety Auditor
#
#   make run        ONE COMMAND: build + tests + sample audit + 100k-call benchmark + report
#                   (Docker if the daemon is up, otherwise a pinned local venv)
#   make test       test suite only            make benchmark   benchmark only
#   make serve      API + React console on :8000   make typecheck   mypy --strict
#   make docker-serve                          make clean
#   make ui         rebuild the React console (frontend/ -> src/ui/; needs Node 20.19+ or 22.12+)
#                   The build is committed, so `make run` and Docker never need Node.
#   make ui-dev     Vite dev server on :5173, proxying the API on :8000

IMAGE   ?= yubi-p4-auditor:latest
VENV    ?= .venv
PY      ?= $(shell command -v python3.12 2>/dev/null || command -v python3)
VPY     := $(VENV)/bin/python
RUNNAME := yubi-p4-run

.PHONY: run docker-build docker-run docker-serve local-run venv test benchmark serve typecheck samples clean help ui ui-dev

help:
	@sed -n '1,10p' Makefile

run:
	@if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory docker-run; \
	else \
		echo ">> Docker daemon not available: falling back to a pinned local virtualenv"; \
		$(MAKE) --no-print-directory local-run; \
	fi

docker-build:
	docker build -t $(IMAGE) .

docker-run: docker-build
	@mkdir -p reports
	@docker rm -f $(RUNNAME) >/dev/null 2>&1 || true
	@docker run --name $(RUNNAME) $(IMAGE) all; rc=$$?; \
		docker cp $(RUNNAME):/app/reports/. reports/ >/dev/null 2>&1 || true; \
		docker rm $(RUNNAME) >/dev/null 2>&1 || true; \
		exit $$rc

docker-serve: docker-build
	docker run --rm -p 8000:8000 $(IMAGE) serve

$(VPY): requirements.txt requirements-dev.txt
	$(PY) -m venv $(VENV)
	$(VPY) -m pip install --disable-pip-version-check -q -r requirements.txt -r requirements-dev.txt
	@touch $(VPY)

venv: $(VPY)

local-run: $(VPY)
	$(VPY) -m src.main all

test: $(VPY)
	$(VPY) -m pytest -q -p no:cacheprovider tests

benchmark: $(VPY)
	$(VPY) -m src.main benchmark

serve: $(VPY)
	$(VPY) -m src.main serve

typecheck: $(VPY)
	$(VPY) -m mypy --strict src

# The built console is committed under src/ui/, so `make run` and the Docker image never need Node.
# The grep fails the target if the build would fetch anything from another origin (CDN, web fonts).
ui:
	cd frontend && npm ci && npm run build
	@if grep -rEq 'fonts\.(googleapis|gstatic)|(src|href)="https?://|url\(https?://|@import +["'"'"']?https?://' src/ui; then \
		echo "!! src/ui references an external URL: the console must be self-contained"; exit 1; \
	fi
	@echo ">> console built into src/ui/ (commit dashboard.html + assets/)"

ui-dev:
	cd frontend && npm ci && npm run dev

samples: $(VPY)
	$(VPY) -m src.main gen-samples

clean:
	rm -rf $(VENV) artifacts .mypy_cache .pytest_cache .hypothesis reports/*.jsonl
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
