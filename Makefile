# Yubi Problem 4 — Voice Agent Safety Auditor (Java / Spring Boot)
#
#   make run        ONE COMMAND: build + tests + sample audit + 100k-call benchmark + report
#                   (Docker if the daemon is up, otherwise local Maven + JVM)
#   make test       test suite only            make benchmark   benchmark only
#   make serve      API + React console on :8000   make build   package Spring Boot JAR
#   make docker-serve                          make clean
#   make ui         rebuild the React console (frontend/ -> src/main/resources/static/; needs Node 20.19+ or 22.12+)
#                   The build is committed, so `make run` and Docker never need Node.
#   make ui-dev     Vite dev server on :5173, proxying the API on :8000

IMAGE   ?= yubi-p4-auditor:latest
MVN     ?= mvn
JAVA    ?= java
JAR     := target/yubi-voice-auditor.jar
RUNNAME := yubi-p4-run

.PHONY: run docker-build docker-run docker-serve local-run build test benchmark serve samples clean help ui ui-dev

help:
	@sed -n '1,10p' Makefile

run:
	@if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory docker-run; \
	else \
		echo ">> Docker daemon not available: falling back to local Maven + JVM"; \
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

build:
	$(MVN) -B package -DskipTests

local-run:
	$(MVN) -B clean package
	$(JAVA) -jar $(JAR) all

test:
	$(MVN) -B test

benchmark: build
	$(JAVA) -jar $(JAR) benchmark

serve: build
	$(JAVA) -jar $(JAR) serve

# The built console is committed under src/main/resources/static/, so `make run` and Docker never need Node.
ui:
	cd frontend && npm ci && npm run build
	@if grep -rEq 'fonts\.(googleapis|gstatic)|(src|href)="https?://|url\(https?://|@import +["'"'"']?https?://' src/main/resources/static; then \
		echo "!! src/main/resources/static references an external URL: the console must be self-contained"; exit 1; \
	fi
	@echo ">> console built into src/main/resources/static/ (commit dashboard.html + assets/)"

ui-dev:
	cd frontend && npm ci && npm run dev

samples: build
	$(JAVA) -jar $(JAR) gen-samples

clean:
	$(MVN) -q clean || true
	rm -rf target artifacts reports/*.jsonl
