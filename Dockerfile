# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# Stage 1: build wheels for the exact pinned dependency set.
# For bit-for-bit reproducibility pin the base by digest, e.g.
#   docker build --build-arg PY_IMAGE=python:3.12-slim@sha256:<digest> .
# ---------------------------------------------------------------------------
ARG PY_IMAGE=python:3.12-slim
FROM ${PY_IMAGE} AS builder
# Resilient downloads on slow/flaky links (unknown PIP_* options are ignored by older pip).
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_RESUME_RETRIES=20
WORKDIR /build
COPY requirements.txt .
RUN pip wheel --wheel-dir /wheels -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2: minimal runtime, non-root, offline (no network needed at run time).
# ---------------------------------------------------------------------------
FROM ${PY_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    YUBI_MODEL_DIR=/app/artifacts \
    HOST=0.0.0.0 \
    PORT=8000
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin auditor
WORKDIR /app
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-index --find-links=/wheels -r requirements.txt && rm -rf /wheels
COPY pyproject.toml ./
COPY src ./src
COPY tests ./tests
COPY data ./data
# Bake the deterministic Tier-2 model into the image (compile-time, not run-time cost).
RUN python -m src.main train > /dev/null && mkdir -p reports && chown -R auditor:auditor /app
USER auditor
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1
ENTRYPOINT ["python", "-m", "src.main"]
# Default: tests + sample-data audit + 100k-call benchmark + report.  Use `serve` for the API and
# the React console (prebuilt into src/ui/; no Node in the image, frontend/ is dockerignored).
CMD ["all"]
