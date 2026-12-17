# Multi-stage build: dependencies resolved from the pinned lockfile, runtime as an unprivileged user.
FROM python:3.12-slim AS builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
RUN pip install uv==0.13.15
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv export --frozen --no-dev --no-emit-project -o requirements.txt \
    && python -m venv /opt/venv \
    && /opt/venv/bin/pip install --require-hashes -r requirements.txt \
    && /opt/venv/bin/pip install --no-deps .

FROM python:3.12-slim AS runtime
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --system --gid 10001 ledgerguard && useradd --system --uid 10001 --gid ledgerguard --home /app ledgerguard
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY --chown=ledgerguard:ledgerguard prompts ./prompts
COPY --chown=ledgerguard:ledgerguard policies ./policies
COPY --chown=ledgerguard:ledgerguard fixtures ./fixtures
RUN mkdir -p /app/data && chown ledgerguard:ledgerguard /app/data
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
CMD ["uvicorn", "ledgerguard.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
