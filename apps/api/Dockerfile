# syntax=docker/dockerfile:1.7
# Hardened multi-stage Dockerfile for privacy-core (apps/api)
# Non-root UID 10001, read-only rootfs compatible, zero C/C++ doc parsers or forbidden deps.

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml /build/pyproject.toml

RUN python -c "import tomllib, subprocess, sys; data = tomllib.load(open('/build/pyproject.toml', 'rb')); deps = data['project']['dependencies']; subprocess.check_call([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', *deps])"


FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="privacy-core" \
      org.opencontainers.image.description="Trusted FastAPI control plane (India-resident)" \
      org.opencontainers.image.vendor="cleargate-internal"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home appuser

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY . /app

# Clean non-runtime artifacts if present and enforce architecture/license hard blocks.
RUN rm -f /app/Dockerfile \
    && python -c "import importlib.util, sys; forbidden = ('fitz', 'pymupdf', 'litellm', 'llm_guard', 'pikepdf', 'pypdfium2', 'pdfplumber'); found = [m for m in forbidden if importlib.util.find_spec(m) is not None]; sys.exit(f'Forbidden packages in privacy-core: {found}') if found else None" \
    && chown -R root:root /app /opt/venv \
    && chmod -R a+rX,go-w /app /opt/venv

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/healthz', timeout=3)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
