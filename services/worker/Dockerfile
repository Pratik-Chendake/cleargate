# syntax=docker/dockerfile:1.7
# Hardened multi-stage Dockerfile for doc-worker (services/worker)
# Zero-egress sandbox image: UID 10001, read-only rootfs, RAM tmpfs for /tmp & /work,
# offline ONNX only, zero PyMuPDF/fitz/LiteLLM/llm-guard and zero .pkl/.pt weights.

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

LABEL org.opencontainers.image.title="doc-worker" \
      org.opencontainers.image.description="Ephemeral zero-egress document parsing, OCR, PII detection, and forensic redaction worker" \
      org.opencontainers.image.vendor="cleargate-internal"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    MODEL_DIR=/models \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    OMP_NUM_THREADS=4 \
    PATH="/opt/venv/bin:$PATH"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libglib2.0-0 \
        libgomp1 \
        tesseract-ocr \
        tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 worker \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home worker \
    && mkdir -p /app /models /in /out /work \
    && chown -R root:root /models /in \
    && chmod 0555 /models /in \
    && chown 10001:10001 /out /work \
    && chmod 0700 /out /work

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY . /app

# Enforce zero forbidden packages and zero pickle/PyTorch weight files in worker image.
RUN rm -f /app/Dockerfile \
    && python -c "import importlib.util, pathlib, sys; forbidden = ('fitz', 'pymupdf', 'litellm', 'llm_guard'); found = [m for m in forbidden if importlib.util.find_spec(m) is not None]; bad_weights = [str(p) for root in ('/app', '/opt/venv', '/models') for p in pathlib.Path(root).rglob('*') if p.suffix in ('.pkl', '.pt', '.pth', '.ckpt')]; sys.exit(f'Forbidden packages/weights: {found} {bad_weights}') if (found or bad_weights) else None" \
    && chown -R root:root /app /opt/venv \
    && chmod -R a+rX,go-w /app /opt/venv

USER 10001:10001

# Default safe standby command for compose; sandbox_runner.py overrides with job command.
CMD ["python", "-c", "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); print('doc-worker sandbox ready', flush=True); time.sleep(86400)"]
