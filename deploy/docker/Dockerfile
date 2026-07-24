# syntax=docker/dockerfile:1.7

# --- builder ---
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

# LICENSE is required at build time: pyproject declares license = { file = "LICENSE" },
# and hatchling fails metadata validation if it is missing.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --upgrade pip build && \
    python -m build --wheel && \
    pip install --prefix=/install dist/*.whl

# --- runtime ---
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}"

# Install scanners we shell out to.
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates git \
    && curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin v0.53.0 \
    && pip install --no-cache-dir checkov==3.2.288 semgrep==1.84.0 \
    && apt-get remove -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /install /usr/local

# Non-root user for the runtime container.
RUN groupadd -r aegis && useradd -r -g aegis -d /home/aegis -m aegis
USER aegis
WORKDIR /workspace

ENTRYPOINT ["aegis-triage"]
CMD ["--help"]
