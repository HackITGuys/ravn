# syntax=docker/dockerfile:1
#
# Ravn container image (docs/configuration.md#the-image).
# Build locally with scripts/build-image.sh; CI builds and pushes to GHCR with
# SBOM + signature (.github/workflows/build.yml). Base tags are minor-pinned and
# kept current by Renovate (renovate.json).
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0-python3.15-alpine
ARG PYTHON_IMAGE=python:3.15-alpine

# --- Builder: uv image = uv + Python 3.15 Alpine in one ----------------------
FROM ${UV_IMAGE} AS build
WORKDIR /src
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv

# Dependencies from the lock only (cached until pyproject.toml/uv.lock change);
# every package is a pre-built wheel named by PURL in uv.lock and the image SBOM
# (ADR-0021).
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

# Ravn itself, non-editable, so the image carries no source checkout.
COPY README.md LICENSE ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

# --- Runtime: Python 3.15 Alpine + the venv. Nothing else. -------------------
FROM ${PYTHON_IMAGE} AS runtime
LABEL org.opencontainers.image.title="ravn" \
      org.opencontainers.image.description="HackITGuys' threat-intelligence enrichment API" \
      org.opencontainers.image.source="https://github.com/HackITGuys/ravn" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="HackITGuys"

# Keep the trivy gate green: patch Alpine's system packages, and drop any
# packaging tooling (setuptools/wheel) the base bundles into its system Python —
# the app runs from the venv and needs only the stdlib. The base image ships
# setuptools as the apk package py3-setuptools (trivy reads the apk db, so
# `uv pip uninstall` alone is not enough); remove both. No version pins here,
# so new CVEs in those tools cannot break the gate. The uv binary is static,
# so it runs fine on the plain Python base.
COPY --from=build /usr/local/bin/uv /usr/local/bin/uv
RUN apk upgrade --no-cache \
 && (apk del --purge py3-setuptools py3-wheel 2>/dev/null || true) \
 && (uv pip uninstall --system setuptools wheel 2>/dev/null || true)

RUN addgroup -S -g 10001 ravn \
 && adduser -S -D -H -u 10001 -G ravn -h /app ravn \
 && mkdir -p /data /config \
 && chown ravn:ravn /data

COPY --from=build /app/.venv /app/.venv
COPY lookups /app/lookups
COPY providers /app/providers

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    RAVN_DATA_DIR=/data \
    RAVN_CONFIG_DIR=/config \
    RAVN_BUILTIN_LOOKUPS_DIR=/app/lookups \
    RAVN_BUILTIN_PROVIDERS_DIR=/app/providers
WORKDIR /app
USER ravn
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["ravn"]
