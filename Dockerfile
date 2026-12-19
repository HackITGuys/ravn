# syntax=docker/dockerfile:1
# Ravn container image (docs/configuration.md#the-image).
# Base images use minor-pinned tags; Dependabot keeps them current (.github/dependabot.yml).
# Build locally with scripts/build-image.sh, or let CI build and push to GHCR
# (.github/workflows/build.yml): linux/amd64 + linux/arm64, SBOM-attested, signed.

# Distroless image: ships the static binary at /uv (derived *-alpine tags pre-install uv
# at /usr/local/bin instead and have no /uv, which broke COPY --from=uv below).
FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM python:3.15.3-alpine AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src

# 1. Third-party dependencies (NFR-MAINT-02): every package in the lock installs as a
# pre-built wheel. Each is identified by its PURL (pkg:pypi/<name>@<version>) in uv.lock and in
# the SBOM the CI attaches to the image (ADR-0021).
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

# 2. Ravn itself, installed non-editable, so the image carries no source checkout.
COPY README.md LICENSE ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM python:3.15.3-alpine AS runtime
LABEL org.opencontainers.image.title="ravn" \
      org.opencontainers.image.description="HackITGuys' threat-intelligence enrichment API" \
      org.opencontainers.image.source="https://github.com/HackITGuys/ravn" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="HackITGuys"
# Patch the base image's system packages at build time (busybox, sqlite-libs CVEs) so the
# CI trivy gate passes even when the floating base tag lags Alpine's fixes. The base-image
# tags themselves are bumped by Dependabot (.github/dependabot.yml).
RUN apk upgrade --no-cache

# The app runs from the uv venv copied in below, so the system interpreter only needs the
# stdlib (the healthcheck uses urllib). Strip the packaging tooling the base image bundles
# into its system Python (setuptools, wheel, jaraco.context) instead of pinning fixed
# versions here: no version pins live in this file, so a new CVE in those tools cannot
# break the trivy gate again, and pip skips anything the base image no longer ships.
RUN python -m pip uninstall -y setuptools wheel jaraco.context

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
