# syntax=docker/dockerfile:1
# Ravn container image (docs/configuration.md#the-image).
# Base images use tags here; Renovate pins them by digest and keeps them current (renovate.json).

FROM ghcr.io/astral-sh/uv:0.13 AS uv

FROM python:3.14-alpine AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src

# 1. Third-party dependencies, wheels only (NFR-MAINT-02): fails if anything needs a build.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-build

# 2. Ravn itself.
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.14-alpine
RUN addgroup -S -g 10001 ravn \
 && adduser -S -D -H -u 10001 -G ravn -h /app ravn \
 && mkdir -p /data /config \
 && chown ravn:ravn /data
COPY --from=build /app/.venv /app/.venv
COPY tasks /app/tasks
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    RAVN_DATA_DIR=/data \
    RAVN_CONFIG_DIR=/config \
    RAVN_BUILTIN_TASKS_DIR=/app/tasks
WORKDIR /app
USER ravn
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["ravn"]
CMD ["run"]
