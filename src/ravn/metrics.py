"""Prometheus metrics. Always counted; only exposed when RAVN_METRICS_ENABLED=true."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram

REGISTRY = CollectorRegistry()

LOOKUP_RUNS = Counter(
    "ravn_lookup_runs_total",
    "Lookup functions run, by function and verdict",
    ["lookup", "verdict"],
    registry=REGISTRY,
)
LOOKUP_DURATION = Histogram(
    "ravn_lookup_duration_seconds",
    "Lookup duration",
    ["lookup"],
    registry=REGISTRY,
    buckets=(0.25, 0.5, 1, 2, 5, 10, 15, 30, 60),
)
JOB_RUNS = Counter(
    "ravn_job_runs_total",
    "Asynchronous tasks, by state",
    ["state"],
    registry=REGISTRY,
)
PROVIDER_CALLS = Counter(
    "ravn_provider_calls_total",
    "Provider calls, by provider and status",
    ["provider", "status"],
    registry=REGISTRY,
)
REFUSALS = Counter(
    "ravn_refusals_total", "Requests refused, by reason", ["reason"], registry=REGISTRY
)
