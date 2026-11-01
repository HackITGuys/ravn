"""Prometheus metrics. Always counted; only exposed when RAVN_METRICS_ENABLED=true."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram

REGISTRY = CollectorRegistry()

TASK_RUNS = Counter(
    "ravn_task_runs_total",
    "Tasks run, by task and verdict",
    ["task", "verdict"],
    registry=REGISTRY,
)
TASK_DURATION = Histogram(
    "ravn_task_duration_seconds",
    "Task duration",
    ["task"],
    registry=REGISTRY,
    buckets=(0.25, 0.5, 1, 2, 5, 10, 15, 30, 60),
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
