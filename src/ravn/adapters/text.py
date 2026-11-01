"""Plain-text rendering for the CLI. Control characters in source data are stripped."""

from __future__ import annotations

from ravn.adapters import render
from ravn.core.models import TaskResult
from ravn.i18n import N_, get_translator


def render_text(result: TaskResult) -> str:
    tr = get_translator(result.request.locale)
    lines = [render.title(result, tr), "─" * 60]
    for finding in result.findings + result.private_findings:
        if finding.status != "ok":
            lines.append(f"  {render.status_line(finding, tr)}")
            continue
        verdict = render.verdict_label(result, finding.verdict, tr)
        lines.append(f"{finding.provider_name}  [{verdict}] {finding.tlp.label}")
        for fact in finding.facts:
            lines.append(f"  {tr.gettext(fact.label)}: {render.fact_value(fact, tr, 300)}")
        if finding.tags:
            tags = ", ".join(render.safe_text(t, 40) for t in finding.tags[:8])
            lines.append(f"  {tr.gettext(N_('Tags'))}: {tags}")
    withheld = render.withheld_line(result, tr)
    if withheld:
        lines.append(withheld)
    lines.append(f"{result.tlp.label} · result {result.id}")
    return "\n".join(lines)
