"""Rendering helpers shared by every adapter: labels, safe untrusted text, status lines.

Safety rules (docs/architecture.md §12): IoCs are defanged, untrusted text is stripped of
control characters, URLs inside it are defanged, and everything is length-limited.
Platform-specific escaping (markdown, mentions) happens in the adapter on top of this.
"""

from __future__ import annotations

import re
import unicodedata

from ravn.core.ioc import defang, defang_text
from ravn.core.models import Fact, Finding, IoCType, TaskResult, Verdict
from ravn.i18n import N_, Translator

VERDICT_LABELS = {
    Verdict.MALICIOUS: N_("Malicious"),
    Verdict.SUSPICIOUS: N_("Suspicious"),
    Verdict.HARMLESS: N_("Harmless"),
    Verdict.UNKNOWN: N_("Unknown"),
}
# For CVEs the verdict means exploitation (see ravn.providers.vulnerabilities).
CVE_VERDICT_LABELS = {
    Verdict.MALICIOUS: N_("Exploited in the wild"),
    Verdict.SUSPICIOUS: N_("Exploitation likely"),
    Verdict.HARMLESS: N_("No known exploitation"),
    Verdict.UNKNOWN: N_("No known exploitation"),
}
VERDICT_EMOJI = {
    Verdict.MALICIOUS: "🟥",
    Verdict.SUSPICIOUS: "🟧",
    Verdict.HARMLESS: "🟩",
    Verdict.UNKNOWN: "⬜",
}
STATUS_LABELS = {
    "not_found": N_("no data"),
    "error": N_("error"),
    "timeout": N_("timed out"),
    "skipped": N_("skipped"),
    "withheld": N_("withheld"),
}
NO_VERDICT_TYPES = frozenset({IoCType.ATTACK, IoCType.TEXT})

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")


def safe_text(value: str, limit: int) -> str:
    """Untrusted text for display: no control/bidi characters, URLs defanged, truncated."""
    text = unicodedata.normalize("NFC", value)
    text = _CONTROL.sub("", text).replace("\r", " ").replace("\n", " ")
    text = defang_text(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def verdict_label(result_or_type: TaskResult | IoCType, verdict: Verdict, tr: Translator) -> str:
    ioc_type = result_or_type.ioc.type if isinstance(result_or_type, TaskResult) else result_or_type
    labels = CVE_VERDICT_LABELS if ioc_type is IoCType.CVE else VERDICT_LABELS
    return tr.gettext(labels[verdict])


def fact_value(fact: Fact, tr: Translator, limit: int) -> str:
    if fact.translate_value:
        return tr.gettext(fact.value)
    return safe_text(fact.value, limit)


def status_line(finding: Finding, tr: Translator) -> str:
    """ "Shodan: timed out" style text for findings that are not ok."""
    reason = (
        tr.gettext(finding.error)
        if finding.error
        else tr.gettext(STATUS_LABELS.get(finding.status, finding.status))
    )
    return f"{finding.provider_name}: {reason}"


def title(result: TaskResult, tr: Translator) -> str:
    """E.g. "🟥 Malicious · 203.0.113[.]42"; no verdict for ATT&CK and text lookups."""
    subject = safe_text(defang(result.ioc), 200)
    if result.ioc.type in NO_VERDICT_TYPES:
        return subject
    emoji = VERDICT_EMOJI[result.verdict]
    return f"{emoji} {verdict_label(result, result.verdict, tr)} · {subject}"


def withheld_line(result: TaskResult, tr: Translator) -> str | None:
    if not result.withheld:
        return None
    parts = [
        tr.ngettext(
            "{n} result withheld ({tlp})", "{n} results withheld ({tlp})", count, tlp=tlp.label
        )
        for tlp, count in sorted(result.withheld.items())
    ]
    return " · ".join(parts)
