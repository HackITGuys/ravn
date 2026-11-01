"""Catalog maintenance for `ravn i18n …`: extract, update, init, check, compile.

Strings come from the Python sources (gettext/ngettext/pgettext/N_/NP_) and from the task
files (descriptions, with the Discord command-description context).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from babel.messages.catalog import Catalog
from babel.messages.extract import DEFAULT_KEYWORDS, extract_from_dir
from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po, write_po

from ravn import __version__
from ravn.core.tasks import TaskDef
from ravn.i18n import CTX_COMMAND_DESCRIPTION, DOMAIN, LOCALES_DIR

SOURCE_DIR = Path(__file__).resolve().parents[1]  # src/ravn
TEMPLATE = LOCALES_DIR / f"{DOMAIN}.pot"
KEYWORDS = {**DEFAULT_KEYWORDS, "NP_": ((1, "c"), 2)}
FIXED_DATE = datetime(2026, 1, 1, tzinfo=UTC)  # keeps the template stable between runs


def build_template(tasks: Iterable[TaskDef]) -> Catalog:
    catalog = Catalog(
        project="ravn",
        version=__version__,
        creation_date=FIXED_DATE,
        revision_date=FIXED_DATE,
        msgid_bugs_address="",
        copyright_holder="HackITGuys",
        charset="utf-8",
    )
    for filename, lineno, message, comments, context in extract_from_dir(
        SOURCE_DIR, keywords=KEYWORDS, comment_tags=("i18n:",), strip_comment_tags=True
    ):
        location = (f"src/ravn/{filename.replace('\\', '/')}", lineno)
        catalog.add(message, locations=[location], auto_comments=comments, context=context)
    for task in tasks:
        catalog.add(
            task.description,
            locations=[(f"tasks/{task.source}", 1)],
            context=CTX_COMMAND_DESCRIPTION,
        )
    return catalog


def _write(catalog: Catalog, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        write_po(
            handle, catalog, include_lineno=False, sort_output=True, width=100, ignore_obsolete=True
        )


def _read(path: Path, locale: str | None = None) -> Catalog:
    with path.open("rb") as handle:
        return read_po(handle, locale=locale)


def extract(tasks: Iterable[TaskDef]) -> int:
    template = build_template(tasks)
    _write(template, TEMPLATE)
    return len(template)


def _keys(catalog: Catalog) -> set[tuple[str, str | None]]:
    return {(str(m.id), m.context) for m in catalog if m.id}


def check(tasks: Iterable[TaskDef]) -> set[tuple[str, str | None]]:
    """Differences between the committed template and the sources (empty = up to date)."""
    fresh = _keys(build_template(tasks))
    committed = _keys(_read(TEMPLATE)) if TEMPLATE.is_file() else set()
    return fresh ^ committed


def locale_paths() -> list[Path]:
    return sorted(LOCALES_DIR.glob(f"*/LC_MESSAGES/{DOMAIN}.po"))


def init(locale: str) -> Path:
    path = LOCALES_DIR / locale / "LC_MESSAGES" / f"{DOMAIN}.po"
    if path.exists():
        raise FileExistsError(path)
    catalog = _read(TEMPLATE, locale)
    catalog.locale = locale  # sets the Plural-Forms header for the language
    catalog.revision_date = FIXED_DATE
    _write(catalog, path)
    return path


def update() -> list[Path]:
    template = _read(TEMPLATE)
    updated = []
    for path in locale_paths():
        locale = path.parent.parent.name
        catalog = _read(path, locale)
        catalog.update(template, no_fuzzy_matching=True)
        _write(catalog, path)
        updated.append(path)
    return updated


def compile_all() -> list[Path]:
    written = []
    for path in locale_paths():
        catalog = _read(path, path.parent.parent.name)
        target = path.with_suffix(".mo")
        with target.open("wb") as handle:
            write_mo(handle, catalog)
        written.append(target)
    return written
