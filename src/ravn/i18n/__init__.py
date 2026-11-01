"""Translations through gettext catalogs (Babel). See docs/architecture.md §11.

Mark strings in code with ``N_()`` (a no-op marker) when they are translated later, and
translate at render time with a `Translator`. Only `en` has content; other catalogs fall
back to English for every string they do not translate.
"""

from __future__ import annotations

import functools
from io import BytesIO
from pathlib import Path

from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po
from babel.support import NullTranslations, Translations

LOCALES_DIR = Path(__file__).parent / "locales"
SOURCE_LOCALE = "en"
DOMAIN = "messages"

# Discord (and other clients) use codes that differ from Ravn's catalog names.
_LOCALE_ALIASES = {"no": "nb"}

# Message contexts for Discord command strings (docs/architecture.md §11).
CTX_COMMAND_NAME = "discord:command-name"
CTX_COMMAND_DESCRIPTION = "discord:command-description"
CTX_OPTION_DESCRIPTION = "discord:option-description"


def N_(message: str) -> str:
    """Mark a string for extraction; it is translated later, at render time."""
    return message


def NP_(context: str, message: str) -> str:
    """Mark a string with a message context for extraction (no-op).

    Babel only extracts literals: write the context as a string, not as a constant.
    """
    return message


@functools.cache
def available_locales() -> tuple[str, ...]:
    """Locales that have a catalog on disk, plus the source locale."""
    found = {path.parent.parent.name for path in LOCALES_DIR.glob(f"*/LC_MESSAGES/{DOMAIN}.po")}
    return tuple(sorted(found | {SOURCE_LOCALE}))


def normalise_locale(code: str | None) -> str | None:
    """Map a client locale (``nb``, ``no``, ``es-419``, ``en_GB``) to an available locale."""
    if not code:
        return None
    primary = code.replace("_", "-").lower().split("-")[0]
    primary = _LOCALE_ALIASES.get(primary, primary)
    return primary if primary in available_locales() else None


def resolve_locale(user_choice: str | None, client_locale: str | None, default: str) -> str:
    """Locale precedence: user choice > client locale > configured default > en (FR-I18N-03)."""
    for candidate in (user_choice, client_locale, default):
        locale = normalise_locale(candidate)
        if locale:
            return locale
    return SOURCE_LOCALE


@functools.cache
def _translations(locale: str) -> NullTranslations:
    if locale == SOURCE_LOCALE:
        return NullTranslations()
    po_path = LOCALES_DIR / locale / "LC_MESSAGES" / f"{DOMAIN}.po"
    if not po_path.is_file():
        return NullTranslations()
    with po_path.open("rb") as handle:
        catalog = read_po(handle, locale=locale)
    buffer = BytesIO()
    write_mo(buffer, catalog)  # untranslated entries are left out → English fallback
    buffer.seek(0)
    return Translations(fp=buffer, domain=DOMAIN)


class Translator:
    """Translate Ravn's own texts into one locale. Never use it on data from sources."""

    def __init__(self, locale: str) -> None:
        self.locale = normalise_locale(locale) or SOURCE_LOCALE
        self._translations = _translations(self.locale)

    def gettext(self, message: str, /, **params: object) -> str:
        text = str(self._translations.gettext(message)) if message else message
        return text.format(**params) if params else text

    def ngettext(self, singular: str, plural: str, n: int, /, **params: object) -> str:
        text = str(self._translations.ngettext(singular, plural, n))
        return text.format(n=n, **params)

    def pgettext(self, context: str, message: str, /, **params: object) -> str:
        text = str(self._translations.pgettext(context, message))
        return text.format(**params) if params else text


@functools.cache
def get_translator(locale: str) -> Translator:
    return Translator(locale)
