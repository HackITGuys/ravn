"""Localises Discord command names and descriptions from Ravn's catalogs (FR-I18N-05)."""

from __future__ import annotations

import re

import discord
from discord import app_commands
from discord.app_commands import TranslationContextLocation as Location

from ravn.i18n import (
    CTX_COMMAND_DESCRIPTION,
    CTX_COMMAND_NAME,
    CTX_OPTION_DESCRIPTION,
    SOURCE_LOCALE,
    get_translator,
    normalise_locale,
)

_CONTEXTS = {
    Location.command_name: CTX_COMMAND_NAME,
    Location.group_name: CTX_COMMAND_NAME,
    Location.command_description: CTX_COMMAND_DESCRIPTION,
    Location.group_description: CTX_COMMAND_DESCRIPTION,
    Location.parameter_description: CTX_OPTION_DESCRIPTION,
}
_SLASH_NAME = re.compile(r"^[-_\w]{1,32}$")


class RavnTranslator(app_commands.Translator):
    async def translate(
        self,
        string: app_commands.locale_str,
        locale: discord.Locale,
        context: app_commands.TranslationContextTypes,
    ) -> str | None:
        code = normalise_locale(locale.value)
        message_context = _CONTEXTS.get(context.location)
        if code is None or code == SOURCE_LOCALE or message_context is None:
            return None  # Discord falls back to the English text
        text = get_translator(code).pgettext(message_context, string.message)
        if text == string.message:
            return None
        if message_context == CTX_COMMAND_NAME:
            is_menu = isinstance(context.data, app_commands.ContextMenu)
            valid = 1 <= len(text) <= 32 if is_menu else bool(_SLASH_NAME.match(text))
            if not valid or (not is_menu and text != text.lower()):
                return None
        if message_context != CTX_COMMAND_NAME and len(text) > 100:
            return None
        return text
