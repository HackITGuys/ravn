"""Ravn: HackITGuys' threat-intelligence enrichment bot."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("ravn")
except PackageNotFoundError:  # running from a source tree without installation
    __version__ = "0.0.0"

USER_AGENT = f"Ravn/{__version__} (+https://github.com/HackITGuys/ravn)"
