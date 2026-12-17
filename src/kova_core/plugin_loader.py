"""Plugin discovery and loading system.

Auto-discovers scanner and output format plugins via Python entry_points.
Third-party plugins are discovered automatically when installed via pip.
"""

from __future__ import annotations

import importlib.metadata
import logging
from typing import Any

logger = logging.getLogger(__name__)


class PluginLoader:
    """Discovers and loads scanner and formatter plugins."""

    SCANNER_GROUP = "kova.scanners"
    FORMATTER_GROUP = "kova.formatters"

    def __init__(self, *, builtins_only=False) -> None:
        self.builtins_only = builtins_only
        self._scanners: dict[str, Any] = {}
        self._formatters: dict[str, Any] = {}
        self._loaded = False

    def discover(self) -> None:
        """Discover all installed plugins via entry_points."""
        if self._loaded:
            return

        if self.builtins_only:
            # Do not import third-party entry points during a local scan.
            dist = importlib.metadata.distribution("kova-security")
            for ep in dist.entry_points:
                if ep.group == self.FORMATTER_GROUP:
                    self._formatters[ep.name] = ep.load()()
            self._loaded = True
            return

        # Load scanner plugins (Python 3.12+ compatible)
        try:
            scanner_eps = importlib.metadata.entry_points(group=self.SCANNER_GROUP)
        except TypeError:
            # Fallback for older Python
            all_eps = importlib.metadata.entry_points()
            scanner_eps = all_eps.get(self.SCANNER_GROUP, [])  # type: ignore

        for ep in scanner_eps:
            try:
                plugin_class = ep.load()
                plugin = plugin_class()
                self._scanners[ep.name] = plugin
                logger.debug(f"Loaded scanner plugin: {ep.name}")
            except Exception as e:
                logger.warning(f"Failed to load scanner plugin '{ep.name}': {e}")

        # Load formatter plugins
        try:
            formatter_eps = importlib.metadata.entry_points(group=self.FORMATTER_GROUP)
        except TypeError:
            all_eps = importlib.metadata.entry_points()
            formatter_eps = all_eps.get(self.FORMATTER_GROUP, [])  # type: ignore

        for ep in formatter_eps:
            try:
                plugin_class = ep.load()
                plugin = plugin_class()
                self._formatters[ep.name] = plugin
                logger.debug(f"Loaded formatter plugin: {ep.name}")
            except Exception as e:
                logger.warning(f"Failed to load formatter plugin '{ep.name}': {e}")

        self._loaded = True
        logger.info(
            f"Discovered {len(self._scanners)} scanners, {len(self._formatters)} formatters"
        )

    def get_scanners(self) -> dict[str, Any]:
        """Get all discovered scanner plugins."""
        self.discover()
        return self._scanners.copy()

    def get_scanner(self, name: str) -> Any | None:
        """Get a specific scanner by name."""
        self.discover()
        return self._scanners.get(name)

    def get_formatters(self) -> dict[str, Any]:
        """Get all discovered formatter plugins."""
        self.discover()
        return self._formatters.copy()

    def get_formatter(self, name: str) -> Any | None:
        """Get a specific formatter by name."""
        self.discover()
        return self._formatters.get(name)

    def get_scanners_for_languages(self, languages: list[str]) -> dict[str, Any]:
        """Get scanners that support any of the given languages."""
        self.discover()
        matched: dict[str, Any] = {}
        for name, scanner in self._scanners.items():
            try:
                supported = scanner.supported_languages()
                if "*" in supported or any(lang in supported for lang in languages):
                    matched[name] = scanner
            except Exception as e:
                logger.warning(f"Error checking scanner '{name}' language support: {e}")
        return matched

    def list_available(self) -> dict[str, list[str]]:
        """List all available plugins."""
        self.discover()
        return {
            "scanners": list(self._scanners.keys()),
            "formatters": list(self._formatters.keys()),
        }
