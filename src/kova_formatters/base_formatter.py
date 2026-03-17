"""Base output formatter interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from kova_core.models.finding import Finding, ScanMetadata


class OutputOptions:
    """Configuration for output rendering."""

    def __init__(
        self,
        verbose: bool = False,
        no_color: bool = False,
        columns: list[str] | None = None,
        include_false_positives: bool = False,
        compliance_summary: dict[str, Any] | None = None,
    ):
        self.verbose = verbose
        self.no_color = no_color
        self.columns = columns
        self.include_false_positives = include_false_positives
        self.compliance_summary = compliance_summary or {}
        self.attack_surface: dict[str, Any] = {}
        self.depth_analysis: dict[str, Any] = {}


class OutputPlugin(ABC):
    """Abstract base class for output format plugins."""

    @abstractmethod
    def format_name(self) -> str:
        """CLI flag name, e.g. 'sarif', 'json', 'table'."""
        ...

    @abstractmethod
    def file_extension(self) -> str | None:
        """Output file extension, or None for stdout-only."""
        ...

    @abstractmethod
    def render(
        self,
        findings: list[Finding],
        metadata: ScanMetadata,
        options: OutputOptions,
    ) -> str | bytes:
        """Produce formatted output."""
        ...

    def supports_streaming(self) -> bool:
        return False
