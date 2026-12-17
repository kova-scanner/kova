"""Base scanner plugin interface.

All scanner plugins must inherit from ScannerPlugin and implement
the abstract methods. This ensures a consistent contract across
all scanner integrations.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any

from kova_core.models.finding import Finding, ScanCategory, ScanConfig, ScanTarget

logger = logging.getLogger(__name__)


class InstallStatus(Enum):
    INSTALLED = "installed"
    NOT_INSTALLED = "not_installed"
    WRONG_VERSION = "wrong_version"
    ERROR = "error"


@dataclass
class ScanOutput:
    """Raw output from a scanner execution."""

    stdout: str = ""
    stderr: str = ""
    return_code: int = 0
    duration_ms: int = 0


class ScannerPlugin(ABC):
    """Abstract base class for scanner plugins.

    Implement this to add support for a new security scanner.
    The plugin system auto-discovers implementations via entry_points.
    """

    @abstractmethod
    def name(self) -> str:
        """Unique plugin identifier, e.g. 'semgrep', 'trivy'."""
        ...

    @abstractmethod
    def supported_languages(self) -> list[str]:
        """Language codes this scanner covers.

        Return ['*'] for language-agnostic scanners (e.g., secret detectors).
        Examples: ['python', 'javascript', 'go']
        """
        ...

    @abstractmethod
    def supported_categories(self) -> list[ScanCategory]:
        """What types of issues this scanner detects.

        Returns list of: SAST, SCA, SECRETS, IAC, CUSTOM
        """
        ...

    @abstractmethod
    async def scan(
        self,
        target: ScanTarget,
        config: ScanConfig,
        languages: list[str],
    ) -> ScanOutput:
        """Execute the scan.

        Args:
            target: What to scan (paths, changed files)
            config: Scan configuration (thresholds, excludes)
            languages: Detected languages to scan for

        Returns:
            Raw scanner output
        """
        ...

    @abstractmethod
    def parse_output(self, output: ScanOutput) -> list[Finding]:
        """Parse raw scanner output into unified Finding objects.

        Args:
            output: Raw output from scan()

        Returns:
            List of normalized Finding objects
        """
        ...

    def install_check(self) -> InstallStatus:
        """Verify the scanner binary/dependencies are available.

        Override this if your scanner requires external tools.
        """
        return InstallStatus.INSTALLED

    def priority(self) -> int:
        """Execution priority. Lower numbers run first. Default 100."""
        return 100

    def supports_incremental(self) -> bool:
        """Whether this scanner can scan only changed files."""
        return False

    def get_version(self) -> str | None:
        """Get the installed scanner version."""
        return None

    async def run_command(
        self,
        cmd: list[str],
        cwd: str | None = None,
        timeout: int = 120,
        env: dict[str, str] | None = None,
    ) -> ScanOutput:
        """Helper to run an external scanner command.

        Args:
            cmd: Command and arguments
            cwd: Working directory
            timeout: Timeout in seconds
            env: Additional environment variables

        Returns:
            ScanOutput with stdout, stderr, return code, and duration
        """
        import time

        full_env = os.environ.copy()
        if env:
            full_env.update(env)

        # Resolve the binary to its full path so it works inside a venv
        # even when the venv is not activated (PATH doesn't include venv/bin).
        resolved = self.resolve_binary(cmd[0])
        if resolved:
            cmd = [resolved, *cmd[1:]]

        start = time.time()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd,
                env=full_env,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
            duration_ms = int((time.time() - start) * 1000)

            return ScanOutput(
                stdout=stdout_bytes.decode("utf-8", errors="replace"),
                stderr=stderr_bytes.decode("utf-8", errors="replace"),
                return_code=proc.returncode or 0,
                duration_ms=duration_ms,
            )
        except asyncio.TimeoutError:
            if proc.returncode is None:
                proc.kill()
                await proc.communicate()
            duration_ms = int((time.time() - start) * 1000)
            logger.error(f"Scanner '{self.name()}' timed out after {timeout}s")
            return ScanOutput(
                stderr=f"Scanner timed out after {timeout} seconds",
                return_code=-1,
                duration_ms=duration_ms,
            )
        except FileNotFoundError:
            logger.error(f"Scanner binary not found: {cmd[0]}")
            return ScanOutput(
                stderr=f"Scanner binary not found: {cmd[0]}",
                return_code=-1,
                duration_ms=0,
            )
        except Exception as e:
            duration_ms = int((time.time() - start) * 1000)
            logger.error(f"Scanner '{self.name()}' failed: {e}")
            return ScanOutput(
                stderr=str(e),
                return_code=-1,
                duration_ms=duration_ms,
            )

    def resolve_binary(self, binary_name: str) -> str | None:
        """Resolve the full path for a binary, checking PATH and the active venv."""
        # Standard PATH lookup
        path = shutil.which(binary_name)
        if path:
            return path
        # Also check the directory of the running Python interpreter (venv bin/)
        venv_bin = os.path.dirname(sys.executable)
        candidate = os.path.join(venv_bin, binary_name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        return None

    def check_binary(self, binary_name: str) -> InstallStatus:
        """Check if an external binary is available on PATH or in the active venv."""
        if self.resolve_binary(binary_name):
            return InstallStatus.INSTALLED
        return InstallStatus.NOT_INSTALLED
