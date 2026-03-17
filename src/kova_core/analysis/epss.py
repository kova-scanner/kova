"""EPSS (Exploit Prediction Scoring System) integration.

Fetches exploit probability scores from the FIRST.org EPSS API
for CVEs found in SCA findings. EPSS predicts the probability
that a vulnerability will be exploited in the wild within the
next 30 days — far more actionable than raw CVSS scores.

Data source: https://api.first.org/data/v1/epss
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)


@dataclass
class EPSSScore:
    """EPSS score for a single CVE."""

    cve: str
    epss: float            # Probability of exploitation (0.0–1.0)
    percentile: float      # Percentile rank among all CVEs (0.0–1.0)
    date: str = ""         # Score date

    @property
    def risk_label(self) -> str:
        """Human-readable risk label based on EPSS score."""
        if self.epss >= 0.7:
            return "CRITICAL — Active exploitation highly likely"
        elif self.epss >= 0.4:
            return "HIGH — Significant exploitation probability"
        elif self.epss >= 0.1:
            return "ELEVATED — Notable exploitation risk"
        elif self.epss >= 0.01:
            return "MODERATE — Some exploitation activity possible"
        else:
            return "LOW — Exploitation unlikely in near term"

    @property
    def priority_boost(self) -> int:
        """Severity adjustment based on EPSS (0 = no change, 1-2 = increase)."""
        if self.epss >= 0.5:
            return 2
        elif self.epss >= 0.1:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve": self.cve,
            "epss_score": round(self.epss, 5),
            "percentile": round(self.percentile, 4),
            "risk_label": self.risk_label,
            "probability_30d": f"{self.epss * 100:.2f}%",
            "date": self.date,
        }


class EPSSClient:
    """Client for the FIRST.org EPSS API.

    Supports batch lookups to minimize API calls.
    Includes an in-memory cache with configurable TTL.

    Usage:
        client = EPSSClient()
        scores = await client.get_scores(["CVE-2021-44228", "CVE-2023-12345"])
        for cve, score in scores.items():
            print(f"{cve}: {score.epss:.1%} probability, {score.risk_label}")
    """

    API_BASE = "https://api.first.org/data/v1/epss"

    def __init__(self, cache_ttl_hours: int = 24):
        self._cache: dict[str, tuple[float, EPSSScore]] = {}
        self._cache_ttl = cache_ttl_hours * 3600

    async def get_scores(self, cves: list[str]) -> dict[str, EPSSScore]:
        """Fetch EPSS scores for a list of CVEs.

        Checks cache first, then batches remaining CVEs into API calls.
        """
        results: dict[str, EPSSScore] = {}
        uncached: list[str] = []

        # Check cache
        for cve in cves:
            cached = self._get_cached(cve)
            if cached:
                results[cve] = cached
            else:
                uncached.append(cve)

        if not uncached:
            return results

        # Fetch from API in batches of 30
        batch_size = 30
        for i in range(0, len(uncached), batch_size):
            batch = uncached[i:i + batch_size]
            try:
                batch_results = await self._fetch_batch(batch)
                for cve, score in batch_results.items():
                    results[cve] = score
                    self._set_cached(cve, score)
            except Exception as e:
                logger.warning(f"EPSS API fetch failed for batch: {e}")
                # Generate offline estimates for failed lookups
                for cve in batch:
                    if cve not in results:
                        results[cve] = self._offline_estimate(cve)

        return results

    async def get_score(self, cve: str) -> EPSSScore | None:
        """Fetch EPSS score for a single CVE."""
        scores = await self.get_scores([cve])
        return scores.get(cve)

    async def _fetch_batch(self, cves: list[str]) -> dict[str, EPSSScore]:
        """Fetch a batch of CVE scores from the EPSS API."""
        import httpx

        cve_param = ",".join(cves)
        url = f"{self.API_BASE}?cve={cve_param}"

        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            data = response.json()

        results: dict[str, EPSSScore] = {}
        for entry in data.get("data", []):
            cve = entry.get("cve", "")
            if cve:
                results[cve] = EPSSScore(
                    cve=cve,
                    epss=float(entry.get("epss", 0)),
                    percentile=float(entry.get("percentile", 0)),
                    date=entry.get("date", ""),
                )

        return results

    def _offline_estimate(self, cve: str) -> EPSSScore:
        """Generate a conservative offline EPSS estimate.

        Used when the API is unavailable. Assigns a default moderate
        score so findings aren't ignored, with clear labeling.
        """
        # Check CVE year — older CVEs with no patch are higher risk
        try:
            year = int(cve.split("-")[1])
            current_year = 2025
            age = current_year - year
            if age <= 1:
                epss = 0.05  # Recent — moderate default
            elif age <= 3:
                epss = 0.03
            else:
                epss = 0.01  # Old — likely already patched widely
        except (IndexError, ValueError):
            epss = 0.03

        return EPSSScore(
            cve=cve,
            epss=epss,
            percentile=0.5,
            date="offline-estimate",
        )

    def _get_cached(self, cve: str) -> EPSSScore | None:
        if cve in self._cache:
            ts, score = self._cache[cve]
            if time.time() - ts < self._cache_ttl:
                return score
            del self._cache[cve]
        return None

    def _set_cached(self, cve: str, score: EPSSScore) -> None:
        self._cache[cve] = (time.time(), score)

    def clear_cache(self) -> None:
        self._cache.clear()


def extract_cves_from_findings(findings: list) -> list[str]:
    """Extract unique CVE IDs from SCA findings."""
    cves: set[str] = set()
    for f in findings:
        if f.dependency and f.dependency.cves:
            for cve in f.dependency.cves:
                if cve.startswith("CVE-"):
                    cves.add(cve)
        if f.source_rule and f.source_rule.startswith("CVE-"):
            cves.add(f.source_rule)
    return sorted(cves)
