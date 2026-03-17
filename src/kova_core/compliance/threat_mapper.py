"""Threat mapper — resolves findings to MITRE ATT&CK and OWASP Top 10.

Given a Finding with a CWE and category, produces a ThreatProfile
containing ATT&CK techniques, OWASP categories, attack scenarios,
and risk factors.
"""

from __future__ import annotations

import logging
from typing import Optional

from kova_core.compliance.threats import (
    ATTACK_TECHNIQUES,
    CATEGORY_THREAT_MAP,
    CWE_THREAT_MAP,
    OWASP_TOP_10,
    AttackTechnique,
    OwaspCategory,
    ThreatProfile,
)
from kova_core.models.finding import Finding

logger = logging.getLogger(__name__)


class ThreatMapper:
    """Maps security findings to threat intelligence data.

    Usage:
        mapper = ThreatMapper()
        profile = mapper.map_finding(finding)
        # profile.attack_techniques → [AttackTechnique(...)]
        # profile.owasp_categories → [OwaspCategory(...)]
        # profile.threat_description → "SQL injection allows..."
        # profile.attack_scenario → "An attacker submits..."
    """

    def map_finding(self, finding: Finding) -> ThreatProfile:
        """Map a single finding to its threat profile.

        Resolution: CWE-specific first, category fallback second.
        """
        # Skip false positives
        if finding.triage and finding.triage.is_false_positive:
            return ThreatProfile()

        cwe = finding.type.strip()
        mapping = CWE_THREAT_MAP.get(cwe)

        # Fallback to category
        if not mapping:
            mapping = CATEGORY_THREAT_MAP.get(finding.category.value)

        if not mapping:
            return ThreatProfile()

        # Resolve ATT&CK techniques
        techniques = []
        for tid in mapping.get("techniques", []):
            tech = ATTACK_TECHNIQUES.get(tid)
            if tech:
                techniques.append(tech)

        # Resolve OWASP categories
        owasp_cats = []
        for oid in mapping.get("owasp", []):
            cat = OWASP_TOP_10.get(oid)
            if cat:
                owasp_cats.append(cat)

        return ThreatProfile(
            attack_techniques=techniques,
            owasp_categories=owasp_cats,
            threat_description=mapping.get("threat", ""),
            attack_scenario=mapping.get("scenario", ""),
            risk_factors=mapping.get("risk_factors", []),
        )

    def map_findings(self, findings: list[Finding]) -> dict[str, ThreatProfile]:
        """Map multiple findings and return profiles keyed by finding ID."""
        return {
            f.id: self.map_finding(f)
            for f in findings
            if not (f.triage and f.triage.is_false_positive)
        }

    def get_attack_surface_summary(self, findings: list[Finding]) -> dict:
        """Generate an aggregate ATT&CK surface summary.

        Shows which tactics and techniques are covered by the findings,
        giving a picture of the overall attack surface.
        """
        all_techniques: dict[str, dict] = {}
        all_tactics: dict[str, int] = {}
        all_owasp: dict[str, int] = {}

        for finding in findings:
            if finding.triage and finding.triage.is_false_positive:
                continue
            profile = self.map_finding(finding)

            for tech in profile.attack_techniques:
                if tech.technique_id not in all_techniques:
                    all_techniques[tech.technique_id] = {
                        "name": tech.name,
                        "tactics": tech.tactic_names,
                        "finding_count": 0,
                        "url": tech.url,
                    }
                all_techniques[tech.technique_id]["finding_count"] += 1

                for tactic_id in tech.tactic_ids:
                    tactic_name = ATTACK_TECHNIQUES.get(tech.technique_id, tech).tactic_names[0] if tech.tactic_ids else tactic_id
                    from kova_core.compliance.threats import TACTIC_NAMES
                    tactic_name = TACTIC_NAMES.get(tactic_id, tactic_id)
                    all_tactics[tactic_name] = all_tactics.get(tactic_name, 0) + 1

            for owasp in profile.owasp_categories:
                key = f"{owasp.owasp_id}: {owasp.name}"
                all_owasp[key] = all_owasp.get(key, 0) + 1

        return {
            "mitre_attack": {
                "techniques_covered": len(all_techniques),
                "tactics_covered": len(all_tactics),
                "techniques": dict(sorted(all_techniques.items(), key=lambda x: x[1]["finding_count"], reverse=True)),
                "tactics": dict(sorted(all_tactics.items(), key=lambda x: x[1], reverse=True)),
            },
            "owasp_top_10": dict(sorted(all_owasp.items(), key=lambda x: x[1], reverse=True)),
        }
