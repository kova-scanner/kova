"""Policy Agent — enforces organizational security policies.

Pure rule engine (no LLM). Routes findings to actions:
block, auto_fix, warn, or ignore based on configured thresholds.
Also maps findings to compliance framework violations
(PCI-DSS, SOC 2, NIST 800-53, CIS, HIPAA, ISO 27001).
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from kova_agents.base_agent import BaseAgent
from kova_core.compliance.mapper import ComplianceMapper
from kova_core.models.finding import Finding, PolicyAction, PolicyEnrichment, Severity

logger = logging.getLogger(__name__)


class PolicyAgent(BaseAgent):
    def name(self) -> str:
        return "policy"

    async def process(self, findings: list[Finding]) -> list[Finding]:
        policy = self.config.policy
        compliance_mapper = ComplianceMapper(
            enabled_frameworks=self.config.compliance_frameworks or None
        )

        for finding in findings:
            if finding.triage and finding.triage.is_false_positive:
                finding.policy = PolicyEnrichment(action=PolicyAction.IGNORE, rule_matched="false_positive")
                continue

            severity = finding.effective_severity
            action = PolicyAction.WARN
            rule = "default"

            if severity == Severity.CRITICAL and policy.block_on_critical:
                action = PolicyAction.BLOCK
                rule = "block_on_critical"
            elif severity == Severity.HIGH and policy.block_on_high:
                action = PolicyAction.BLOCK
                rule = "block_on_high"
            elif severity >= policy.severity_threshold:
                if (policy.auto_fix_enabled and finding.fix and finding.fix.available
                        and finding.fix.auto_applicable and severity <= policy.auto_fix_max_severity):
                    action = PolicyAction.AUTO_FIX
                    rule = "auto_fix"
                else:
                    action = PolicyAction.WARN
                    rule = "above_threshold"
            else:
                action = PolicyAction.IGNORE
                rule = "below_threshold"

            sla_days = policy.sla_days.get(severity.value, 90)
            sla_deadline = datetime.now(UTC) + timedelta(days=sla_days)

            # Map to compliance violations
            compliance_refs = compliance_mapper.get_finding_compliance_strings(finding)

            finding.policy = PolicyEnrichment(
                action=action,
                rule_matched=rule,
                sla_deadline=sla_deadline,
                compliance=compliance_refs,
            )
        return findings
