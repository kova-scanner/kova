"""Pipeline orchestrator — coordinates the full scan lifecycle.

Detect languages → Select scanners → Run scans in parallel →
Normalize findings → Enrich via agents → Format output.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from typing import Optional

from kova_agents.base_agent import BaseAgent
from kova_agents.context_agent import ContextAgent
from kova_agents.fix_agent import FixAgent
from kova_agents.llm.router import LLMRouter
from kova_agents.policy_agent import PolicyAgent
from kova_agents.triage_agent import TriageAgent
from kova_core.config.loader import KovaConfig
from kova_core.language_detector import LanguageDetector
from kova_core.models.finding import (
    Finding,
    ScanConfig,
    ScanMetadata,
    ScanResult,
    ScanTarget,
)
from kova_core.plugin_loader import PluginLoader
from kova_formatters.base_formatter import OutputOptions

logger = logging.getLogger(__name__)


class Orchestrator:
    """Main pipeline controller."""

    def __init__(self, config: KovaConfig, *, external=False, ai=False, enrich=False, push=False, policy=None):
        self.organization_policy = policy
        if config.llm.offline_mode and any((external, ai, enrich, push)):
            raise ValueError("Offline mode only supports native scanning and local reports")
        self.external = external
        self.enrich = enrich
        self.push = push
        self.config = config
        self.plugin_loader = PluginLoader(builtins_only=not external)
        self.lang_detector = LanguageDetector(exclude_paths=config.exclude_paths)
        self.llm: Optional[LLMRouter] = None

        # Initialize LLM if any agent needs it
        if ai and (config.enable_triage_agent or config.enable_fix_agent):
            try:
                self.llm = LLMRouter(config.llm)
                logger.info(f"LLM initialized: {config.llm.provider}/{config.llm.model}")
            except Exception as e:
                logger.warning(f"LLM initialization failed, agents will use heuristics: {e}")

    async def run(self, target_path: str) -> ScanResult:
        """Execute the full scan pipeline.

        Args:
            target_path: Directory or file to scan

        Returns:
            ScanResult with all findings, metadata, and errors
        """
        from kova_core.native import scan_native

        start_time = time.time()
        native = scan_native(target_path, self.config.exclude_paths, require_artifacts=not self.external, policy=self.organization_policy)
        if not self.external:
            return native
        errors = native.errors.copy()
        warnings = native.warnings.copy()

        # ── Phase 1: Language Detection ──────────────────────────────────
        logger.info(f"Phase 1: Detecting languages in {target_path}")
        detection = self.lang_detector.detect(target_path)

        if not detection.languages and not detection.iac_frameworks:
            logger.warning("No supported languages detected")
            warnings.append("No supported languages detected in target path")

        logger.info(
            f"Detected: {detection.languages}, ecosystems: {detection.ecosystems}, "
            f"IaC: {detection.iac_frameworks}"
        )

        # ── Phase 2: Scanner Selection & Execution ───────────────────────
        logger.info("Phase 2: Running scanners")
        self.plugin_loader.discover()

        scan_target = ScanTarget(path=target_path, incremental=self.config.changed_only)
        scan_config = ScanConfig(
            severity_threshold=self.config.severity_threshold,
            categories=self.config.categories,
            exclude_paths=self.config.exclude_paths,
            timeout_seconds=self.config.timeout_seconds,
        )

        # Get scanners that support detected languages
        all_languages = detection.languages + detection.iac_frameworks
        matched_scanners = self.plugin_loader.get_scanners_for_languages(all_languages)

        # Also include language-agnostic scanners
        all_scanners = self.plugin_loader.get_scanners()
        for name, scanner in all_scanners.items():
            if "*" in scanner.supported_languages():
                matched_scanners[name] = scanner

        # Check scanner availability and filter
        available_scanners = {}
        for name, scanner in matched_scanners.items():
            # Check if scanner is disabled in config
            scanner_config = self.config.scanners.get(name)
            if scanner_config and not scanner_config.enabled:
                logger.info(f"Scanner '{name}' is disabled in config")
                continue

            status = scanner.install_check()
            if status.value == "installed":
                available_scanners[name] = scanner
            else:
                warnings.append(f"Scanner '{name}' not available: {status.value}")
                logger.info(f"Scanner '{name}' not available: {status.value}")

        if not available_scanners:
            logger.warning("No scanners available")
            errors.append(
                "No security scanners are installed. Install at least one: "
                "semgrep, trivy, bandit, gitleaks, osv-scanner, checkov"
            )
        logger.info(f"Running {len(available_scanners)} scanners: {list(available_scanners.keys())}")

        # Run scanners in parallel
        raw_findings = await self._run_scanners_parallel(
            available_scanners, scan_target, scan_config, all_languages, errors
        )

        logger.info(f"Total raw findings: {len(raw_findings)}")

        # ── Phase 3: Deduplication ───────────────────────────────────────
        logger.info("Phase 3: Deduplicating findings")
        unique_findings = self._deduplicate(raw_findings)
        logger.info(f"After dedup: {len(unique_findings)} unique findings")

        # ── Phase 4: Agent Pipeline ──────────────────────────────────────
        logger.info("Phase 4: Running agent pipeline")
        enriched = await self._run_agent_pipeline(unique_findings)

        # ── Phase 5: Compliance & Threat Mapping ─────────────────────────
        logger.info("Phase 5: Generating compliance & threat mapping")
        from kova_core.compliance.mapper import ComplianceMapper
        from kova_core.compliance.threat_mapper import ThreatMapper

        compliance_mapper = ComplianceMapper(
            enabled_frameworks=self.config.compliance_frameworks or None
        )
        compliance_summary = compliance_mapper.generate_summary(enriched)

        threat_mapper = ThreatMapper()
        attack_surface = threat_mapper.get_attack_surface_summary(enriched)

        # Annotate each finding with its threat profile
        for finding in enriched:
            if not (finding.triage and finding.triage.is_false_positive):
                profile = threat_mapper.map_finding(finding)
                finding.threat_profile = profile.to_dict()

        # ── Phase 6: Depth Analysis ──────────────────────────────────────
        logger.info("Phase 6: Running depth analysis")
        depth_analysis: dict[str, Any] = native.depth_analysis.copy()

        # 6a: EPSS scores for SCA findings
        try:
            from kova_core.analysis.epss import EPSSClient, extract_cves_from_findings
            cves = extract_cves_from_findings(enriched)
            if self.enrich and cves:
                epss_client = EPSSClient()
                epss_scores = await epss_client.get_scores(cves)
                epss_data = {cve: score.to_dict() for cve, score in epss_scores.items()}
                depth_analysis["epss_scores"] = epss_data
                # Annotate findings with EPSS data
                for finding in enriched:
                    if finding.dependency and finding.dependency.cves:
                        for cve in finding.dependency.cves:
                            if cve in epss_scores:
                                finding.metadata["epss"] = epss_scores[cve].to_dict()
                                break
                    elif finding.source_rule in epss_scores:
                        finding.metadata["epss"] = epss_scores[finding.source_rule].to_dict()
                logger.info(f"  EPSS: scored {len(epss_data)} CVEs")
        except Exception as e:
            logger.warning(f"  EPSS scoring failed: {e}")
            depth_analysis["epss_scores"] = {}

        # 6b: Call graph reachability analysis
        try:
            from kova_core.analysis.reachability import CallGraphAnalyzer
            cg = CallGraphAnalyzer(target_path, exclude_paths=self.config.exclude_paths)
            cg.build()
            depth_analysis["call_graph_stats"] = cg.get_stats()
            # Enrich findings with detailed reachability
            for finding in enriched:
                if not (finding.triage and finding.triage.is_false_positive):
                    result = cg.is_reachable(
                        finding.location.file,
                        finding.location.start_line,
                        finding.location.function,
                    )
                    finding.metadata["reachability"] = result.to_dict()
            logger.info(f"  Call graph: {cg.get_stats()['total_functions']} functions, {cg.get_stats()['entry_points']} entry points")
        except Exception as e:
            logger.warning(f"  Call graph analysis failed: {e}")
            depth_analysis["call_graph_stats"] = {}

        # 6c: Secret rotation playbooks
        try:
            from kova_core.analysis.secret_playbooks import detect_secret_type, generate_playbook
            playbooks: list[dict] = []
            for finding in enriched:
                if finding.category.value == "secrets" and finding.is_actionable():
                    secret_type = detect_secret_type(
                        finding.location.snippet,
                        finding.source_rule,
                        finding.title,
                    )
                    playbook = generate_playbook(
                        secret_type,
                        finding.location.file,
                        finding.location.start_line,
                    )
                    pb_dict = playbook.to_dict()
                    playbooks.append(pb_dict)
                    finding.metadata["rotation_playbook"] = pb_dict
            depth_analysis["rotation_playbooks"] = playbooks
            if playbooks:
                logger.info(f"  Playbooks: generated {len(playbooks)} rotation playbooks")
        except Exception as e:
            logger.warning(f"  Playbook generation failed: {e}")
            depth_analysis["rotation_playbooks"] = []

        # 6d: Vulnerability grouping (root cause analysis)
        try:
            from kova_core.analysis.grouping import VulnerabilityGrouper
            grouper = VulnerabilityGrouper()
            groups = grouper.group(enriched)
            grouping_summary = grouper.generate_summary(groups)
            depth_analysis["vulnerability_groups"] = grouping_summary
            if groups:
                logger.info(
                    f"  Grouping: {len(groups)} root causes covering "
                    f"{grouping_summary['total_grouped_findings']} findings "
                    f"({grouping_summary['reduction_percentage']:.0f}% remediation reduction)"
                )
        except Exception as e:
            logger.warning(f"  Vulnerability grouping failed: {e}")
            depth_analysis["vulnerability_groups"] = {}

        # ── Phase 7: Build Result ────────────────────────────────────────
        duration_ms = int((time.time() - start_time) * 1000)
        metadata = self._build_metadata(
            target_path, detection, list(available_scanners.keys()),
            detection.total_files, duration_ms,
        )
        enriched.extend(native.findings)
        metadata.scanners_used.append("native")
        metadata.execution_errors = errors.copy()
        metadata.total_findings = len(enriched)
        metadata.findings_by_severity = {}
        for f in enriched:
            sev = f.effective_severity.value
            metadata.findings_by_severity[sev] = metadata.findings_by_severity.get(sev, 0) + 1

        result = ScanResult(
            findings=enriched,
            metadata=metadata,
            errors=errors,
            warnings=warnings,
            compliance_summary={**compliance_summary.to_dict(), **native.compliance_summary},
            attack_surface=attack_surface,
            depth_analysis=depth_analysis,
        )

        logger.info(
            f"Scan complete: {len(enriched)} findings, "
            f"{len([f for f in enriched if f.is_actionable()])} actionable, "
            f"{duration_ms}ms"
        )
        return result

    async def _run_scanners_parallel(
        self,
        scanners: dict,
        target: ScanTarget,
        config: ScanConfig,
        languages: list[str],
        errors: list[str],
    ) -> list[Finding]:
        """Run all scanners concurrently and collect findings."""

        async def run_one(name: str, scanner) -> list[Finding]:
            output = None
            try:
                logger.info(f"  Running scanner: {name}")
                output = await scanner.scan(target, config, languages)
                findings_exit = name in {"checkov", "osv", "osv-scanner", "gosec"}
                if output.return_code != 0 and not (findings_exit and output.return_code == 1):
                    raise ValueError(f"exit status {output.return_code}")
                if not output.stdout.strip() and name != "trufflehog":
                    raise ValueError("Missing scanner report")
                findings = scanner.parse_output(output)
                if output.return_code == 1 and not findings:
                    raise ValueError("Nonzero exit without findings")
                logger.info(f"  {name}: {len(findings)} findings")
                return findings
            except Exception as e:
                msg = f"Scanner '{name}' failed ({type(e).__name__}, exit {getattr(output, 'return_code', 'unknown')})"
                logger.error(msg)
                errors.append(msg)
                return []

        tasks = [run_one(name, scanner) for name, scanner in scanners.items()]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_findings: list[Finding] = []
        for result in results:
            if isinstance(result, list):
                all_findings.extend(result)
            elif isinstance(result, Exception):
                errors.append(str(result))

        return all_findings

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        """Remove duplicate findings across scanners.

        Uses a composite key of file + line range + vulnerability type
        to identify duplicates. Keeps the finding with the most detail.
        """
        seen: dict[str, Finding] = {}
        for finding in findings:
            # Build dedup key from location and type
            key_parts = [
                finding.location.file,
                finding.source_rule,
                str(finding.metadata.get("resource", "")),
                str(finding.location.start_line),
                finding.type or finding.title[:50],
            ]
            key = hashlib.md5(":".join(key_parts).encode()).hexdigest()[:12]

            if key not in seen:
                seen[key] = finding
            else:
                # Keep the one with more detail
                existing = seen[key]
                if len(finding.description) > len(existing.description):
                    seen[key] = finding
                elif finding.raw_severity.numeric() > existing.raw_severity.numeric():
                    seen[key] = finding

        return list(seen.values())

    async def _run_agent_pipeline(self, findings: list[Finding]) -> list[Finding]:
        """Run the enrichment agent pipeline in order."""
        agents: list[BaseAgent] = []

        if self.config.enable_context_agent:
            agents.append(ContextAgent(self.config, self.llm))

        if self.config.enable_triage_agent:
            agents.append(TriageAgent(self.config, self.llm))

        if self.config.enable_fix_agent:
            agents.append(FixAgent(self.config, self.llm))

        if self.config.enable_policy_agent:
            agents.append(PolicyAgent(self.config, self.llm))

        result = findings
        for agent in agents:
            if isinstance(agent, (TriageAgent, FixAgent)):
                # Never submit secret findings to a model or suppress them by path.
                eligible = [f for f in result if f.category.value != "secrets"]
                await agent.run(eligible)
                if isinstance(agent, TriageAgent):
                    for finding in eligible:
                        if finding.triage:
                            # Keep suggested suppression and severity advisory.
                            finding.metadata["triage_suggestion"] = finding.triage.model_dump(mode="json")
                            finding.triage.is_false_positive = False
                            finding.triage.adjusted_severity = finding.raw_severity
            else:
                result = await agent.run(result)

        return result

    def format_output(
        self,
        result: ScanResult,
        format_names: list[str],
        options: OutputOptions | None = None,
    ) -> dict[str, str]:
        """Format scan results into requested output formats.

        Args:
            result: Complete scan result
            format_names: List of format names (e.g., ["table", "sarif", "json"])
            options: Output rendering options

        Returns:
            Dict mapping format name to rendered output string
        """
        if options is None:
            options = OutputOptions()

        # Pass compliance summary and attack surface to formatters
        options.push_defectdojo = self.push
        options.compliance_summary = result.compliance_summary
        options.attack_surface = result.attack_surface
        options.depth_analysis = result.depth_analysis

        outputs: dict[str, str] = {}
        result.metadata.execution_errors = result.errors
        for fmt_name in format_names:
            formatter = self.plugin_loader.get_formatter(fmt_name)
            if not formatter:
                result.errors.append(f"Unknown output format: {fmt_name}")
                continue
            try:
                output = formatter.render(result.findings, result.metadata, options)
                if isinstance(output, bytes):
                    output = output.decode("utf-8")
                outputs[fmt_name] = output
            except Exception as e:
                logger.error(f"Formatter '{fmt_name}' failed: {e}")
                result.errors.append(f"Error rendering {fmt_name}")

        return outputs

    def _build_metadata(
        self,
        target_path: str,
        detection,
        scanners_used: list[str],
        total_files: int,
        duration_ms: int,
    ) -> ScanMetadata:
        return ScanMetadata(
            target_path=target_path,
            languages_detected=detection.languages,
            scanners_used=scanners_used,
            total_files_scanned=total_files,
            duration_ms=duration_ms,
        )
