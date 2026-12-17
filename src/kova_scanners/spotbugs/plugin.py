"""SpotBugs Java SAST scanner plugin.

Runs SpotBugs via Maven (`mvn spotbugs:check`) or Gradle (`./gradlew spotbugsMain`).
Falls back to parsing any pre-existing SpotBugs XML report found in the target.
"""

from __future__ import annotations

import logging
import os
import xml.etree.ElementTree as ET

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)

# SpotBugs priority: 1=High, 2=Medium, 3=Low, 4=Info
_PRIORITY_MAP = {
    "1": Severity.HIGH,
    "2": Severity.MEDIUM,
    "3": Severity.LOW,
    "4": Severity.INFO,
}

# Common SpotBugs security bug types → CWE
_BUGTYPE_CWE: dict[str, str] = {
    "SQL_NONCONSTANT_STRING_PASSED_TO_EXECUTE": "CWE-89",
    "SQL_PREPARED_STATEMENT_GENERATED_FROM_NONCONSTANT_STRING": "CWE-89",
    "XSS_REQUEST_PARAMETER_TO_SERVLET_WRITER": "CWE-79",
    "XSS_REQUEST_PARAMETER_TO_JSP_WRITER": "CWE-79",
    "HRS_REQUEST_PARAMETER_TO_HTTP_HEADER": "CWE-113",
    "PT_RELATIVE_PATH_TRAVERSAL": "CWE-22",
    "PT_ABSOLUTE_PATH_TRAVERSAL": "CWE-22",
    "HARD_CODE_PASSWORD": "CWE-259",
    "HARD_CODE_KEY": "CWE-321",
    "PREDICTABLE_RANDOM": "CWE-338",
    "WEAK_MESSAGE_DIGEST_MD5": "CWE-328",
    "WEAK_MESSAGE_DIGEST_SHA1": "CWE-328",
    "DES_USAGE": "CWE-327",
    "SSL_CONTEXT": "CWE-327",
    "CIPHER_INTEGRITY": "CWE-327",
    "OBJECT_DESERIALIZATION": "CWE-502",
    "LDAP_INJECTION": "CWE-90",
    "XPATH_INJECTION": "CWE-643",
    "XML_DECODER": "CWE-502",
    "INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE": "CWE-209",
    "COMMAND_INJECTION": "CWE-78",
    "TRUST_BOUNDARY_VIOLATION": "CWE-501",
}


class SpotBugsScanner(ScannerPlugin):
    def name(self) -> str:
        return "spotbugs"

    def supported_languages(self) -> list[str]:
        return ["java"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SAST]

    def install_check(self) -> InstallStatus:
        # SpotBugs runs via Maven or Gradle — check for either build tool
        import shutil
        if shutil.which("mvn") or shutil.which("gradle") or self._find_gradlew(None):
            return InstallStatus.INSTALLED
        return InstallStatus.NOT_INSTALLED

    def priority(self) -> int:
        return 30

    def _find_gradlew(self, target_path: str | None) -> str | None:
        import shutil
        if target_path:
            gw = os.path.join(target_path, "gradlew")
            if os.path.isfile(gw):
                return gw
        return shutil.which("gradlew")

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        if "java" not in languages:
            return ScanOutput()

        import shutil, tempfile

        path = target.path

        # Maven project
        if os.path.isfile(os.path.join(path, "pom.xml")) and shutil.which("mvn"):
            with tempfile.TemporaryDirectory() as tmpdir:
                cmd = [
                    "mvn", "spotbugs:check",
                    "-Dspotbugs.xmlOutput=true",
                    f"-Dspotbugs.outputDirectory={tmpdir}",
                    "-Dspotbugs.failOnError=false",
                    "-q",
                ]
                out = await self.run_command(cmd, cwd=path, timeout=config.timeout_seconds)
                xml_file = os.path.join(tmpdir, "spotbugsXml.xml")
                if os.path.exists(xml_file):
                    with open(xml_file) as f:
                        out.stdout = f.read()
                return out

        # Gradle project
        gradlew = self._find_gradlew(path)
        gradle_bin = gradlew or shutil.which("gradle")
        build_gradle = os.path.join(path, "build.gradle")
        build_kotlin = os.path.join(path, "build.gradle.kts")
        if gradle_bin and (os.path.isfile(build_gradle) or os.path.isfile(build_kotlin)):
            cmd = [gradle_bin, "spotbugsMain", "--continue", "-q"]
            out = await self.run_command(cmd, cwd=path, timeout=config.timeout_seconds)
            # Look for SpotBugs XML report in standard Gradle output dir
            report_path = os.path.join(path, "build", "reports", "spotbugs", "main.xml")
            if os.path.exists(report_path):
                with open(report_path) as f:
                    out.stdout = f.read()
            return out

        # Fallback: look for any existing SpotBugs XML report in the target tree
        for root, _, files in os.walk(path):
            for fname in files:
                if fname.endswith(".xml") and "spotbugs" in fname.lower():
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath) as f:
                            content = f.read()
                        if "<BugCollection" in content:
                            return ScanOutput(stdout=content)
                    except OSError:
                        continue

        return ScanOutput()

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        raw = output.stdout.strip()
        if "<BugCollection" not in raw:
            raise ValueError("Missing SpotBugs report")

        try:
            root = ET.fromstring(raw)
        except ET.ParseError as e:
            raise ValueError("Malformed SpotBugs report") from e

        # Build file-path map from <Project><SrcDir> entries
        src_dirs: list[str] = [sd.text or "" for sd in root.findall("Project/SrcDir")]

        findings = []
        for bug in root.findall("BugInstance"):
            bug_type = bug.get("type", "")
            priority = bug.get("priority", "2")
            category = bug.get("category", "")

            severity = _PRIORITY_MAP.get(priority, Severity.MEDIUM)
            cwe = _BUGTYPE_CWE.get(bug_type, "")

            short_msg = bug.findtext("ShortMessage") or bug_type
            long_msg = bug.findtext("LongMessage") or ""

            # Find source location
            src_line = bug.find("SourceLine")
            if src_line is None:
                src_line = bug.find(".//SourceLine")

            file_name = ""
            start_line = 0
            end_line = 0
            class_name = ""

            if src_line is not None:
                rel_path = src_line.get("sourcepath") or src_line.get("sourcefile") or ""
                start_line = int(src_line.get("start") or 0)
                end_line = int(src_line.get("end") or start_line)
                class_name = src_line.get("classname") or ""

                # Resolve relative path against known src dirs
                file_name = rel_path
                for src_dir in src_dirs:
                    candidate = os.path.join(src_dir, rel_path)
                    if os.path.exists(candidate):
                        file_name = candidate
                        break

            findings.append(Finding(
                source_scanner="spotbugs",
                source_rule=bug_type,
                title=short_msg,
                description=long_msg or short_msg,
                type=cwe,
                raw_severity=severity,
                category=ScanCategory.SAST,
                location=Location(
                    file=file_name,
                    start_line=start_line,
                    end_line=end_line,
                    class_name=class_name,
                    language="java",
                ),
                metadata={
                    "bug_type": bug_type,
                    "bug_category": category,
                    "priority": priority,
                },
            ))
        return findings
