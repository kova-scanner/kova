"""Compliance framework definitions.

Maps CWEs, scan categories, and vulnerability types to controls
across PCI-DSS 4.0, SOC 2, NIST 800-53, CIS Controls v8,
HIPAA, ISO 27001:2022, and OWASP ASVS 4.0.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Framework(str, Enum):
    PCI_DSS_4 = "PCI-DSS-4.0"
    SOC2 = "SOC-2"
    NIST_800_53 = "NIST-800-53"
    CIS_V8 = "CIS-v8"
    HIPAA = "HIPAA"
    ISO_27001 = "ISO-27001:2022"
    OWASP_ASVS = "OWASP-ASVS-4.0"


@dataclass
class ComplianceControl:
    """A single control within a compliance framework."""

    framework: Framework
    control_id: str
    title: str
    description: str = ""
    section: str = ""        # Parent section/domain
    severity_weight: float = 1.0  # How critical this control is (0.0–1.0)


@dataclass
class ComplianceViolation:
    """A mapping from a finding to a specific compliance control."""

    control: ComplianceControl
    relevance: str = ""     # Why this finding violates this control
    confidence: float = 1.0  # How confident we are in this mapping (0.0–1.0)


# ─── Framework Control Definitions ───────────────────────────────────────────

PCI_DSS_CONTROLS: dict[str, ComplianceControl] = {
    "6.2.1": ComplianceControl(
        Framework.PCI_DSS_4, "6.2.1",
        "Bespoke and custom software are developed securely",
        "Software development processes and techniques prevent or mitigate common attacks.",
        section="Requirement 6: Develop and Maintain Secure Systems",
        severity_weight=0.9,
    ),
    "6.2.2": ComplianceControl(
        Framework.PCI_DSS_4, "6.2.2",
        "Software development personnel are trained in secure coding",
        section="Requirement 6: Develop and Maintain Secure Systems",
    ),
    "6.2.4": ComplianceControl(
        Framework.PCI_DSS_4, "6.2.4",
        "Software engineering techniques prevent common vulnerabilities",
        "Injection flaws, buffer overflows, insecure crypto, and insecure communications are addressed.",
        section="Requirement 6: Develop and Maintain Secure Systems",
        severity_weight=1.0,
    ),
    "6.3.1": ComplianceControl(
        Framework.PCI_DSS_4, "6.3.1",
        "Security vulnerabilities are identified and managed",
        "A process exists to identify security vulnerabilities using reputable outside sources.",
        section="Requirement 6: Develop and Maintain Secure Systems",
        severity_weight=0.9,
    ),
    "6.3.2": ComplianceControl(
        Framework.PCI_DSS_4, "6.3.2",
        "Inventory of third-party software components maintained",
        section="Requirement 6: Develop and Maintain Secure Systems",
        severity_weight=0.8,
    ),
    "6.3.3": ComplianceControl(
        Framework.PCI_DSS_4, "6.3.3",
        "Security patches installed in timely manner",
        "Critical and high patches within one month of release.",
        section="Requirement 6: Develop and Maintain Secure Systems",
        severity_weight=1.0,
    ),
    "6.5.1": ComplianceControl(
        Framework.PCI_DSS_4, "6.5.1",
        "Changes are managed with change control procedures",
        section="Requirement 6: Develop and Maintain Secure Systems",
    ),
    "6.5.4": ComplianceControl(
        Framework.PCI_DSS_4, "6.5.4",
        "Roles and responsibilities for change control are documented",
        section="Requirement 6: Develop and Maintain Secure Systems",
    ),
    "2.2.7": ComplianceControl(
        Framework.PCI_DSS_4, "2.2.7",
        "All non-console administrative access is encrypted with strong cryptography",
        section="Requirement 2: Apply Secure Configurations",
        severity_weight=0.9,
    ),
    "3.5.1": ComplianceControl(
        Framework.PCI_DSS_4, "3.5.1",
        "PAN is secured with strong cryptography wherever stored",
        section="Requirement 3: Protect Stored Account Data",
        severity_weight=1.0,
    ),
    "4.2.1": ComplianceControl(
        Framework.PCI_DSS_4, "4.2.1",
        "Strong cryptography protects PAN during transmission over open networks",
        section="Requirement 4: Protect Cardholder Data in Transit",
        severity_weight=1.0,
    ),
    "8.3.6": ComplianceControl(
        Framework.PCI_DSS_4, "8.3.6",
        "Passwords meet minimum complexity requirements",
        section="Requirement 8: Identify Users and Authenticate Access",
        severity_weight=0.7,
    ),
    "8.6.2": ComplianceControl(
        Framework.PCI_DSS_4, "8.6.2",
        "Passwords/passphrases for application and system accounts are not hardcoded",
        section="Requirement 8: Identify Users and Authenticate Access",
        severity_weight=1.0,
    ),
}

SOC2_CONTROLS: dict[str, ComplianceControl] = {
    "CC6.1": ComplianceControl(
        Framework.SOC2, "CC6.1",
        "Logical and physical access controls",
        "The entity implements logical access security software, infrastructure, and architectures.",
        section="Common Criteria 6: Logical and Physical Access",
        severity_weight=0.9,
    ),
    "CC6.3": ComplianceControl(
        Framework.SOC2, "CC6.3",
        "Role-based access and least privilege",
        section="Common Criteria 6: Logical and Physical Access",
        severity_weight=0.8,
    ),
    "CC6.6": ComplianceControl(
        Framework.SOC2, "CC6.6",
        "Security measures against threats outside system boundaries",
        "Encryption, authentication, network segmentation.",
        section="Common Criteria 6: Logical and Physical Access",
        severity_weight=0.9,
    ),
    "CC6.7": ComplianceControl(
        Framework.SOC2, "CC6.7",
        "Transmission of data is restricted to authorized channels",
        section="Common Criteria 6: Logical and Physical Access",
        severity_weight=0.8,
    ),
    "CC7.1": ComplianceControl(
        Framework.SOC2, "CC7.1",
        "Detection and monitoring procedures for vulnerabilities",
        section="Common Criteria 7: System Operations",
        severity_weight=0.9,
    ),
    "CC7.2": ComplianceControl(
        Framework.SOC2, "CC7.2",
        "Anomalies are monitored and evaluated",
        section="Common Criteria 7: System Operations",
        severity_weight=0.8,
    ),
    "CC8.1": ComplianceControl(
        Framework.SOC2, "CC8.1",
        "Changes to infrastructure and software are authorized and managed",
        section="Common Criteria 8: Change Management",
        severity_weight=0.9,
    ),
}

NIST_CONTROLS: dict[str, ComplianceControl] = {
    "SA-11": ComplianceControl(
        Framework.NIST_800_53, "SA-11",
        "Developer Testing and Evaluation",
        "Developer testing includes SAST, DAST, and vulnerability analysis.",
        section="System and Services Acquisition",
        severity_weight=0.9,
    ),
    "SI-2": ComplianceControl(
        Framework.NIST_800_53, "SI-2",
        "Flaw Remediation",
        "Identify, report, and correct system flaws.",
        section="System and Information Integrity",
        severity_weight=1.0,
    ),
    "SI-3": ComplianceControl(
        Framework.NIST_800_53, "SI-3",
        "Malicious Code Protection",
        section="System and Information Integrity",
        severity_weight=0.9,
    ),
    "SI-10": ComplianceControl(
        Framework.NIST_800_53, "SI-10",
        "Information Input Validation",
        "Check the validity of information inputs.",
        section="System and Information Integrity",
        severity_weight=0.9,
    ),
    "SC-8": ComplianceControl(
        Framework.NIST_800_53, "SC-8",
        "Transmission Confidentiality and Integrity",
        "Protect the confidentiality and integrity of transmitted information.",
        section="System and Communications Protection",
        severity_weight=0.9,
    ),
    "SC-12": ComplianceControl(
        Framework.NIST_800_53, "SC-12",
        "Cryptographic Key Establishment and Management",
        section="System and Communications Protection",
        severity_weight=0.8,
    ),
    "SC-13": ComplianceControl(
        Framework.NIST_800_53, "SC-13",
        "Cryptographic Protection",
        "Use FIPS-validated cryptography to protect information.",
        section="System and Communications Protection",
        severity_weight=0.9,
    ),
    "SC-28": ComplianceControl(
        Framework.NIST_800_53, "SC-28",
        "Protection of Information at Rest",
        section="System and Communications Protection",
        severity_weight=0.8,
    ),
    "IA-5": ComplianceControl(
        Framework.NIST_800_53, "IA-5",
        "Authenticator Management",
        "Manage system authenticators (passwords, keys, tokens).",
        section="Identification and Authentication",
        severity_weight=0.9,
    ),
    "CM-6": ComplianceControl(
        Framework.NIST_800_53, "CM-6",
        "Configuration Settings",
        "Establish and enforce secure configuration settings.",
        section="Configuration Management",
        severity_weight=0.8,
    ),
    "CM-7": ComplianceControl(
        Framework.NIST_800_53, "CM-7",
        "Least Functionality",
        "Configure systems to provide only essential capabilities.",
        section="Configuration Management",
        severity_weight=0.7,
    ),
    "RA-5": ComplianceControl(
        Framework.NIST_800_53, "RA-5",
        "Vulnerability Monitoring and Scanning",
        "Monitor and scan for vulnerabilities.",
        section="Risk Assessment",
        severity_weight=0.9,
    ),
    "AC-6": ComplianceControl(
        Framework.NIST_800_53, "AC-6",
        "Least Privilege",
        section="Access Control",
        severity_weight=0.8,
    ),
}

CIS_CONTROLS: dict[str, ComplianceControl] = {
    "16.1": ComplianceControl(
        Framework.CIS_V8, "16.1",
        "Establish and Maintain a Secure Application Development Process",
        section="CIS Control 16: Application Software Security",
        severity_weight=0.9,
    ),
    "16.2": ComplianceControl(
        Framework.CIS_V8, "16.2",
        "Establish and Maintain a Process for Accepting of Vulnerabilities",
        section="CIS Control 16: Application Software Security",
        severity_weight=0.8,
    ),
    "16.4": ComplianceControl(
        Framework.CIS_V8, "16.4",
        "Use Up-to-Date and Trusted Third-Party Components",
        section="CIS Control 16: Application Software Security",
        severity_weight=0.9,
    ),
    "16.6": ComplianceControl(
        Framework.CIS_V8, "16.6",
        "Use Standard Hardening Configuration Templates for Application Infrastructure",
        section="CIS Control 16: Application Software Security",
        severity_weight=0.8,
    ),
    "16.9": ComplianceControl(
        Framework.CIS_V8, "16.9",
        "Train Developers in Application Security Concepts and Secure Coding",
        section="CIS Control 16: Application Software Security",
    ),
    "16.12": ComplianceControl(
        Framework.CIS_V8, "16.12",
        "Implement Code-Level Security Checks",
        "Use SAST tools integrated into CI/CD pipeline.",
        section="CIS Control 16: Application Software Security",
        severity_weight=1.0,
    ),
    "7.1": ComplianceControl(
        Framework.CIS_V8, "7.1",
        "Establish and Maintain a Vulnerability Management Process",
        section="CIS Control 7: Continuous Vulnerability Management",
        severity_weight=0.9,
    ),
    "7.4": ComplianceControl(
        Framework.CIS_V8, "7.4",
        "Perform Automated Application Patch Management",
        section="CIS Control 7: Continuous Vulnerability Management",
        severity_weight=0.9,
    ),
    "3.10": ComplianceControl(
        Framework.CIS_V8, "3.10",
        "Encrypt Sensitive Data in Transit",
        section="CIS Control 3: Data Protection",
        severity_weight=0.8,
    ),
    "3.11": ComplianceControl(
        Framework.CIS_V8, "3.11",
        "Encrypt Sensitive Data at Rest",
        section="CIS Control 3: Data Protection",
        severity_weight=0.8,
    ),
}

HIPAA_CONTROLS: dict[str, ComplianceControl] = {
    "164.312(a)(1)": ComplianceControl(
        Framework.HIPAA, "164.312(a)(1)",
        "Access Control",
        "Implement technical policies and procedures for electronic information systems that maintain ePHI.",
        section="Technical Safeguards",
        severity_weight=0.9,
    ),
    "164.312(a)(2)(iv)": ComplianceControl(
        Framework.HIPAA, "164.312(a)(2)(iv)",
        "Encryption and Decryption",
        "Implement a mechanism to encrypt and decrypt ePHI.",
        section="Technical Safeguards",
        severity_weight=1.0,
    ),
    "164.312(c)(1)": ComplianceControl(
        Framework.HIPAA, "164.312(c)(1)",
        "Integrity Controls",
        "Implement security measures to ensure ePHI is not improperly altered or destroyed.",
        section="Technical Safeguards",
        severity_weight=0.9,
    ),
    "164.312(e)(1)": ComplianceControl(
        Framework.HIPAA, "164.312(e)(1)",
        "Transmission Security",
        "Implement technical security measures to guard against unauthorized access to ePHI during transmission.",
        section="Technical Safeguards",
        severity_weight=0.9,
    ),
    "164.312(e)(2)(ii)": ComplianceControl(
        Framework.HIPAA, "164.312(e)(2)(ii)",
        "Encryption for Transmission",
        "Implement a mechanism to encrypt ePHI whenever deemed appropriate.",
        section="Technical Safeguards",
        severity_weight=1.0,
    ),
    "164.308(a)(5)(ii)(D)": ComplianceControl(
        Framework.HIPAA, "164.308(a)(5)(ii)(D)",
        "Password Management",
        "Procedures for creating, changing, and safeguarding passwords.",
        section="Administrative Safeguards",
        severity_weight=0.8,
    ),
}

ISO_27001_CONTROLS: dict[str, ComplianceControl] = {
    "A.8.25": ComplianceControl(
        Framework.ISO_27001, "A.8.25",
        "Secure Development Life Cycle",
        "Rules for the secure development of software and systems shall be established and applied.",
        section="Annex A.8: Technological Controls",
        severity_weight=0.9,
    ),
    "A.8.26": ComplianceControl(
        Framework.ISO_27001, "A.8.26",
        "Application Security Requirements",
        "Information security requirements shall be identified and specified when developing applications.",
        section="Annex A.8: Technological Controls",
        severity_weight=0.9,
    ),
    "A.8.28": ComplianceControl(
        Framework.ISO_27001, "A.8.28",
        "Secure Coding",
        "Secure coding principles shall be applied to software development.",
        section="Annex A.8: Technological Controls",
        severity_weight=1.0,
    ),
    "A.8.8": ComplianceControl(
        Framework.ISO_27001, "A.8.8",
        "Management of Technical Vulnerabilities",
        "Information about technical vulnerabilities of information systems shall be obtained.",
        section="Annex A.8: Technological Controls",
        severity_weight=0.9,
    ),
    "A.8.24": ComplianceControl(
        Framework.ISO_27001, "A.8.24",
        "Use of Cryptography",
        "Rules for the effective use of cryptography shall be defined and implemented.",
        section="Annex A.8: Technological Controls",
        severity_weight=0.9,
    ),
    "A.8.9": ComplianceControl(
        Framework.ISO_27001, "A.8.9",
        "Configuration Management",
        "Configurations shall be established, documented, implemented, monitored and reviewed.",
        section="Annex A.8: Technological Controls",
        severity_weight=0.8,
    ),
}


# ─── CWE → Control Mappings ─────────────────────────────────────────────────
# Maps CWE IDs to the compliance controls they violate.
# Each CWE can map to multiple controls across multiple frameworks.

CWE_TO_CONTROLS: dict[str, list[tuple[str, dict[str, str]]]] = {
    # ── Injection Flaws ──
    "CWE-89": [  # SQL Injection
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "SQL injection is an injection flaw explicitly covered by PCI-DSS secure coding requirements"}),
        ("SOC-2", {"id": "CC6.1", "relevance": "Injection vulnerabilities indicate insufficient access controls on data"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "SQL injection results from insufficient input validation"}),
        ("CIS-v8", {"id": "16.12", "relevance": "SAST should detect injection flaws before deployment"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding principles require parameterized queries"}),
        ("OWASP-ASVS-4.0", {"id": "V5.3.4", "relevance": "Use parameterized queries for all data access"}),
    ],
    "CWE-78": [  # OS Command Injection
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "Command injection is an injection flaw covered by secure coding requirements"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "OS command injection from unvalidated input"}),
        ("CIS-v8", {"id": "16.12", "relevance": "Code-level checks should detect command injection"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding must prevent command injection"}),
    ],
    "CWE-94": [  # Code Injection
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "Code injection is an injection flaw"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "Code injection from unvalidated input"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding prevents code injection"}),
    ],

    # ── Cross-Site Scripting ──
    "CWE-79": [  # XSS
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "XSS is explicitly listed in PCI-DSS secure coding requirements"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "XSS results from insufficient output encoding and input validation"}),
        ("CIS-v8", {"id": "16.12", "relevance": "SAST should detect XSS vulnerabilities"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding requires proper output encoding"}),
        ("OWASP-ASVS-4.0", {"id": "V5.3.3", "relevance": "Output encoding must prevent XSS"}),
    ],

    # ── Cryptographic Issues ──
    "CWE-327": [  # Broken/Risky Crypto
        ("PCI-DSS-4.0", {"id": "4.2.1", "relevance": "PCI-DSS requires strong cryptography; weak algorithms violate this"}),
        ("PCI-DSS-4.0", {"id": "2.2.7", "relevance": "Administrative access must use strong cryptography"}),
        ("NIST-800-53", {"id": "SC-13", "relevance": "FIPS-validated cryptography required; weak algorithms non-compliant"}),
        ("HIPAA", {"id": "164.312(a)(2)(iv)", "relevance": "ePHI encryption must use adequate algorithms"}),
        ("ISO-27001:2022", {"id": "A.8.24", "relevance": "Cryptography rules must ensure strong algorithms"}),
        ("CIS-v8", {"id": "3.10", "relevance": "Data in transit must use strong encryption"}),
        ("SOC-2", {"id": "CC6.7", "relevance": "Transmission must use authorized secure channels"}),
    ],
    "CWE-326": [  # Inadequate Encryption Strength
        ("PCI-DSS-4.0", {"id": "3.5.1", "relevance": "Stored PAN requires strong cryptography"}),
        ("NIST-800-53", {"id": "SC-13", "relevance": "Inadequate key length violates crypto requirements"}),
        ("HIPAA", {"id": "164.312(e)(2)(ii)", "relevance": "ePHI transmission encryption must be adequate"}),
    ],
    "CWE-328": [  # Weak Hash
        ("PCI-DSS-4.0", {"id": "3.5.1", "relevance": "Weak hashing cannot protect stored account data"}),
        ("NIST-800-53", {"id": "SC-13", "relevance": "Weak hashes are not FIPS-validated"}),
    ],

    # ── Hardcoded Credentials ──
    "CWE-798": [  # Use of Hardcoded Credentials
        ("PCI-DSS-4.0", {"id": "8.6.2", "relevance": "Passwords/passphrases must not be hardcoded in scripts or applications"}),
        ("NIST-800-53", {"id": "IA-5", "relevance": "Authenticator management requires secure storage, not hardcoding"}),
        ("SOC-2", {"id": "CC6.1", "relevance": "Hardcoded credentials bypass logical access controls"}),
        ("CIS-v8", {"id": "16.12", "relevance": "Code-level checks should detect hardcoded secrets"}),
        ("HIPAA", {"id": "164.308(a)(5)(ii)(D)", "relevance": "Password management procedures prohibit embedding credentials"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding prohibits hardcoded credentials"}),
    ],
    "CWE-259": [  # Use of Hardcoded Password
        ("PCI-DSS-4.0", {"id": "8.6.2", "relevance": "Hardcoded passwords directly violate PCI-DSS"}),
        ("NIST-800-53", {"id": "IA-5", "relevance": "Hardcoded passwords violate authenticator management"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding prohibits hardcoded passwords"}),
    ],
    "CWE-321": [  # Use of Hardcoded Cryptographic Key
        ("PCI-DSS-4.0", {"id": "3.5.1", "relevance": "Crypto keys must be securely managed, not hardcoded"}),
        ("NIST-800-53", {"id": "SC-12", "relevance": "Key management requires secure establishment and storage"}),
    ],

    # ── Insecure Deserialization ──
    "CWE-502": [  # Deserialization of Untrusted Data
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "Insecure deserialization is a common attack vector"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "Untrusted data deserialization is an input validation failure"}),
        ("CIS-v8", {"id": "16.12", "relevance": "SAST should detect insecure deserialization patterns"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding prevents unsafe deserialization"}),
    ],

    # ── Path Traversal ──
    "CWE-22": [  # Path Traversal
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "Path traversal enables unauthorized file access"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "Path traversal from insufficient input validation"}),
        ("SOC-2", {"id": "CC6.1", "relevance": "Path traversal bypasses logical access controls"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding must validate file paths"}),
    ],

    # ── Access Control / Auth ──
    "CWE-284": [  # Improper Access Control
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "Improper access control in application code"}),
        ("SOC-2", {"id": "CC6.1", "relevance": "Direct violation of logical access controls"}),
        ("SOC-2", {"id": "CC6.3", "relevance": "Least privilege not enforced"}),
        ("NIST-800-53", {"id": "AC-6", "relevance": "Least privilege principle violated"}),
        ("HIPAA", {"id": "164.312(a)(1)", "relevance": "Access control for ePHI systems"}),
    ],
    "CWE-287": [  # Improper Authentication
        ("SOC-2", {"id": "CC6.1", "relevance": "Authentication failure in logical access"}),
        ("NIST-800-53", {"id": "IA-5", "relevance": "Authenticator management failure"}),
        ("PCI-DSS-4.0", {"id": "8.3.6", "relevance": "Authentication does not meet requirements"}),
    ],

    # ── Dependency Vulnerabilities (SCA) ──
    "CWE-1395": [  # Dependency with Known Vulnerability
        ("PCI-DSS-4.0", {"id": "6.3.1", "relevance": "Known vulnerabilities must be identified via external sources"}),
        ("PCI-DSS-4.0", {"id": "6.3.2", "relevance": "Third-party component inventory must be maintained"}),
        ("PCI-DSS-4.0", {"id": "6.3.3", "relevance": "Security patches must be applied within defined timeframes"}),
        ("NIST-800-53", {"id": "SI-2", "relevance": "Flaw remediation requires patching known vulnerabilities"}),
        ("NIST-800-53", {"id": "RA-5", "relevance": "Vulnerability scanning must identify dependency CVEs"}),
        ("CIS-v8", {"id": "7.1", "relevance": "Vulnerability management process must track dependencies"}),
        ("CIS-v8", {"id": "7.4", "relevance": "Automated patch management for application dependencies"}),
        ("CIS-v8", {"id": "16.4", "relevance": "Third-party components must be up-to-date and trusted"}),
        ("SOC-2", {"id": "CC7.1", "relevance": "Vulnerability detection must cover dependencies"}),
        ("ISO-27001:2022", {"id": "A.8.8", "relevance": "Technical vulnerability management includes dependencies"}),
    ],

    # ── SSRF ──
    "CWE-918": [  # Server-Side Request Forgery
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "SSRF enables unauthorized network access"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "SSRF from insufficient URL validation"}),
        ("SOC-2", {"id": "CC6.6", "relevance": "SSRF bypasses boundary security measures"}),
    ],

    # ── XML External Entity ──
    "CWE-611": [  # XXE
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "XXE is a common injection-style attack"}),
        ("NIST-800-53", {"id": "SI-10", "relevance": "XXE from unvalidated XML input"}),
    ],

    # ── Logging / Information Exposure ──
    "CWE-532": [  # Info in Log Files
        ("SOC-2", {"id": "CC6.1", "relevance": "Sensitive data in logs bypasses access controls"}),
        ("HIPAA", {"id": "164.312(a)(1)", "relevance": "ePHI in logs violates access control requirements"}),
        ("NIST-800-53", {"id": "IA-5", "relevance": "Credentials in logs violates authenticator protection"}),
    ],
    "CWE-200": [  # Exposure of Sensitive Information
        ("SOC-2", {"id": "CC6.1", "relevance": "Information exposure indicates access control gaps"}),
        ("HIPAA", {"id": "164.312(c)(1)", "relevance": "Sensitive data exposure violates integrity controls"}),
    ],
}


# ─── Category-Level Mappings ─────────────────────────────────────────────────
# When a CWE-specific mapping doesn't exist, fall back to category-level.

CATEGORY_TO_CONTROLS: dict[str, list[tuple[str, dict[str, str]]]] = {
    "sast": [
        ("PCI-DSS-4.0", {"id": "6.2.4", "relevance": "Code vulnerability found by static analysis"}),
        ("NIST-800-53", {"id": "SA-11", "relevance": "Developer testing should include SAST"}),
        ("CIS-v8", {"id": "16.12", "relevance": "Code-level security check finding"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding violation detected"}),
        ("SOC-2", {"id": "CC8.1", "relevance": "Code changes require security review"}),
    ],
    "sca": [
        ("PCI-DSS-4.0", {"id": "6.3.1", "relevance": "Vulnerability in third-party dependency"}),
        ("PCI-DSS-4.0", {"id": "6.3.3", "relevance": "Dependency needs security patch"}),
        ("NIST-800-53", {"id": "SI-2", "relevance": "Known flaw requires remediation"}),
        ("NIST-800-53", {"id": "RA-5", "relevance": "Vulnerability found in dependency scan"}),
        ("CIS-v8", {"id": "16.4", "relevance": "Third-party component has known vulnerability"}),
        ("CIS-v8", {"id": "7.4", "relevance": "Dependency patch available"}),
        ("ISO-27001:2022", {"id": "A.8.8", "relevance": "Technical vulnerability in dependency"}),
        ("SOC-2", {"id": "CC7.1", "relevance": "Vulnerability detected in dependency"}),
    ],
    "secrets": [
        ("PCI-DSS-4.0", {"id": "8.6.2", "relevance": "Credential or secret found hardcoded in source"}),
        ("NIST-800-53", {"id": "IA-5", "relevance": "Hardcoded secret violates authenticator management"}),
        ("SOC-2", {"id": "CC6.1", "relevance": "Hardcoded credential bypasses access controls"}),
        ("HIPAA", {"id": "164.308(a)(5)(ii)(D)", "relevance": "Password management violation"}),
        ("CIS-v8", {"id": "16.12", "relevance": "Secret in source code detected"}),
        ("ISO-27001:2022", {"id": "A.8.28", "relevance": "Secure coding prohibits hardcoded secrets"}),
    ],
    "iac": [
        ("PCI-DSS-4.0", {"id": "2.2.7", "relevance": "Infrastructure misconfiguration"}),
        ("NIST-800-53", {"id": "CM-6", "relevance": "Insecure configuration setting"}),
        ("NIST-800-53", {"id": "CM-7", "relevance": "System not configured to least functionality"}),
        ("CIS-v8", {"id": "16.6", "relevance": "Infrastructure not using hardened configuration template"}),
        ("SOC-2", {"id": "CC6.6", "relevance": "Misconfiguration weakens boundary protections"}),
        ("ISO-27001:2022", {"id": "A.8.9", "relevance": "Configuration management violation"}),
    ],
}
