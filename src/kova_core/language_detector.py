"""Language detection engine.

Identifies programming languages, package ecosystems, and IaC
frameworks present in a project by analyzing file extensions,
config files, manifests, and shebang lines.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    """Results of language and ecosystem detection."""

    languages: list[str] = field(default_factory=list)
    ecosystems: list[str] = field(default_factory=list)
    iac_frameworks: list[str] = field(default_factory=list)
    file_counts: dict[str, int] = field(default_factory=dict)
    manifests_found: list[str] = field(default_factory=list)
    total_files: int = 0


# Extension → language mapping
EXTENSION_MAP: dict[str, str] = {
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".java": "java",
    ".kt": "kotlin", ".kts": "kotlin",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby", ".erb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".swift": "swift",
    ".scala": "scala", ".sc": "scala",
    ".ex": "elixir", ".exs": "elixir",
    ".lua": "lua",
    ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".pl": "perl", ".pm": "perl",
    ".r": "r", ".R": "r",
    ".dart": "dart",
    ".groovy": "groovy", ".gvy": "groovy",
    ".m": "objective-c", ".mm": "objective-c",
    ".zig": "zig",
    ".v": "vlang",
    ".nim": "nim",
    ".cr": "crystal",
    ".clj": "clojure", ".cljs": "clojure",
    ".hs": "haskell",
    ".ml": "ocaml", ".mli": "ocaml",
    ".tf": "terraform",
    ".sol": "solidity",
    ".proto": "protobuf",
    ".sql": "sql",
    ".vue": "vue",
    ".svelte": "svelte",
}

# Manifest files → ecosystem mapping
MANIFEST_MAP: dict[str, tuple[str, str]] = {
    # (ecosystem, language)
    "requirements.txt": ("pip", "python"),
    "Pipfile": ("pipenv", "python"),
    "Pipfile.lock": ("pipenv", "python"),
    "pyproject.toml": ("pip", "python"),
    "setup.py": ("pip", "python"),
    "setup.cfg": ("pip", "python"),
    "poetry.lock": ("poetry", "python"),
    "conda.yml": ("conda", "python"),
    "environment.yml": ("conda", "python"),
    "package.json": ("npm", "javascript"),
    "package-lock.json": ("npm", "javascript"),
    "yarn.lock": ("yarn", "javascript"),
    "pnpm-lock.yaml": ("pnpm", "javascript"),
    "bun.lockb": ("bun", "javascript"),
    "go.mod": ("go-modules", "go"),
    "go.sum": ("go-modules", "go"),
    "Cargo.toml": ("cargo", "rust"),
    "Cargo.lock": ("cargo", "rust"),
    "Gemfile": ("bundler", "ruby"),
    "Gemfile.lock": ("bundler", "ruby"),
    "composer.json": ("composer", "php"),
    "composer.lock": ("composer", "php"),
    "pom.xml": ("maven", "java"),
    "build.gradle": ("gradle", "java"),
    "build.gradle.kts": ("gradle", "kotlin"),
    "build.sbt": ("sbt", "scala"),
    "mix.exs": ("hex", "elixir"),
    "mix.lock": ("hex", "elixir"),
    "Package.swift": ("spm", "swift"),
    "pubspec.yaml": ("pub", "dart"),
    "pubspec.lock": ("pub", "dart"),
    "*.csproj": ("nuget", "csharp"),
    "*.sln": ("nuget", "csharp"),
    "packages.config": ("nuget", "csharp"),
}

# IaC file detection
IAC_INDICATORS: dict[str, str] = {
    "Dockerfile": "docker",
    "docker-compose.yml": "docker-compose",
    "docker-compose.yaml": "docker-compose",
    "Jenkinsfile": "jenkins",
    ".github/workflows": "github-actions",
    ".gitlab-ci.yml": "gitlab-ci",
    "ansible.cfg": "ansible",
    "playbook.yml": "ansible",
    "serverless.yml": "serverless",
    "serverless.yaml": "serverless",
    "cloudformation.yml": "cloudformation",
    "cloudformation.yaml": "cloudformation",
    "template.yml": "cloudformation",
    "template.yaml": "cloudformation",
    "Chart.yaml": "helm",
    "values.yaml": "helm",
    "kustomization.yaml": "kustomize",
    "Pulumi.yaml": "pulumi",
    "Vagrantfile": "vagrant",
    ".circleci/config.yml": "circleci",
    "azure-pipelines.yml": "azure-pipelines",
    "bitbucket-pipelines.yml": "bitbucket-pipelines",
}

# Directories to always skip
SKIP_DIRS = {
    "node_modules", ".git", "__pycache__", "venv", ".venv", "vendor",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".next",
    ".nuxt", "target", "bin", "obj", ".gradle", ".idea", ".vscode",
    ".terraform", "coverage", ".nyc_output", "eggs", ".eggs",
}


class LanguageDetector:
    """Detect languages, ecosystems, and IaC frameworks in a project."""

    def __init__(self, exclude_paths: list[str] | None = None):
        self.exclude_paths = set(exclude_paths or [])
        self.exclude_paths.update(SKIP_DIRS)

    def detect(self, target_path: str) -> DetectionResult:
        """Walk the project directory and detect everything.

        Args:
            target_path: Root directory to scan

        Returns:
            DetectionResult with all detected languages, ecosystems, etc.
        """
        target = Path(target_path).resolve()
        if not target.exists():
            logger.error(f"Target path does not exist: {target}")
            return DetectionResult()

        if target.is_file():
            return self._detect_single_file(target)

        result = DetectionResult()
        languages: set[str] = set()
        ecosystems: set[str] = set()
        iac_frameworks: set[str] = set()
        file_counts: dict[str, int] = {}
        manifests: list[str] = []

        for root, dirs, files in os.walk(target, topdown=True):
            # Filter out excluded directories
            dirs[:] = [d for d in dirs if d not in self.exclude_paths]

            rel_root = os.path.relpath(root, target)

            # Check for IaC directory indicators
            for iac_path, framework in IAC_INDICATORS.items():
                if "/" in iac_path:
                    check_path = target / iac_path
                    if check_path.exists():
                        iac_frameworks.add(framework)

            for fname in files:
                result.total_files += 1
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, target)

                # Check extension for language
                _, ext = os.path.splitext(fname)
                if ext.lower() in EXTENSION_MAP:
                    lang = EXTENSION_MAP[ext.lower()]
                    languages.add(lang)
                    file_counts[lang] = file_counts.get(lang, 0) + 1

                # Special case: .tf files → terraform IaC
                if ext.lower() == ".tf":
                    iac_frameworks.add("terraform")

                # Check manifests
                if fname in MANIFEST_MAP:
                    eco, lang = MANIFEST_MAP[fname]
                    ecosystems.add(eco)
                    languages.add(lang)
                    manifests.append(rel_path)

                # Wildcard manifest patterns (*.csproj, etc.)
                for pattern, (eco, lang) in MANIFEST_MAP.items():
                    if pattern.startswith("*") and fname.endswith(pattern[1:]):
                        ecosystems.add(eco)
                        languages.add(lang)
                        manifests.append(rel_path)

                # Check IaC indicators
                if fname in IAC_INDICATORS:
                    iac_frameworks.add(IAC_INDICATORS[fname])

                # Check shebang for scripts without extensions
                if not ext and os.access(fpath, os.X_OK):
                    lang = self._detect_shebang(fpath)
                    if lang:
                        languages.add(lang)
                        file_counts[lang] = file_counts.get(lang, 0) + 1

                # Kubernetes YAML detection
                if ext.lower() in (".yaml", ".yml") and fname not in IAC_INDICATORS:
                    if self._is_kubernetes_yaml(fpath):
                        iac_frameworks.add("kubernetes")

        result.languages = sorted(languages)
        result.ecosystems = sorted(ecosystems)
        result.iac_frameworks = sorted(iac_frameworks)
        result.file_counts = file_counts
        result.manifests_found = manifests

        logger.info(
            f"Detected: languages={result.languages}, "
            f"ecosystems={result.ecosystems}, "
            f"iac={result.iac_frameworks}, "
            f"files={result.total_files}"
        )
        return result

    def _detect_single_file(self, path: Path) -> DetectionResult:
        """Detect language for a single file."""
        result = DetectionResult(total_files=1)
        ext = path.suffix.lower()
        if ext in EXTENSION_MAP:
            lang = EXTENSION_MAP[ext]
            result.languages = [lang]
            result.file_counts = {lang: 1}
        return result

    def _detect_shebang(self, filepath: str) -> str | None:
        """Detect language from shebang line."""
        try:
            with open(filepath, "r", errors="ignore") as f:
                first_line = f.readline(256).strip()
            if not first_line.startswith("#!"):
                return None
            shebang_map = {
                "python": "python",
                "python3": "python",
                "node": "javascript",
                "ruby": "ruby",
                "perl": "perl",
                "bash": "bash",
                "sh": "bash",
                "zsh": "bash",
                "php": "php",
                "lua": "lua",
            }
            for key, lang in shebang_map.items():
                if key in first_line:
                    return lang
        except (OSError, UnicodeDecodeError):
            pass
        return None

    def _is_kubernetes_yaml(self, filepath: str) -> bool:
        """Quick check if a YAML file looks like Kubernetes manifest."""
        try:
            with open(filepath, "r", errors="ignore") as f:
                head = f.read(500)
            k8s_indicators = ["apiVersion:", "kind:", "metadata:", "spec:"]
            matches = sum(1 for ind in k8s_indicators if ind in head)
            return matches >= 3
        except (OSError, UnicodeDecodeError):
            return False
