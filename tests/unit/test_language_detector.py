"""Tests for the language detection engine."""

import pytest
from pathlib import Path
from kova_core.language_detector import LanguageDetector


class TestLanguageDetector:
    def setup_method(self):
        self.detector = LanguageDetector()

    def test_detect_python(self, tmp_path):
        (tmp_path / "app.py").write_text("print('hello')")
        (tmp_path / "utils.py").write_text("def helper(): pass")
        result = self.detector.detect(str(tmp_path))
        assert "python" in result.languages
        assert result.file_counts.get("python", 0) == 2

    def test_detect_javascript(self, tmp_path):
        (tmp_path / "index.js").write_text("console.log('hi')")
        (tmp_path / "app.tsx").write_text("export default function() {}")
        result = self.detector.detect(str(tmp_path))
        assert "javascript" in result.languages
        assert "typescript" in result.languages

    def test_detect_go(self, tmp_path):
        (tmp_path / "main.go").write_text("package main")
        (tmp_path / "go.mod").write_text("module example.com/app")
        result = self.detector.detect(str(tmp_path))
        assert "go" in result.languages
        assert "go-modules" in result.ecosystems

    def test_detect_java_with_maven(self, tmp_path):
        (tmp_path / "App.java").write_text("public class App {}")
        (tmp_path / "pom.xml").write_text("<project></project>")
        result = self.detector.detect(str(tmp_path))
        assert "java" in result.languages
        assert "maven" in result.ecosystems

    def test_detect_rust(self, tmp_path):
        (tmp_path / "main.rs").write_text("fn main() {}")
        (tmp_path / "Cargo.toml").write_text('[package]\nname = "test"')
        result = self.detector.detect(str(tmp_path))
        assert "rust" in result.languages
        assert "cargo" in result.ecosystems

    def test_detect_npm_ecosystem(self, tmp_path):
        (tmp_path / "package.json").write_text('{"name": "test"}')
        result = self.detector.detect(str(tmp_path))
        assert "npm" in result.ecosystems
        assert "javascript" in result.languages

    def test_detect_terraform_iac(self, tmp_path):
        (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}')
        result = self.detector.detect(str(tmp_path))
        assert "terraform" in result.iac_frameworks

    def test_detect_dockerfile_iac(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM python:3.11")
        result = self.detector.detect(str(tmp_path))
        assert "docker" in result.iac_frameworks

    def test_detect_kubernetes_yaml(self, tmp_path):
        k8s_content = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: test
spec:
  replicas: 1"""
        (tmp_path / "deploy.yaml").write_text(k8s_content)
        result = self.detector.detect(str(tmp_path))
        assert "kubernetes" in result.iac_frameworks

    def test_skip_excluded_dirs(self, tmp_path):
        node_modules = tmp_path / "node_modules"
        node_modules.mkdir()
        (node_modules / "pkg.js").write_text("module.exports = {}")
        (tmp_path / "app.py").write_text("print('hi')")
        result = self.detector.detect(str(tmp_path))
        assert "python" in result.languages
        # node_modules js files should be excluded from count
        assert result.file_counts.get("javascript", 0) == 0

    def test_detect_empty_dir(self, tmp_path):
        result = self.detector.detect(str(tmp_path))
        assert result.languages == []
        assert result.ecosystems == []
        assert result.total_files == 0

    def test_detect_nonexistent_path(self):
        result = self.detector.detect("/nonexistent/path")
        assert result.languages == []

    def test_detect_single_file(self, tmp_path):
        f = tmp_path / "script.py"
        f.write_text("print('hello')")
        result = self.detector.detect(str(f))
        assert "python" in result.languages
        assert result.total_files == 1

    def test_detect_multi_language_project(self, tmp_path):
        (tmp_path / "app.py").write_text("import flask")
        (tmp_path / "frontend.tsx").write_text("export default App")
        (tmp_path / "Dockerfile").write_text("FROM node:18")
        (tmp_path / "requirements.txt").write_text("flask==2.0")
        (tmp_path / "package.json").write_text('{"name":"app"}')
        result = self.detector.detect(str(tmp_path))
        assert "python" in result.languages
        assert "typescript" in result.languages
        assert "pip" in result.ecosystems
        assert "npm" in result.ecosystems
        assert "docker" in result.iac_frameworks

    def test_detect_shebang(self, tmp_path):
        script = tmp_path / "myscript"
        script.write_text("#!/usr/bin/env python3\nprint('hello')")
        script.chmod(0o755)
        result = self.detector.detect(str(tmp_path))
        assert "python" in result.languages

    def test_manifests_found(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("flask==2.0")
        result = self.detector.detect(str(tmp_path))
        assert "requirements.txt" in result.manifests_found
