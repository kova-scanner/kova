# ─────────────────────────────────────────────────────────────
# Kova — AI-Powered Security Scanner
# Multi-stage Docker image with all scanners pre-installed
# ─────────────────────────────────────────────────────────────

# Stage 1: Build scanner binaries
FROM golang:1.22-bookworm AS scanner-builder

# Install Go-based scanners
RUN go install github.com/zricethezav/gitleaks/v8@latest && \
    go install github.com/google/osv-scanner/cmd/osv-scanner@latest

# Stage 2: Runtime
FROM python:3.12-slim-bookworm

LABEL maintainer="Kova Contributors"
LABEL description="AI-powered multi-agent application security scanner"
LABEL org.opencontainers.image.source="https://github.com/kova-security/kova"

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Copy Go scanner binaries
COPY --from=scanner-builder /go/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=scanner-builder /go/bin/osv-scanner /usr/local/bin/osv-scanner

# Install Python-based scanners and Kova
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/

RUN pip install --no-cache-dir -e "." && \
    pip install --no-cache-dir semgrep bandit checkov && \
    rm -rf /root/.cache

# Default config
COPY .kova.toml /root/.kova.toml

# Verify installations
RUN kova version && \
    echo "Scanner status:" && \
    (which semgrep && echo "  ✓ semgrep") || echo "  ✗ semgrep" && \
    (which trivy && echo "  ✓ trivy") || echo "  ✗ trivy" && \
    (which bandit && echo "  ✓ bandit") || echo "  ✗ bandit" && \
    (which gitleaks && echo "  ✓ gitleaks") || echo "  ✗ gitleaks" && \
    (which osv-scanner && echo "  ✓ osv-scanner") || echo "  ✗ osv-scanner" && \
    (which checkov && echo "  ✓ checkov") || echo "  ✗ checkov"

WORKDIR /code
ENTRYPOINT ["kova"]
CMD ["scan", ".", "--format", "table"]
