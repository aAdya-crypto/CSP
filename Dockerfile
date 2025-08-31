# WebSec Scanner Dockerfile
FROM python:3.11-slim

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app/src
ENV WEBSEC_CONFIG_PATH=/app/config.yaml

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    libxml2-dev \
    libxslt-dev \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd --create-home --shell /bin/bash websec && \
    mkdir -p /app/reports && \
    chown -R websec:websec /app

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY pyproject.toml requirements.txt* ./

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY src/ ./src/
COPY config.example.yaml ./config.yaml

# Create reports directory
RUN mkdir -p reports && chown -R websec:websec reports

# Switch to non-root user
USER websec

# Set default command
ENTRYPOINT ["python", "-m", "websec_scanner.cli"]
CMD ["--help"]

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import websec_scanner; print('OK')" || exit 1

# Labels
LABEL maintainer="security@example.com"
LABEL description="WebSec Scanner - Web Application Vulnerability Scanner"
LABEL version="1.0.0"
LABEL org.opencontainers.image.source="https://github.com/example/websec-scanner"
