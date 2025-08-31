# WebSec Scanner 🔒

A production-grade web application vulnerability scanner with CLI and optional web UI, built with Python 3.11+.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Imports: isort](https://img.shields.io/badge/%20imports-isort-%231674b1?style=flat&labelColor=ef8336)](https://pycqa.github.io/isort/)

## ⚠️ **ETHICAL USE DISCLAIMER**

**This tool is for authorized security testing ONLY. You must:**
- Own the target application, OR
- Have explicit written permission from the owner
- Never scan production systems without authorization
- Follow responsible disclosure practices

**By using this tool, you acknowledge that unauthorized scanning is illegal and unethical.**

## 🚀 Features

- **Comprehensive Scanning**: SQL Injection, XSS, CSRF, SSL/TLS vulnerabilities
- **Smart Crawling**: BFS-based link discovery with depth control and deduplication
- **Flexible Configuration**: YAML-based config with command-line overrides
- **Rich Reporting**: JSON, HTML, and console output with severity classification
- **Production Ready**: Rate limiting, timeouts, retries, and proper error handling
- **Optional Web UI**: Flask-based dashboard for easier management
- **Docker Support**: Containerized deployment with docker-compose

## 📋 Requirements

- Python 3.11+
- Modern web browser (for HTML reports)
- Network access to target applications

## 🛠️ Installation

### Option 1: Install from source (recommended)

```bash
# Clone the repository
git clone https://github.com/example/websec-scanner.git
cd websec-scanner

# Install with development dependencies
uv pip install -e .[dev]

# Or with pip
pip install -e .[dev]
```

### Option 2: Install from PyPI (when available)

```bash
pip install websec-scanner[dev]
```

## 🚀 Quick Start

### Basic Scan

```bash
# Scan a test application (you must own or have permission)
websec-scan --url http://testphp.vulnweb.com/ --depth 1 --max-pages 30 --i-understand

# Scan with custom configuration
websec-scan --config config.yaml
```

### Configuration File

Create `config.yaml`:

```yaml
base_url: "https://example.com"
max_depth: 3
max_pages: 100
rate_limit: 5
timeout: 10
enable_checks: [sqli, xss, csrf, tls]
allow_subdomains: false
include_paths: ["/login", "/search"]
exclude_paths: ["/logout", "/static"]
```

## 📖 Usage Examples

### Command Line Options

```bash
# Basic scan with depth and page limits
websec-scan --url https://example.com --depth 2 --max-pages 50 --i-understand

# Enable specific vulnerability checks
websec-scan --url https://example.com --enable sqli,xss --i-understand

# Custom headers and user agent
websec-scan --url https://example.com --headers "Authorization=Bearer token" --ua "CustomBot/1.0" --i-understand

# Rate limiting and timeouts
websec-scan --url https://example.com --rate 3 --timeout 15 --i-understand

# Include/exclude specific paths
websec-scan --url https://example.com --include "/admin,/api" --exclude "/static,/images" --i-understand
```

### Web UI (Optional)

```bash
# Start the web interface
python -m websec_scanner.webui.app

# Access at http://localhost:5000
```

## 🏗️ Architecture

```
websec-scanner/
├── src/websec_scanner/
│   ├── cli.py              # Command-line interface
│   ├── config.py           # Configuration management
│   ├── models.py           # Pydantic data models
│   ├── utils/              # Utility functions
│   │   ├── http.py         # HTTP client with rate limiting
│   │   ├── html.py         # HTML parsing utilities
│   │   ├── signatures.py   # Vulnerability signatures
│   │   └── rate_limit.py   # Rate limiting implementation
│   ├── crawl/              # Web crawling engine
│   │   ├── crawler.py      # Main crawler logic
│   │   └── form_extractor.py # Form and input extraction
│   ├── checks/             # Vulnerability detection
│   │   ├── base.py         # Base checker class
│   │   ├── sqli.py         # SQL injection detection
│   │   ├── xss.py          # XSS detection
│   │   ├── csrf.py         # CSRF detection
│   │   └── tls.py          # SSL/TLS checks
│   └── report/             # Report generation
│       ├── renderer.py     # Report rendering logic
│       └── templates/      # Jinja2 templates
├── tests/                  # Test suite
├── webui/                  # Optional Flask web interface
└── config.example.yaml     # Example configuration
```

## 🔍 How It Works

1. **Configuration**: Load settings from YAML file or command line
2. **Crawling**: Discover pages and forms using BFS with depth limits
3. **Target Generation**: Create test targets from discovered endpoints
4. **Vulnerability Checks**: Run enabled security checks against targets
5. **Report Generation**: Generate comprehensive reports in multiple formats

### Vulnerability Detection

- **SQL Injection**: Parameter fuzzing with safe payloads and error signature detection
- **XSS**: Reflected payload injection with response analysis
- **CSRF**: Form analysis for missing anti-CSRF tokens
- **SSL/TLS**: Certificate validation and security header checks

## ⚙️ Configuration

### Environment Variables

```bash
# Optional: Set default configuration
export WEBSEC_CONFIG_PATH=/path/to/config.yaml
export WEBSEC_LOG_LEVEL=INFO
```

### Configuration File Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `base_url` | string | required | Target application URL |
| `max_depth` | integer | 3 | Maximum crawl depth |
| `max_pages` | integer | 100 | Maximum pages to scan |
| `rate_limit` | integer | 5 | Requests per second |
| `timeout` | integer | 10 | Request timeout in seconds |
| `enable_checks` | list | all | Enabled vulnerability checks |
| `allow_subdomains` | boolean | false | Allow subdomain crawling |
| `include_paths` | list | [] | Paths to include |
| `exclude_paths` | list | [] | Paths to exclude |

## 🧪 Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=websec_scanner --cov-report=html

# Run specific test categories
pytest tests/test_sqli.py
pytest tests/test_xss.py

# Run integration tests
pytest -m integration
```

## 🐳 Docker

### Build and Run

```bash
# Build the image
docker build -t websec-scanner .

# Run a scan
docker run -v $(pwd)/reports:/app/reports websec-scanner \
  --url http://testphp.vulnweb.com/ --depth 1 --i-understand

# Use docker-compose
docker-compose up
```

### Docker Compose

```yaml
version: '3.8'
services:
  scanner:
    build: .
    volumes:
      - ./reports:/app/reports
      - ./config.yaml:/app/config.yaml
    command: --config config.yaml
```

## 🔧 Development

### Setup Development Environment

```bash
# Install development dependencies
uv pip install -e .[dev]

# Install pre-commit hooks
pre-commit install

# Run linting
ruff check .
black .
mypy src/
```

### Code Quality

- **Type Hints**: Full type annotations with mypy strict mode
- **Formatting**: Black for code formatting, isort for imports
- **Linting**: Ruff for fast Python linting
- **Testing**: pytest with comprehensive test coverage

## 📊 Sample Output

### Console Summary

```
🔍 WebSec Scanner - Security Scan Results
==========================================

📊 Scan Summary
├── Target: https://example.com
├── Pages Scanned: 15
├── Forms Discovered: 8
├── Vulnerabilities Found: 3

🚨 High Severity (1)
├── SQL Injection in /search?q= parameter
│   └── Evidence: MySQL error in response

⚠️ Medium Severity (2)
├── XSS Reflection in /comment form
├── Missing CSRF Token in /update form

✅ Low Severity (0)
✅ Info (0)

📁 Reports saved to: ./reports/
```

## 🚨 Limitations

- **False Positives**: Automated tools may generate false positives
- **Limited Scope**: Only detects common vulnerability patterns
- **No Exploitation**: This is a detection tool, not an exploitation tool
- **Rate Limiting**: Respects target application rate limits
- **Legal Compliance**: Users must ensure compliance with local laws

## 🛣️ Roadmap

- [ ] Advanced XSS detection with DOM analysis
- [ ] OWASP Top 10 coverage expansion
- [ ] API endpoint security testing
- [ ] Authentication bypass detection
- [ ] Business logic vulnerability checks
- [ ] Integration with security tools (Burp Suite, OWASP ZAP)
- [ ] CI/CD pipeline security scanning

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Guidelines

- Follow PEP 8 style guidelines
- Add type hints to all functions
- Write comprehensive tests
- Update documentation for new features
- Ensure all tests pass before submitting

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🆘 Support

- **Issues**: [GitHub Issues](https://github.com/example/websec-scanner/issues)
- **Documentation**: [GitHub Wiki](https://github.com/example/websec-scanner/wiki)
- **Security**: [SECURITY.md](SECURITY.md)

## 🙏 Acknowledgments

- OWASP for vulnerability definitions and guidance
- The Python security community for best practices
- Open source security tools that inspired this project

---

**Remember: With great power comes great responsibility. Use this tool ethically and legally.**
