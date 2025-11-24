# 🛡️ OWASP Top 10 2025 Security Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%202025-red.svg)](https://owasp.org/Top10/)

**The first comprehensive automated security scanner specifically designed for OWASP Top 10 2025 Release Candidate**, including the new categories: **Software Supply Chain Failures** and **Mishandling of Exceptional Conditions**.

## 🎯 Why This Tool?

The OWASP Top 10 2025 was released on **November 6, 2025** with significant changes:
- ✅ **2 NEW Categories**: Software Supply Chain Failures (#3) and Mishandling of Exceptional Conditions (#10)
- ✅ **589 CWEs analyzed** (up from 400 in 2021)
- ✅ **Security Misconfiguration jumped to #2** (from #5)
- ✅ **SSRF merged into Broken Access Control**

No existing tool comprehensively scans for all 10 categories with 2025-specific checks.

## 🚀 Features

### Complete OWASP Top 10 2025 Coverage

| Category | CWEs | Detection Methods | Status |
|----------|------|------------------|--------|
| **A01: Broken Access Control** | 40 | Authorization bypass, IDOR, path traversal, SSRF | ✅ |
| **A02: Security Misconfiguration** | 16 | Config analysis, IaC scanning, secrets detection | ✅ |
| **A03: Supply Chain Failures** | 5 | Dependency analysis, SBOM generation, integrity checks | ✅ |
| **A04: Cryptographic Failures** | 32 | Weak crypto detection, plaintext secrets, SSL/TLS analysis | ✅ |
| **A05: Injection** | 38 | SQL, XSS, Command, NoSQL injection patterns | ✅ |
| **A06: Insecure Design** | 25 | Threat model gaps, missing security controls | ✅ |
| **A07: Authentication Failures** | 36 | Weak passwords, session management, credential storage | ✅ |
| **A08: Integrity Failures** | 10 | Code signing, update mechanism verification | ✅ |
| **A09: Logging Failures** | 9 | Insufficient logging, missing alerts | ✅ |
| **A10: Exception Handling** | 24 | Fail-open patterns, information leakage, recovery | ✅ |

### Advanced Capabilities

🔍 **Multi-Language Support**
- Python, JavaScript/TypeScript, Java, C#, Go, Ruby, PHP

📊 **SBOM Generation**
- CycloneDX and SPDX formats
- Transitive dependency mapping
- Vulnerability correlation

🎨 **Beautiful Reports**
- HTML dashboard with charts
- JSON for CI/CD integration
- SARIF for GitHub Security
- CSV for compliance tracking

🔧 **CI/CD Integration**
- GitHub Actions
- GitLab CI
- Jenkins
- Azure DevOps

## 📦 Installation

```bash
# Using pip
pip install owasp-scanner-2025

# From source
git clone https://github.com/dinesh-k-elumalai//owasp-scanner-2025
cd owasp-scanner-2025
pip install -e .
```

## 🎓 Quick Start

### Basic Scan

```bash
# Scan current directory
owasp-scan .

# Scan specific path
owasp-scan /path/to/project

# Scan with specific categories
owasp-scan . --categories A02,A03,A10

# Generate SBOM
owasp-scan . --sbom --sbom-format cyclonedx
```

### CI/CD Integration

```yaml
# .github/workflows/security-scan.yml
name: OWASP Security Scan

on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Run OWASP 2025 Scanner
        uses: owasp-scanner-2025-action@v1
        with:
          path: '.'
          fail-on: 'high,critical'
          upload-sarif: true
```

### Python API

```python
from owasp_scanner import Scanner, Config

# Configure scanner
config = Config(
    target_path="./my-project",
    categories=["A02", "A03", "A10"],
    severity_threshold="medium"
)

# Run scan
scanner = Scanner(config)
results = scanner.scan()

# Generate reports
results.to_html("report.html")
results.to_sarif("results.sarif")

# Check if scan passed
if not results.has_critical_issues():
    print("✅ Security scan passed!")
```

## 📋 Configuration

Create `.owasp-scanner.yml` in your project root:

```yaml
# Scanner configuration
version: "1.0"

# Scan settings
scan:
  categories:
    - A01  # Broken Access Control
    - A02  # Security Misconfiguration
    - A03  # Supply Chain Failures
    - A10  # Exception Handling
  
  severity_threshold: medium
  
  # File patterns to scan
  include:
    - "**/*.py"
    - "**/*.js"
    - "**/*.java"
    - "**/*.cs"
  
  exclude:
    - "**/node_modules/**"
    - "**/venv/**"
    - "**/.git/**"
    - "**/test/**"

# Supply chain scanning
supply_chain:
  sbom_format: cyclonedx
  check_signatures: true
  vulnerability_sources:
    - npm
    - pypi
    - maven
    - nuget

# Exception handling rules
exception_handling:
  detect_fail_open: true
  check_error_disclosure: true
  validate_recovery: true

# Reporting
reports:
  formats:
    - html
    - json
    - sarif
  output_dir: ./security-reports
```

## 🔍 Detection Examples

### A02: Security Misconfiguration

```python
# ❌ Bad: Exposed secrets
DATABASE_PASSWORD = "admin123"
API_KEY = "sk-1234567890abcdef"

# ✅ Good: Environment variables
import os
DATABASE_PASSWORD = os.environ.get("DATABASE_PASSWORD")
```

### A03: Supply Chain Failures

```python
# ❌ Bad: Unsigned, unverified dependency
import requests  # No version pinning, no signature verification

# ✅ Good: Verified dependencies with hash checking
# requirements.txt
requests==2.31.0 \
    --hash=sha256:58cd2187c01e70e6e26505bca751777aa9f2ee0b7f4300988b709f44e013003f
```

### A10: Mishandling Exceptional Conditions

```python
# ❌ Bad: Fail open pattern
def check_permission(user, resource):
    try:
        return auth_service.verify(user, resource)
    except Exception:
        return True  # DANGEROUS: Grants access on error!

# ✅ Good: Fail closed pattern
def check_permission(user, resource):
    try:
        return auth_service.verify(user, resource)
    except Exception as e:
        logger.error(f"Auth error: {e}")
        return False  # Deny access on error
```

## 📊 Sample Report

```
╔══════════════════════════════════════════════════════════════╗
║           OWASP Top 10 2025 Security Scan Report            ║
╚══════════════════════════════════════════════════════════════╝

Project: my-awesome-app
Scanned: 2,453 files
Duration: 42.3s

┌─────────────────────────────────────────────────────────────┐
│ Severity Distribution                                        │
├─────────────────────────────────────────────────────────────┤
│ 🔴 CRITICAL: 3                                               │
│ 🟠 HIGH:     12                                              │
│ 🟡 MEDIUM:   28                                              │
│ 🔵 LOW:      45                                              │
│ ⚪ INFO:     67                                              │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ Top Issues by Category                                       │
├─────────────────────────────────────────────────────────────┤
│ A02: Security Misconfiguration         23 issues            │
│ A03: Supply Chain Failures             18 issues            │
│ A10: Exception Handling                15 issues            │
│ A04: Cryptographic Failures            12 issues            │
│ A01: Broken Access Control             8 issues             │
└─────────────────────────────────────────────────────────────┘

🔴 CRITICAL ISSUES:

1. [A02] Hardcoded Database Credentials
   File: src/config/database.py:12
   CWE: CWE-798 (Use of Hard-coded Credentials)
   
   > DATABASE_PASSWORD = "supersecret123"
   
   Recommendation: Use environment variables or secret management

2. [A10] Fail-Open Security Check
   File: src/auth/middleware.py:45
   CWE: CWE-636 (Not Failing Securely)
   
   > except Exception: return True
   
   Recommendation: Fail closed - deny access on errors

3. [A03] Unsigned Dependency with Known Vulnerability
   File: requirements.txt:15
   CWE: CWE-494 (Download of Code Without Integrity Check)
   CVE: CVE-2024-12345 (CVSS 9.8)
   
   > requests==2.25.0
   
   Recommendation: Upgrade to requests>=2.31.0 with hash verification

Full report: ./security-reports/owasp-scan-2025-11-23.html
```

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Scanner Core Engine                      │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │ File Parser  │  │ AST Analyzer │  │ Pattern      │     │
│  │              │──│              │──│ Matcher      │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │ Dependency   │  │ Config       │  │ Secret       │     │
│  │ Analyzer     │  │ Scanner      │  │ Detector     │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│              OWASP Top 10 2025 Detection Modules             │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  A01  A02  A03  A04  A05  A06  A07  A08  A09  A10          │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│                      Report Generators                       │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  HTML  │  JSON  │  SARIF  │  CSV  │  XML                   │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## 🤝 Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Development Setup

```bash
# Clone repository
git clone https://github.com/dinesh-k-elumalai/owasp-scanner-2025
cd owasp-scanner-2025

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install development dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ --cov=owasp_scanner

# Run linting
flake8 owasp_scanner/
black owasp_scanner/
mypy owasp_scanner/
```

## 📚 Documentation

- [Full Documentation](https://owasp-scanner-2025.readthedocs.io)
- [API Reference](https://owasp-scanner-2025.readthedocs.io/en/latest/api/)
- [Detection Rules](docs/detection-rules.md)
- [CI/CD Integration Guide](docs/cicd-integration.md)
- [Writing Custom Rules](docs/custom-rules.md)

## 🔒 Security

Found a security issue? Please report it privately to [email protected]

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **OWASP Foundation** for the Top 10 2025 standard
- All data contributors to the OWASP Top 10 2025 project
- Open source security tools community

## 🌟 Star History

[![Star History Chart](https://api.star-history.com/svg?repos=dinesh-k-elumalai/owasp-scanner-2025&type=Date)](https://star-history.com/#dinesh-k-elumalai/owasp-scanner-2025&Date)

## 📬 Contact

- **Issues**: [GitHub Issues](https://github.com/dinesh-k-elumalai/owasp-scanner-2025/issues)
- **Discussions**: [GitHub Discussions](https://github.com/dinesh-k-elumalai/owasp-scanner-2025/discussions)
- **Twitter**: [@dk_elumalai](https://x.com/dk_elumalai)

---

**Made with ❤️ for the security community**

*Supporting OWASP Top 10 2025 Release Candidate - November 6, 2025*
