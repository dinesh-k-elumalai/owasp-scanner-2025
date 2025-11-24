# 🚀 Quick Start Guide - OWASP Scanner 2025

Get up and running in 5 minutes!

## Installation

```bash
# Clone the repository
git clone https://github.com/dinesh-k-elumalai/owasp-scanner-2025
cd owasp-scanner-2025

# Install in development mode
pip install -e .
```

## Basic Usage

### Scan Current Directory

```bash
owasp-scan .
```

### Scan Specific File

```bash
owasp-scan path/to/your/file.py
```

### Scan with Specific Categories

Focus on the NEW 2025 categories:

```bash
owasp-scan . --categories A02,A03,A10
```

- **A02**: Security Misconfiguration (jumped to #2!)
- **A03**: Supply Chain Failures (NEW!)
- **A10**: Exception Handling (NEW!)

### Generate Reports

```bash
# HTML and JSON reports
owasp-scan . --formats html,json

# Add SARIF for GitHub Security
owasp-scan . --formats html,json,sarif

# Generate SBOM
owasp-scan . --sbom --sbom-format cyclonedx
```

### Set Severity Threshold

```bash
# Only show critical and high
owasp-scan . --severity high

# Show all issues
owasp-scan . --severity info
```

## Test the Scanner

Try it on the example vulnerable code:

```bash
owasp-scan examples/vulnerable_code.py
```

**Expected Output**:
```
Files Scanned:   1
Total Issues:    11
🔴 CRITICAL:     8
🟠 HIGH:         1  
🟡 MEDIUM:       2
```

The scanner will detect:
- Hardcoded passwords
- AWS credentials  
- Fail-open security checks
- Information disclosure
- Empty exception handlers

## CI/CD Integration

### GitHub Actions

```yaml
# .github/workflows/security.yml
name: Security Scan

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Run OWASP Scan
        run: |
          pip install owasp-scanner-2025
          owasp-scan . --fail-on high
```

### GitLab CI

```yaml
# .gitlab-ci.yml
security_scan:
  script:
    - pip install owasp-scanner-2025
    - owasp-scan . --fail-on high
  artifacts:
    reports:
      security-reports/*.json
```

## Configuration File

Create `.owasp-scanner.yml` in your project:

```yaml
version: "1.0"

scan:
  categories:
    - A02
    - A03
    - A10
  severity_threshold: medium

reports:
  formats:
    - html
    - json
  output_dir: ./security-reports
```

Then run:

```bash
owasp-scan . --config .owasp-scanner.yml
```

## Python API

Use the scanner programmatically:

```python
from owasp_scanner import Scanner, Config
from pathlib import Path

# Configure
config = Config(
    target_path=Path("."),
    categories=["A02", "A10"],
    severity_threshold="high"
)

# Scan
scanner = Scanner(config)
results = scanner.scan()

# Check results
if results.has_critical_issues():
    print(f"Found {len(results.findings)} issues!")
    
# Generate reports
results.to_html("report.html")
results.to_json("report.json")
```

## Common Use Cases

### 1. Pre-Commit Hook

```bash
# .git/hooks/pre-commit
#!/bin/bash
owasp-scan --fail-on critical
```

### 2. Daily Security Scan

```bash
# crontab
0 9 * * * cd /path/to/project && owasp-scan . --formats json
```

### 3. Docker Integration

```dockerfile
FROM python:3.11
RUN pip install owasp-scanner-2025
COPY . /app
WORKDIR /app
RUN owasp-scan . --fail-on high
```

## Troubleshooting

### Import Error

```bash
# Make sure you're in the right directory
cd owasp-scanner-2025
pip install -e .
```

### No Issues Found

Check that you're scanning the right files:

```bash
# Verify file patterns
owasp-scan . --verbose
```

### False Positives

Adjust severity or exclude patterns in config file.

## Next Steps

1. ⭐ **Star the repository**
2. 📖 Read the full [README.md](README.md)
3. 🤝 Check [CONTRIBUTING.md](CONTRIBUTING.md) to help out
4. 🐛 Report issues on GitHub
5. 💬 Join discussions

## Key Features

✅ **NEW OWASP 2025 Categories**
- A03: Supply Chain Failures
- A10: Mishandling of Exceptional Conditions

✅ **Comprehensive Detection**
- 248 CWEs across 10 categories
- Multi-language support
- AST-based analysis

✅ **Beautiful Reports**
- HTML with charts
- JSON for CI/CD
- SARIF for GitHub

✅ **Production Ready**
- Tested on real code
- Low false positives
- Fast scanning

## Support

- **Issues**: https://github.com/dinesh-k-elumalai/owasp-scanner-2025/issues
- **Discussions**: https://github.com/dinesh-k-elumalai/owasp-scanner-2025/discussions
- **Email**: [email protected]

---

**Happy Scanning! 🛡️**

*Supporting OWASP Top 10 2025 Release Candidate*
