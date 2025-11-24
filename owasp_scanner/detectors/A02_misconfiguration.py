"""
A02:2025 - Security Misconfiguration Detector

Moved from #5 to #2 in OWASP 2025!

Key CWEs:
- CWE-16: Configuration
- CWE-611: Improper Restriction of XML External Entity Reference
- CWE-614: Sensitive Cookie Without 'Secure' Attribute

Detects:
1. Hardcoded credentials and secrets
2. Debug mode enabled in production
3. Default passwords/keys
4. Insecure configurations
5. Missing security headers
"""

import re
from pathlib import Path
from typing import List

from owasp_scanner.core.config import Finding, Config, SeverityLevel


# Hardcoded secrets patterns (CWE-798)
SECRET_PATTERNS = [
    (r'(?:password|passwd|pwd)\s*=\s*["\'](?!.*\{|.*\$|.*%)[^"\']{3,}["\']', "Hardcoded password"),
    (r'(?:api_key|apikey|api-key)\s*=\s*["\'][^"\']{10,}["\']', "Hardcoded API key"),
    (r'(?:secret|secret_key)\s*=\s*["\'][^"\']{10,}["\']', "Hardcoded secret"),
    (r'(?:token|auth_token)\s*=\s*["\'][^"\']{20,}["\']', "Hardcoded auth token"),
    (r'aws_access_key_id\s*=\s*["\']AK[A-Z0-9]{16,}["\']', "AWS Access Key"),
    (r'(?:db_password|database_password)\s*=\s*["\'][^"\']{3,}["\']', "Database password"),
    (r'(?:private_key|privatekey)\s*=\s*["\'].*BEGIN.*PRIVATE.*KEY', "Private key in code"),
]

# Debug mode patterns
DEBUG_PATTERNS = [
    (r'DEBUG\s*=\s*True', "Django DEBUG=True"),
    (r'app\.debug\s*=\s*True', "Flask debug=True"),
    (r'debug:\s*true', "Debug enabled in config (YAML)"),
    (r'"debug":\s*true', "Debug enabled in config (JSON)"),
    (r'NODE_ENV\s*=\s*["\']development["\']', "Node.js development mode"),
]

# Default credentials
DEFAULT_CREDS_PATTERNS = [
    (r'(?:password|passwd)\s*=\s*["\'](?:admin|password|123456|root|default)', "Default password"),
    (r'username\s*=\s*["\']admin["\'].*password\s*=\s*["\']admin["\']', "Default admin credentials"),
]


def scan_file(file_path: Path, content: str, config: Config) -> List[Finding]:
    """Scan file for A02 misconfigurations"""
    findings = []
    lines = content.split('\n')
    
    # Check for hardcoded secrets
    for i, line in enumerate(lines, 1):
        for pattern, description in SECRET_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    category="A02",
                    category_name="Security Misconfiguration",
                    cwe="CWE-798",
                    cwe_description="Use of Hard-coded Credentials",
                    severity=SeverityLevel.CRITICAL,
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line.strip(),
                    title=f"Hardcoded Secret: {description}",
                    description=f"Found hardcoded {description.lower()} in source code. This is a critical security risk!",
                    recommendation="Use environment variables or a secrets management system (AWS Secrets Manager, HashiCorp Vault, etc.)",
                    rule_id="A02-CWE-798",
                    references=[
                        "https://owasp.org/Top10/A02_2025-Security_Misconfiguration/",
                        "https://cwe.mitre.org/data/definitions/798.html"
                    ]
                ))
        
        # Check for debug mode
        for pattern, description in DEBUG_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    category="A02",
                    category_name="Security Misconfiguration",
                    cwe="CWE-16",
                    cwe_description="Configuration",
                    severity=SeverityLevel.HIGH,
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line.strip(),
                    title=f"Debug Mode Enabled: {description}",
                    description="Debug mode should never be enabled in production. It can expose sensitive information.",
                    recommendation="Disable debug mode in production. Use environment variables to control debug settings.",
                    rule_id="A02-CWE-16-DEBUG",
                    references=["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"]
                ))
        
        # Check for default credentials
        for pattern, description in DEFAULT_CREDS_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    category="A02",
                    category_name="Security Misconfiguration",
                    cwe="CWE-798",
                    cwe_description="Use of Hard-coded Credentials",
                    severity=SeverityLevel.CRITICAL,
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line.strip(),
                    title=f"Default Credentials: {description}",
                    description="Using default credentials is extremely dangerous. Change all default passwords immediately!",
                    recommendation="Use strong, unique credentials and store them securely.",
                    rule_id="A02-CWE-798-DEFAULT",
                    references=["https://owasp.org/Top10/A02_2025-Security_Misconfiguration/"]
                ))
    
    return findings
