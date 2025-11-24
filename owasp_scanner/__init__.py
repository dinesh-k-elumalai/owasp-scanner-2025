"""
OWASP Top 10 2025 Security Scanner

The first comprehensive automated security scanner for OWASP Top 10 2025,
including new categories: Software Supply Chain Failures and 
Mishandling of Exceptional Conditions.
"""

__version__ = "1.0.0"
__author__ = "Security Community"
__license__ = "MIT"

from owasp_scanner.core.config import Config, Finding, ScanResults, SeverityLevel
from owasp_scanner.core.scanner import Scanner

__all__ = [
    'Scanner',
    'Config',
    'Finding',
    'ScanResults',
    'SeverityLevel'
]
