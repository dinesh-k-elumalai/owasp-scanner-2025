"""
OWASP Top 10 2025 Detection Modules

Each module implements detection logic for one OWASP category
"""

from . import (
    A02_misconfiguration,
    A10_exception_handling
)

# Stub imports for other detectors (to be fully implemented)
from owasp_scanner.detectors import stubs

A01_access_control = stubs
A03_supply_chain = stubs
A04_cryptographic = stubs
A05_injection = stubs
A06_insecure_design = stubs
A07_authentication = stubs
A08_integrity = stubs
A09_logging = stubs

__all__ = [
    'A01_access_control',
    'A02_misconfiguration',
    'A03_supply_chain',
    'A04_cryptographic',
    'A05_injection',
    'A06_insecure_design',
    'A07_authentication',
    'A08_integrity',
    'A09_logging',
    'A10_exception_handling'
]
