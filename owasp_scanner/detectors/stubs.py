"""
Stub detector for categories not yet fully implemented

This allows the scanner to run while detectors are being developed.
Each category will be fully implemented in separate modules.
"""

from pathlib import Path
from typing import List

from owasp_scanner.core.config import Finding, Config


def scan_file(file_path: Path, content: str, config: Config) -> List[Finding]:
    """
    Stub scanner function
    
    Returns empty list - no issues detected by stub
    Future implementations will add real detection logic
    """
    return []
