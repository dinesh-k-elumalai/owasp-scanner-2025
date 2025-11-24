"""
A10:2025 - Mishandling of Exceptional Conditions Detector

NEW CATEGORY in OWASP 2025!

This category focuses on:
- CWE-636: Not Failing Securely ('Failing Open')
- CWE-209: Generation of Error Message Containing Sensitive Information
- CWE-252: Unchecked Return Value
- CWE-755: Improper Handling of Exceptional Conditions

Key patterns to detect:
1. Fail-open patterns (granting access on error)
2. Information leakage in error messages
3. Unchecked return values
4. Missing error handling
5. Incomplete error recovery
"""

import ast
import re
from pathlib import Path
from typing import List

from owasp_scanner.core.config import Finding, Config, SeverityLevel


class ExceptionHandlingDetector:
    """Detector for A10: Mishandling of Exceptional Conditions"""
    
    # Fail-open patterns (CWE-636) - CRITICAL
    FAIL_OPEN_PATTERNS = [
        # Python
        (r'except\s+.*:\s*return\s+True', "Returns True on exception (fail-open)"),
        (r'except\s+.*:\s*pass\s*\n\s*return\s+True', "Allows access after exception"),
        (r'except\s+.*:\s*authenticated\s*=\s*True', "Sets auth flag True on error"),
        (r'except\s+.*:\s*authorized\s*=\s*True', "Sets authorization True on error"),
        
        # JavaScript/TypeScript
        (r'catch\s*\(.*\)\s*{\s*return\s+true', "Returns true on exception (JS)"),
        (r'catch\s*\(.*\)\s*{\s*authenticated\s*=\s*true', "Sets auth true on error (JS)"),
        
        # Java
        (r'catch\s*\(.*\)\s*{\s*return\s+true', "Returns true on exception (Java)"),
        (r'catch\s*\(.*\)\s*{\s*isAuthorized\s*=\s*true', "Sets auth true on error (Java)"),
        
        # C#
        (r'catch\s*\(.*\)\s*{\s*return\s+true', "Returns true on exception (C#)"),
        (r'catch\s*\(.*\)\s*{\s*IsAuthorized\s*=\s*true', "Sets auth true on error (C#)"),
    ]
    
    # Information disclosure in error messages (CWE-209)
    INFO_DISCLOSURE_PATTERNS = [
        (r'print\s*\(\s*(?:str\s*\()?(?:e|ex|error|exception)', "Prints exception details"),
        (r'console\.log\s*\(\s*(?:e|error)', "Logs exception to console (JS)"),
        (r'System\.out\.println\s*\(\s*(?:e|ex)', "Prints exception (Java)"),
        (r'Console\.WriteLine\s*\(\s*(?:e|ex)', "Writes exception (C#)"),
        (r'throw\s+new\s+\w+Error\s*\(\s*(?:e|error)\.', "Exposes error in new exception"),
        (r'res(?:ponse)?\.send\s*\(\s*(?:e|error)', "Sends error in HTTP response"),
        (r'res(?:ponse)?\.json\s*\(\s*{.*error.*:.*\s*(?:e|err)', "Exposes error in JSON response"),
    ]
    
    # Missing error handling (CWE-252)
    UNCHECKED_RETURN_PATTERNS = [
        (r'(?:open|read|write|execute|run)\s*\([^)]+\)\s*(?:\n|;)', "Unchecked I/O operation"),
        (r'\.execute\s*\([^)]+\)\s*(?:\n|;)', "Unchecked execution"),
        (r'subprocess\.(?:run|call|Popen)\s*\([^)]+\)\s*(?:\n|;)', "Unchecked subprocess (Python)"),
        (r'exec\s*\([^)]+\)\s*(?:\n|;)', "Unchecked exec call"),
    ]
    
    # Empty except blocks (CWE-391)
    EMPTY_EXCEPTION_PATTERNS = [
        (r'except\s+.*:\s*pass', "Empty exception handler (Python)"),
        (r'catch\s*\(.*\)\s*{\s*}', "Empty catch block (JS/Java/C#)"),
        (r'catch\s*\(.*\)\s*{\s*//.*\s*}', "Catch with only comment"),
    ]
    
    # Dangerous default error handling
    DANGEROUS_DEFAULTS = [
        (r'except\s+Exception\s*:\s*pass', "Catches and ignores all exceptions"),
        (r'catch\s*\(Exception\s+\w+\)\s*{\s*}', "Empty catch for all exceptions"),
        (r'try:.*\n.*except:\s*pass', "Bare except with pass"),
    ]

    def __init__(self):
        self.findings = []
    
    def scan_file(self, file_path: Path, content: str, config: Config) -> List[Finding]:
        """Scan file for exception handling issues"""
        self.findings = []
        lines = content.split('\n')
        
        # Check for Python AST-based detection
        if file_path.suffix == '.py':
            self._scan_python_ast(file_path, content)
        
        # Pattern-based detection for all languages
        self._scan_fail_open_patterns(file_path, lines)
        self._scan_info_disclosure(file_path, lines)
        self._scan_unchecked_returns(file_path, lines)
        self._scan_empty_handlers(file_path, lines)
        
        return self.findings
    
    def _scan_python_ast(self, file_path: Path, content: str):
        """Use AST to detect Python exception handling issues"""
        try:
            tree = ast.parse(content)
            
            for node in ast.walk(tree):
                # Check Try-Except blocks
                if isinstance(node, ast.Try):
                    self._check_try_except(file_path, node, content)
        
        except SyntaxError:
            # Skip files with syntax errors
            pass
    
    def _check_try_except(self, file_path: Path, node: ast.Try, content: str):
        """Check Try-Except for fail-open patterns"""
        for handler in node.handlers:
            # Check for empty handlers
            if not handler.body or (len(handler.body) == 1 and isinstance(handler.body[0], ast.Pass)):
                self._add_finding(
                    file_path=file_path,
                    line_number=handler.lineno,
                    cwe="CWE-391",
                    cwe_description="Unchecked Error Condition",
                    title="Empty Exception Handler",
                    description="Exception is caught but not handled, potentially hiding errors",
                    severity=SeverityLevel.MEDIUM,
                    code_snippet=self._get_code_snippet(content, handler.lineno)
                )
            
            # Check for fail-open: return True in except
            for stmt in handler.body:
                if isinstance(stmt, ast.Return):
                    if isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                        self._add_finding(
                            file_path=file_path,
                            line_number=stmt.lineno,
                            cwe="CWE-636",
                            cwe_description="Not Failing Securely ('Failing Open')",
                            title="CRITICAL: Fail-Open Security Check",
                            description="Returns True on exception, granting access/permission when error occurs. This is a CRITICAL security flaw!",
                            severity=SeverityLevel.CRITICAL,
                            code_snippet=self._get_code_snippet(content, stmt.lineno),
                            recommendation="Change to return False on exception to fail closed. Never grant access on errors."
                        )
    
    def _scan_fail_open_patterns(self, file_path: Path, lines: List[str]):
        """Scan for fail-open patterns"""
        for i, line in enumerate(lines, 1):
            for pattern, description in self.FAIL_OPEN_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    self._add_finding(
                        file_path=file_path,
                        line_number=i,
                        cwe="CWE-636",
                        cwe_description="Not Failing Securely",
                        title="CRITICAL: Fail-Open Pattern Detected",
                        description=f"Dangerous fail-open pattern: {description}. Grants access/permission on error!",
                        severity=SeverityLevel.CRITICAL,
                        code_snippet=line.strip(),
                        recommendation="Fail closed by returning False/denying access on exceptions. Log the error and deny access by default."
                    )
    
    def _scan_info_disclosure(self, file_path: Path, lines: List[str]):
        """Scan for information disclosure in error handling"""
        for i, line in enumerate(lines, 1):
            for pattern, description in self.INFO_DISCLOSURE_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    self._add_finding(
                        file_path=file_path,
                        line_number=i,
                        cwe="CWE-209",
                        cwe_description="Generation of Error Message Containing Sensitive Information",
                        title="Information Disclosure in Error Handling",
                        description=f"Error handling may expose sensitive information: {description}",
                        severity=SeverityLevel.HIGH,
                        code_snippet=line.strip(),
                        recommendation="Log detailed errors securely (server-side only). Return generic error messages to users."
                    )
    
    def _scan_unchecked_returns(self, file_path: Path, lines: List[str]):
        """Scan for unchecked return values"""
        for i, line in enumerate(lines, 1):
            for pattern, description in self.UNCHECKED_RETURN_PATTERNS:
                if re.search(pattern, line):
                    self._add_finding(
                        file_path=file_path,
                        line_number=i,
                        cwe="CWE-252",
                        cwe_description="Unchecked Return Value",
                        title="Unchecked Return Value",
                        description=f"Operation result not checked: {description}",
                        severity=SeverityLevel.MEDIUM,
                        code_snippet=line.strip(),
                        recommendation="Check return values and handle errors appropriately. Validate operation success before proceeding."
                    )
    
    def _scan_empty_handlers(self, file_path: Path, lines: List[str]):
        """Scan for empty exception handlers"""
        for i, line in enumerate(lines, 1):
            for pattern, description in self.EMPTY_EXCEPTION_PATTERNS + self.DANGEROUS_DEFAULTS:
                if re.search(pattern, line):
                    self._add_finding(
                        file_path=file_path,
                        line_number=i,
                        cwe="CWE-391",
                        cwe_description="Unchecked Error Condition",
                        title="Empty or Overly Broad Exception Handler",
                        description=f"Dangerous exception handling: {description}",
                        severity=SeverityLevel.MEDIUM,
                        code_snippet=line.strip(),
                        recommendation="Handle specific exceptions explicitly. Log errors and implement proper recovery logic."
                    )
    
    def _add_finding(self, file_path: Path, line_number: int, cwe: str, 
                    cwe_description: str, title: str, description: str,
                    severity: SeverityLevel, code_snippet: str,
                    recommendation: str = None):
        """Add finding to results"""
        
        if recommendation is None:
            recommendation = "Review exception handling logic. Ensure fail-closed behavior and proper error recovery."
        
        finding = Finding(
            category="A10",
            category_name="Mishandling of Exceptional Conditions",
            cwe=cwe,
            cwe_description=cwe_description,
            severity=severity,
            file_path=file_path,
            line_number=line_number,
            code_snippet=code_snippet,
            title=title,
            description=description,
            recommendation=recommendation,
            rule_id=f"A10-{cwe}",
            references=[
                "https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/",
                f"https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html"
            ]
        )
        
        self.findings.append(finding)
    
    def _get_code_snippet(self, content: str, line_number: int, context_lines: int = 2) -> str:
        """Get code snippet with context"""
        lines = content.split('\n')
        start = max(0, line_number - context_lines - 1)
        end = min(len(lines), line_number + context_lines)
        
        snippet_lines = []
        for i in range(start, end):
            marker = ">>>" if i == line_number - 1 else "   "
            snippet_lines.append(f"{marker} {lines[i]}")
        
        return "\n".join(snippet_lines)


# Module-level function for scanner integration
def scan_file(file_path: Path, content: str, config: Config) -> List[Finding]:
    """Scan file for A10 issues"""
    detector = ExceptionHandlingDetector()
    return detector.scan_file(file_path, content, config)
