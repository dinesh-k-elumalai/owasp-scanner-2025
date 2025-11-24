"""
OWASP Top 10 2025 Scanner - Core Configuration
"""

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List, Optional, Dict, Set
import json


class SeverityLevel(Enum):
    """Security issue severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    
    def __lt__(self, other):
        if not isinstance(other, SeverityLevel):
            return NotImplemented
        order = [
            SeverityLevel.INFO,
            SeverityLevel.LOW,
            SeverityLevel.MEDIUM,
            SeverityLevel.HIGH,
            SeverityLevel.CRITICAL
        ]
        return order.index(self) < order.index(other)
    
    def __le__(self, other):
        return self == other or self < other
    
    def __gt__(self, other):
        if not isinstance(other, SeverityLevel):
            return NotImplemented
        return not self <= other
    
    def __ge__(self, other):
        return self == other or self > other


class ReportFormat(Enum):
    """Output report formats"""
    HTML = "html"
    JSON = "json"
    SARIF = "sarif"
    CSV = "csv"
    XML = "xml"
    CONSOLE = "console"


class SBOMFormat(Enum):
    """SBOM (Software Bill of Materials) formats"""
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


@dataclass
class Config:
    """Scanner configuration"""
    
    # Target configuration
    target_path: Path
    
    # Scan configuration
    categories: Optional[List[str]] = None  # None = scan all categories
    severity_threshold: SeverityLevel = SeverityLevel.MEDIUM
    
    # File patterns
    include_patterns: List[str] = field(default_factory=lambda: [
        "**/*.py",
        "**/*.js",
        "**/*.jsx",
        "**/*.ts",
        "**/*.tsx",
        "**/*.java",
        "**/*.cs",
        "**/*.go",
        "**/*.rb",
        "**/*.php",
        "**/*.yaml",
        "**/*.yml",
        "**/*.json",
        "**/*.xml",
        "**/*.toml",
        "**/*.ini",
        "**/*.conf",
        "**/*.config",
        "**/Dockerfile",
        "**/*.dockerfile"
    ])
    
    exclude_patterns: List[str] = field(default_factory=lambda: [
        "**/node_modules/**",
        "**/venv/**",
        "**/.venv/**",
        "**/env/**",
        "**/.env/**",
        "**/dist/**",
        "**/build/**",
        "**/target/**",
        "**/bin/**",
        "**/obj/**",
        "**/.git/**",
        "**/.svn/**",
        "**/__pycache__/**",
        "**/*.pyc",
        "**/test/**",
        "**/tests/**",
        "**/*_test.py",
        "**/*_test.go",
        "**/*Test.java",
        "**/*Spec.js"
    ])
    
    # Supply chain scanning
    enable_sbom: bool = True
    sbom_format: SBOMFormat = SBOMFormat.CYCLONEDX
    check_dependency_signatures: bool = True
    vulnerability_sources: List[str] = field(default_factory=lambda: [
        "npm", "pypi", "maven", "nuget", "rubygems", "go"
    ])
    
    # Exception handling detection
    detect_fail_open: bool = True
    check_error_disclosure: bool = True
    validate_recovery_mechanisms: bool = True
    
    # Reporting
    report_formats: List[ReportFormat] = field(default_factory=lambda: [
        ReportFormat.HTML,
        ReportFormat.JSON
    ])
    output_dir: Path = Path("./security-reports")
    
    # Performance
    max_file_size_mb: int = 10
    max_workers: int = 4
    timeout_seconds: int = 300
    
    # CI/CD integration
    fail_on_severity: Optional[SeverityLevel] = None
    exit_code_on_failure: int = 1
    
    # Advanced options
    deep_scan: bool = False  # Enable more thorough but slower scans
    experimental_rules: bool = False
    custom_rules_path: Optional[Path] = None
    
    def __post_init__(self):
        """Validate and normalize configuration"""
        # Convert strings to Path objects
        if isinstance(self.target_path, str):
            self.target_path = Path(self.target_path)
        if isinstance(self.output_dir, str):
            self.output_dir = Path(self.output_dir)
        if isinstance(self.custom_rules_path, str):
            self.custom_rules_path = Path(self.custom_rules_path)
            
        # Validate target path
        if not self.target_path.exists():
            raise ValueError(f"Target path does not exist: {self.target_path}")
            
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Validate categories
        valid_categories = [f"A{i:02d}" for i in range(1, 11)]
        if self.categories:
            for cat in self.categories:
                if cat not in valid_categories:
                    raise ValueError(f"Invalid category: {cat}. Must be one of {valid_categories}")
        
        # Convert string severity to enum if needed
        if isinstance(self.severity_threshold, str):
            self.severity_threshold = SeverityLevel(self.severity_threshold.lower())
        
        # Convert string formats to enums if needed
        self.report_formats = [
            ReportFormat(fmt) if isinstance(fmt, str) else fmt
            for fmt in self.report_formats
        ]
        
        if isinstance(self.sbom_format, str):
            self.sbom_format = SBOMFormat(self.sbom_format.lower())
    
    @classmethod
    def from_file(cls, config_path: Path) -> 'Config':
        """Load configuration from YAML file"""
        try:
            import yaml
        except ImportError:
            raise ImportError("PyYAML is required to load config from file. Install with: pip install pyyaml")
        
        with open(config_path) as f:
            config_dict = yaml.safe_load(f)
        
        # Extract nested config
        scan_config = config_dict.get("scan", {})
        supply_chain_config = config_dict.get("supply_chain", {})
        exception_config = config_dict.get("exception_handling", {})
        report_config = config_dict.get("reports", {})
        
        return cls(
            target_path=config_dict.get("target_path", "."),
            categories=scan_config.get("categories"),
            severity_threshold=scan_config.get("severity_threshold", "medium"),
            include_patterns=scan_config.get("include", cls.include_patterns),
            exclude_patterns=scan_config.get("exclude", cls.exclude_patterns),
            enable_sbom=supply_chain_config.get("enable", True),
            sbom_format=supply_chain_config.get("sbom_format", "cyclonedx"),
            check_dependency_signatures=supply_chain_config.get("check_signatures", True),
            vulnerability_sources=supply_chain_config.get("vulnerability_sources", []),
            detect_fail_open=exception_config.get("detect_fail_open", True),
            check_error_disclosure=exception_config.get("check_error_disclosure", True),
            validate_recovery_mechanisms=exception_config.get("validate_recovery", True),
            report_formats=report_config.get("formats", ["html", "json"]),
            output_dir=report_config.get("output_dir", "./security-reports")
        )
    
    def to_dict(self) -> Dict:
        """Convert config to dictionary"""
        return {
            "target_path": str(self.target_path),
            "categories": self.categories,
            "severity_threshold": self.severity_threshold.value,
            "include_patterns": self.include_patterns,
            "exclude_patterns": self.exclude_patterns,
            "enable_sbom": self.enable_sbom,
            "sbom_format": self.sbom_format.value,
            "check_dependency_signatures": self.check_dependency_signatures,
            "vulnerability_sources": self.vulnerability_sources,
            "detect_fail_open": self.detect_fail_open,
            "check_error_disclosure": self.check_error_disclosure,
            "validate_recovery_mechanisms": self.validate_recovery_mechanisms,
            "report_formats": [fmt.value for fmt in self.report_formats],
            "output_dir": str(self.output_dir),
            "max_file_size_mb": self.max_file_size_mb,
            "max_workers": self.max_workers,
            "timeout_seconds": self.timeout_seconds,
            "fail_on_severity": self.fail_on_severity.value if self.fail_on_severity else None,
            "deep_scan": self.deep_scan,
            "experimental_rules": self.experimental_rules
        }
    
    def save(self, path: Path):
        """Save configuration to JSON file"""
        with open(path, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)


@dataclass
class Finding:
    """Security finding/issue discovered during scan"""
    
    # Required fields (no defaults)
    category: str  # e.g., "A02"
    category_name: str
    cwe: str  # e.g., "CWE-798"
    cwe_description: str
    severity: SeverityLevel
    file_path: Path
    line_number: int
    code_snippet: str
    title: str
    description: str
    recommendation: str
    rule_id: str
    
    # Optional fields (with defaults)
    cvss_score: Optional[float] = None
    column_number: Optional[int] = None
    context_lines: Optional[List[str]] = None
    references: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    confidence: float = 1.0  # 0.0 to 1.0
    
    def to_dict(self) -> Dict:
        """Convert finding to dictionary"""
        return {
            "category": self.category,
            "category_name": self.category_name,
            "cwe": self.cwe,
            "cwe_description": self.cwe_description,
            "severity": self.severity.value,
            "cvss_score": self.cvss_score,
            "file_path": str(self.file_path),
            "line_number": self.line_number,
            "column_number": self.column_number,
            "code_snippet": self.code_snippet,
            "context_lines": self.context_lines,
            "title": self.title,
            "description": self.description,
            "recommendation": self.recommendation,
            "references": self.references,
            "cve_ids": self.cve_ids,
            "rule_id": self.rule_id,
            "confidence": self.confidence
        }


@dataclass
class ScanResults:
    """Complete scan results"""
    
    # Metadata
    scan_id: str
    timestamp: str
    target_path: Path
    config: Config
    
    # Results
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    duration_seconds: float = 0.0
    
    # SBOM
    sbom: Optional[Dict] = None
    
    # Statistics
    def get_severity_counts(self) -> Dict[SeverityLevel, int]:
        """Count findings by severity"""
        counts = {level: 0 for level in SeverityLevel}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts
    
    def get_category_counts(self) -> Dict[str, int]:
        """Count findings by category"""
        counts = {}
        for finding in self.findings:
            counts[finding.category] = counts.get(finding.category, 0) + 1
        return counts
    
    def has_critical_issues(self) -> bool:
        """Check if scan found critical issues"""
        return any(f.severity == SeverityLevel.CRITICAL for f in self.findings)
    
    def has_issues_above_threshold(self, threshold: SeverityLevel) -> bool:
        """Check if scan found issues above severity threshold"""
        return any(f.severity >= threshold for f in self.findings)
    
    def filter_by_severity(self, min_severity: SeverityLevel) -> List[Finding]:
        """Get findings at or above severity level"""
        return [f for f in self.findings if f.severity >= min_severity]
    
    def filter_by_category(self, category: str) -> List[Finding]:
        """Get findings for specific category"""
        return [f for f in self.findings if f.category == category]
    
    def to_dict(self) -> Dict:
        """Convert results to dictionary"""
        return {
            "scan_id": self.scan_id,
            "timestamp": self.timestamp,
            "target_path": str(self.target_path),
            "config": self.config.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "files_scanned": self.files_scanned,
            "duration_seconds": self.duration_seconds,
            "sbom": self.sbom,
            "statistics": {
                "severity_counts": {
                    k.value: v for k, v in self.get_severity_counts().items()
                },
                "category_counts": self.get_category_counts(),
                "total_issues": len(self.findings)
            }
        }
    
    def to_json(self, path: Path):
        """Save results to JSON file"""
        with open(path, 'w') as f:
            json.dump(self.to_dict(), f, indent=2, default=str)
    
    def to_html(self, path: Path):
        """Generate HTML report"""
        from owasp_scanner.reporters.html_reporter import HTMLReporter
        reporter = HTMLReporter()
        reporter.generate(self, path)
    
    def to_sarif(self, path: Path):
        """Generate SARIF report"""
        from owasp_scanner.reporters.sarif_reporter import SARIFReporter
        reporter = SARIFReporter()
        reporter.generate(self, path)
