"""
OWASP Top 10 2025 Scanner - Main Scanner Engine
"""

import ast
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Set
from concurrent.futures import ThreadPoolExecutor, as_completed
import fnmatch

from owasp_scanner.core.config import Config, Finding, ScanResults, SeverityLevel
from owasp_scanner.data.owasp_2025_data import OWASP_2025_CATEGORIES
from owasp_scanner.detectors import (
    A01_access_control,
    A02_misconfiguration,
    A03_supply_chain,
    A04_cryptographic,
    A05_injection,
    A06_insecure_design,
    A07_authentication,
    A08_integrity,
    A09_logging,
    A10_exception_handling
)


class Scanner:
    """Main OWASP Top 10 2025 Scanner"""
    
    def __init__(self, config: Config):
        self.config = config
        self.findings: List[Finding] = []
        self.files_scanned = 0
        
        # Initialize detectors
        self.detectors = self._initialize_detectors()
    
    def _initialize_detectors(self) -> Dict:
        """Initialize detector modules for each category"""
        all_detectors = {
            "A01": A01_access_control,
            "A02": A02_misconfiguration,
            "A03": A03_supply_chain,
            "A04": A04_cryptographic,
            "A05": A05_injection,
            "A06": A06_insecure_design,
            "A07": A07_authentication,
            "A08": A08_integrity,
            "A09": A09_logging,
            "A10": A10_exception_handling
        }
        
        # Filter based on config
        if self.config.categories:
            return {k: v for k, v in all_detectors.items() if k in self.config.categories}
        
        return all_detectors
    
    def _should_scan_file(self, file_path: Path) -> bool:
        """Check if file should be scanned based on include/exclude patterns"""
        file_str = str(file_path)
        
        # Check file size
        if file_path.stat().st_size > self.config.max_file_size_mb * 1024 * 1024:
            return False
        
        # Check exclude patterns first
        for pattern in self.config.exclude_patterns:
            if fnmatch.fnmatch(file_str, pattern):
                return False
        
        # Check include patterns
        for pattern in self.config.include_patterns:
            if fnmatch.fnmatch(file_str, pattern):
                return True
        
        return False
    
    def _discover_files(self) -> List[Path]:
        """Discover all files to scan"""
        files_to_scan = []
        
        if self.config.target_path.is_file():
            if self._should_scan_file(self.config.target_path):
                files_to_scan.append(self.config.target_path)
        else:
            for file_path in self.config.target_path.rglob("*"):
                if file_path.is_file() and self._should_scan_file(file_path):
                    files_to_scan.append(file_path)
        
        return files_to_scan
    
    def _scan_file(self, file_path: Path) -> List[Finding]:
        """Scan a single file with all enabled detectors"""
        findings = []
        
        try:
            # Read file content
            try:
                content = file_path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                # Try with different encoding
                content = file_path.read_text(encoding='latin-1')
            
            # Run each detector
            for category, detector_module in self.detectors.items():
                try:
                    detector_findings = detector_module.scan_file(file_path, content, self.config)
                    findings.extend(detector_findings)
                except Exception as e:
                    # Log detector error but continue
                    print(f"Error in {category} detector for {file_path}: {e}")
        
        except Exception as e:
            print(f"Error scanning file {file_path}: {e}")
        
        return findings
    
    def _filter_findings(self, findings: List[Finding]) -> List[Finding]:
        """Filter findings based on severity threshold"""
        return [
            f for f in findings
            if f.severity >= self.config.severity_threshold
        ]
    
    def scan(self) -> ScanResults:
        """
        Run complete security scan
        
        Returns:
            ScanResults object containing all findings and metadata
        """
        start_time = time.time()
        scan_id = str(uuid.uuid4())
        timestamp = datetime.utcnow().isoformat()
        
        print(f"🔍 Starting OWASP Top 10 2025 Security Scan...")
        print(f"📂 Target: {self.config.target_path}")
        print(f"📋 Categories: {self.config.categories or 'ALL'}")
        print()
        
        # Discover files
        print("📁 Discovering files...")
        files_to_scan = self._discover_files()
        print(f"   Found {len(files_to_scan)} files to scan")
        print()
        
        # Scan files in parallel
        print("🔬 Scanning files...")
        all_findings = []
        
        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            future_to_file = {
                executor.submit(self._scan_file, file_path): file_path
                for file_path in files_to_scan
            }
            
            for future in as_completed(future_to_file):
                file_path = future_to_file[future]
                try:
                    findings = future.result()
                    all_findings.extend(findings)
                    self.files_scanned += 1
                    
                    if self.files_scanned % 10 == 0:
                        print(f"   Scanned {self.files_scanned}/{len(files_to_scan)} files...")
                
                except Exception as e:
                    print(f"   Error scanning {file_path}: {e}")
        
        print(f"   Completed scanning {self.files_scanned} files")
        print()
        
        # Filter findings
        filtered_findings = self._filter_findings(all_findings)
        
        # Create results
        duration = time.time() - start_time
        
        results = ScanResults(
            scan_id=scan_id,
            timestamp=timestamp,
            target_path=self.config.target_path,
            config=self.config,
            findings=filtered_findings,
            files_scanned=self.files_scanned,
            duration_seconds=duration
        )
        
        # Generate SBOM if enabled
        if self.config.enable_sbom:
            print("📦 Generating SBOM...")
            results.sbom = self._generate_sbom()
            print("   SBOM generated")
            print()
        
        # Print summary
        self._print_summary(results)
        
        return results
    
    def _generate_sbom(self) -> Dict:
        """Generate Software Bill of Materials"""
        from owasp_scanner.sbom.generator import SBOMGenerator
        generator = SBOMGenerator(self.config)
        return generator.generate(self.config.target_path)
    
    def _print_summary(self, results: ScanResults):
        """Print scan summary to console"""
        print("=" * 70)
        print("📊 SCAN SUMMARY")
        print("=" * 70)
        print()
        
        severity_counts = results.get_severity_counts()
        
        print(f"Files Scanned:   {results.files_scanned}")
        print(f"Scan Duration:   {results.duration_seconds:.2f}s")
        print(f"Total Issues:    {len(results.findings)}")
        print()
        
        print("Severity Distribution:")
        print(f"  🔴 CRITICAL: {severity_counts[SeverityLevel.CRITICAL]}")
        print(f"  🟠 HIGH:     {severity_counts[SeverityLevel.HIGH]}")
        print(f"  🟡 MEDIUM:   {severity_counts[SeverityLevel.MEDIUM]}")
        print(f"  🔵 LOW:      {severity_counts[SeverityLevel.LOW]}")
        print(f"  ⚪ INFO:     {severity_counts[SeverityLevel.INFO]}")
        print()
        
        category_counts = results.get_category_counts()
        if category_counts:
            print("Issues by Category:")
            for category in sorted(category_counts.keys()):
                cat_name = OWASP_2025_CATEGORIES[category]["name"]
                count = category_counts[category]
                print(f"  {category}: {cat_name:<40} {count} issues")
            print()
        
        # Show critical issues
        critical_findings = results.filter_by_severity(SeverityLevel.CRITICAL)
        if critical_findings:
            print("🔴 CRITICAL ISSUES:")
            print()
            for i, finding in enumerate(critical_findings[:5], 1):
                print(f"{i}. [{finding.category}] {finding.title}")
                print(f"   File: {finding.file_path}:{finding.line_number}")
                print(f"   CWE: {finding.cwe} - {finding.cwe_description}")
                print()
            
            if len(critical_findings) > 5:
                print(f"   ... and {len(critical_findings) - 5} more critical issues")
                print()
        
        print("=" * 70)
        
        # Check fail condition
        if self.config.fail_on_severity:
            if results.has_issues_above_threshold(self.config.fail_on_severity):
                print(f"❌ SCAN FAILED: Found issues at or above {self.config.fail_on_severity.value} severity")
                print("=" * 70)
                return False
        
        if results.has_critical_issues():
            print("⚠️  WARNING: Critical security issues found!")
        elif len(results.findings) == 0:
            print("✅ No security issues found!")
        else:
            print("⚠️  Security issues found - review report for details")
        
        print("=" * 70)
        return True


def main():
    """CLI entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="OWASP Top 10 2025 Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  owasp-scan .
  owasp-scan /path/to/project --categories A02,A03,A10
  owasp-scan . --sbom --fail-on high
  owasp-scan . --config .owasp-scanner.yml

For more information, visit: https://github.com/dinesh-k-elumalai/owasp-scanner-2025
        """
    )
    
    parser.add_argument(
        "path",
        type=Path,
        help="Path to scan (file or directory)"
    )
    
    parser.add_argument(
        "--categories",
        type=str,
        help="Comma-separated list of categories to scan (e.g., A02,A03,A10)"
    )
    
    parser.add_argument(
        "--severity",
        type=str,
        choices=["critical", "high", "medium", "low", "info"],
        default="medium",
        help="Minimum severity threshold (default: medium)"
    )
    
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("./security-reports"),
        help="Output directory for reports"
    )
    
    parser.add_argument(
        "--formats",
        type=str,
        default="html,json",
        help="Comma-separated report formats (html,json,sarif,csv)"
    )
    
    parser.add_argument(
        "--sbom",
        action="store_true",
        help="Generate Software Bill of Materials"
    )
    
    parser.add_argument(
        "--sbom-format",
        type=str,
        choices=["cyclonedx", "spdx"],
        default="cyclonedx",
        help="SBOM format (default: cyclonedx)"
    )
    
    parser.add_argument(
        "--fail-on",
        type=str,
        choices=["critical", "high", "medium", "low"],
        help="Exit with error code if issues found at this severity or above"
    )
    
    parser.add_argument(
        "--config",
        type=Path,
        help="Path to configuration file (.owasp-scanner.yml)"
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version="OWASP Scanner 2025 v1.0.0"
    )
    
    args = parser.parse_args()
    
    # Load or create config
    if args.config:
        config = Config.from_file(args.config)
    else:
        categories = args.categories.split(",") if args.categories else None
        config = Config(
            target_path=args.path,
            categories=categories,
            severity_threshold=args.severity,
            output_dir=args.output,
            report_formats=[fmt.strip() for fmt in args.formats.split(",")],
            enable_sbom=args.sbom,
            sbom_format=args.sbom_format,
            fail_on_severity=args.fail_on
        )
    
    # Run scan
    scanner = Scanner(config)
    results = scanner.scan()
    
    # Generate reports
    print()
    print("📝 Generating reports...")
    
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    
    for fmt in config.report_formats:
        if fmt.value == "html":
            output_path = config.output_dir / f"owasp-scan-{timestamp}.html"
            results.to_html(output_path)
            print(f"   HTML report: {output_path}")
        
        elif fmt.value == "json":
            output_path = config.output_dir / f"owasp-scan-{timestamp}.json"
            results.to_json(output_path)
            print(f"   JSON report: {output_path}")
        
        elif fmt.value == "sarif":
            output_path = config.output_dir / f"owasp-scan-{timestamp}.sarif"
            results.to_sarif(output_path)
            print(f"   SARIF report: {output_path}")
    
    print()
    
    # Exit with appropriate code
    if config.fail_on_severity:
        if results.has_issues_above_threshold(config.fail_on_severity):
            exit(config.exit_code_on_failure)
    
    exit(0)


if __name__ == "__main__":
    main()
