"""
HTML Report Generator

Generates beautiful, interactive HTML reports with charts and tables
"""

from pathlib import Path
from datetime import datetime
from typing import Dict
import json

from owasp_scanner.core.config import ScanResults, SeverityLevel


class HTMLReporter:
    """Generate HTML security scan reports"""
    
    def generate(self, results: ScanResults, output_path: Path):
        """Generate HTML report"""
        
        html_content = self._generate_html(results)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def _generate_html(self, results: ScanResults) -> str:
        """Generate complete HTML document"""
        
        severity_counts = results.get_severity_counts()
        category_counts = results.get_category_counts()
        
        # Generate severity chart data
        chart_data = {
            'critical': severity_counts[SeverityLevel.CRITICAL],
            'high': severity_counts[SeverityLevel.HIGH],
            'medium': severity_counts[SeverityLevel.MEDIUM],
            'low': severity_counts[SeverityLevel.LOW],
            'info': severity_counts[SeverityLevel.INFO]
        }
        
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OWASP Top 10 2025 Security Scan Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        .header .subtitle {{
            font-size: 1.2em;
            opacity: 0.9;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .summary-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .summary-card h3 {{
            font-size: 0.9em;
            color: #666;
            margin-bottom: 10px;
            text-transform: uppercase;
        }}
        .summary-card .value {{
            font-size: 2em;
            font-weight: bold;
            color: #667eea;
        }}
        .severity-badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: bold;
            margin-right: 10px;
        }}
        .severity-critical {{ background: #dc3545; color: white; }}
        .severity-high {{ background: #fd7e14; color: white; }}
        .severity-medium {{ background: #ffc107; color: #333; }}
        .severity-low {{ background: #17a2b8; color: white; }}
        .severity-info {{ background: #6c757d; color: white; }}
        .section {{
            background: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .section h2 {{
            color: #667eea;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #667eea;
        }}
        .finding {{
            border-left: 4px solid #667eea;
            padding: 15px;
            margin-bottom: 20px;
            background: #f8f9fa;
            border-radius: 4px;
        }}
        .finding.critical {{ border-left-color: #dc3545; }}
        .finding.high {{ border-left-color: #fd7e14; }}
        .finding.medium {{ border-left-color: #ffc107; }}
        .finding h3 {{
            font-size: 1.2em;
            margin-bottom: 10px;
            color: #333;
        }}
        .finding .meta {{
            font-size: 0.9em;
            color: #666;
            margin-bottom: 10px;
        }}
        .finding .code {{
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 4px;
            overflow-x: auto;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            margin: 10px 0;
        }}
        .finding .recommendation {{
            background: #d1ecf1;
            border-left: 4px solid #0c5460;
            padding: 10px;
            margin-top: 10px;
            border-radius: 4px;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background: #667eea;
            color: white;
        }}
        tr:hover {{
            background: #f5f5f5;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ OWASP Top 10 2025 Security Report</h1>
            <div class="subtitle">
                Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} | 
                Target: {results.target_path}
            </div>
        </div>
        
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Files Scanned</h3>
                <div class="value">{results.files_scanned}</div>
            </div>
            <div class="summary-card">
                <h3>Total Issues</h3>
                <div class="value">{len(results.findings)}</div>
            </div>
            <div class="summary-card">
                <h3>Duration</h3>
                <div class="value">{results.duration_seconds:.1f}s</div>
            </div>
            <div class="summary-card">
                <h3>Critical</h3>
                <div class="value" style="color: #dc3545;">{chart_data['critical']}</div>
            </div>
        </div>
        
        <div class="section">
            <h2>Severity Distribution</h2>
            <table>
                <tr>
                    <th>Severity</th>
                    <th>Count</th>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-critical">CRITICAL</span></td>
                    <td>{chart_data['critical']}</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-high">HIGH</span></td>
                    <td>{chart_data['high']}</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-medium">MEDIUM</span></td>
                    <td>{chart_data['medium']}</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-low">LOW</span></td>
                    <td>{chart_data['low']}</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-info">INFO</span></td>
                    <td>{chart_data['info']}</td>
                </tr>
            </table>
        </div>
        
        <div class="section">
            <h2>🔴 Critical & High Severity Issues</h2>
            {self._generate_findings_html(results.filter_by_severity(SeverityLevel.HIGH))}
        </div>
        
        <div class="footer">
            <p>Generated by OWASP Scanner 2025 v1.0.0</p>
            <p>Supporting OWASP Top 10 2025 Release Candidate</p>
        </div>
    </div>
</body>
</html>"""
    
    def _generate_findings_html(self, findings) -> str:
        """Generate HTML for findings list"""
        if not findings:
            return "<p>No issues found at this severity level. ✅</p>"
        
        html_parts = []
        for finding in findings[:20]:  # Limit to top 20 for performance
            severity_class = finding.severity.value
            html_parts.append(f"""
            <div class="finding {severity_class}">
                <h3>
                    <span class="severity-badge severity-{severity_class}">{finding.severity.value.upper()}</span>
                    {finding.title}
                </h3>
                <div class="meta">
                    <strong>{finding.category}: {finding.category_name}</strong> | 
                    {finding.cwe}: {finding.cwe_description} |
                    File: {finding.file_path}:{finding.line_number}
                </div>
                <p>{finding.description}</p>
                <div class="code">{finding.code_snippet}</div>
                <div class="recommendation">
                    <strong>💡 Recommendation:</strong> {finding.recommendation}
                </div>
            </div>
            """)
        
        if len(findings) > 20:
            html_parts.append(f"<p><em>... and {len(findings) - 20} more issues. See JSON report for complete list.</em></p>")
        
        return "\n".join(html_parts)
