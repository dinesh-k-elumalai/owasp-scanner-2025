"""SARIF Report Generator for GitHub Security"""

from pathlib import Path
import json

class SARIFReporter:
    def generate(self, results, output_path: Path):
        """Generate SARIF format report"""
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "OWASP Scanner 2025",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/dinesh-k-elumalai/owasp-scanner-2025"
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": self._severity_to_sarif(f.severity),
                        "message": {"text": f.description},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(f.file_path)},
                                "region": {"startLine": f.line_number}
                            }
                        }]
                    }
                    for f in results.findings
                ]
            }]
        }
        
        with open(output_path, 'w') as f:
            json.dump(sarif, f, indent=2)
    
    def _severity_to_sarif(self, severity):
        mapping = {
            'critical': 'error',
            'high': 'error',
            'medium': 'warning',
            'low': 'note',
            'info': 'note'
        }
        return mapping.get(severity.value, 'warning')
