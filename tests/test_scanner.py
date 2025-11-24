"""
Test Suite for OWASP Scanner 2025

Run with: pytest tests/ --cov=owasp_scanner
"""

import pytest
from pathlib import Path
import tempfile

from owasp_scanner import Scanner, Config, SeverityLevel
from owasp_scanner.detectors import A02_misconfiguration, A10_exception_handling


class TestConfig:
    """Test configuration management"""
    
    def test_config_creation(self):
        """Test basic config creation"""
        config = Config(target_path=Path("."))
        assert config.target_path.exists()
        assert config.severity_threshold == SeverityLevel.MEDIUM
    
    def test_config_validation(self):
        """Test config validation"""
        with pytest.raises(ValueError):
            Config(target_path=Path("/nonexistent/path"))
    
    def test_category_validation(self):
        """Test category validation"""
        config = Config(
            target_path=Path("."),
            categories=["A02", "A10"]
        )
        assert "A02" in config.categories
        assert "A10" in config.categories


class TestA10ExceptionHandling:
    """Test A10: Mishandling of Exceptional Conditions detector"""
    
    def test_fail_open_detection(self):
        """Test detection of fail-open patterns"""
        code = """
def check_auth(user):
    try:
        return verify(user)
    except:
        return True  # FAIL OPEN!
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            config = Config(target_path=Path(f.name))
            findings = A10_exception_handling.scan_file(Path(f.name), code, config)
            
            # Should find fail-open pattern
            assert len(findings) > 0
            assert any(f.cwe == "CWE-636" for f in findings)
            assert any(f.severity == SeverityLevel.CRITICAL for f in findings)
            
            Path(f.name).unlink()
    
    def test_info_disclosure_detection(self):
        """Test detection of information disclosure"""
        code = """
def handle_error(e):
    print(f"Error: {e}")  # INFO DISCLOSURE
    return {"error": str(e)}
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            config = Config(target_path=Path(f.name))
            findings = A10_exception_handling.scan_file(Path(f.name), code, config)
            
            # Should find info disclosure
            assert len(findings) > 0
            assert any(f.cwe == "CWE-209" for f in findings)
            
            Path(f.name).unlink()
    
    def test_empty_handler_detection(self):
        """Test detection of empty exception handlers"""
        code = """
try:
    risky_operation()
except:
    pass  # EMPTY HANDLER
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            config = Config(target_path=Path(f.name))
            findings = A10_exception_handling.scan_file(Path(f.name), code, config)
            
            # Should find empty handler
            assert len(findings) > 0
            assert any(f.cwe == "CWE-391" for f in findings)
            
            Path(f.name).unlink()


class TestA02Misconfiguration:
    """Test A02: Security Misconfiguration detector"""
    
    def test_hardcoded_password_detection(self):
        """Test detection of hardcoded passwords"""
        code = """
DATABASE_PASSWORD = "supersecret123"
API_KEY = "sk-1234567890abcdef"
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            config = Config(target_path=Path(f.name))
            findings = A02_misconfiguration.scan_file(Path(f.name), code, config)
            
            # Should find hardcoded secrets
            assert len(findings) >= 2
            assert any(f.cwe == "CWE-798" for f in findings)
            assert any(f.severity == SeverityLevel.CRITICAL for f in findings)
            
            Path(f.name).unlink()
    
    def test_debug_mode_detection(self):
        """Test detection of debug mode"""
        code = """
DEBUG = True
app.debug = True
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            f.flush()
            
            config = Config(target_path=Path(f.name))
            findings = A02_misconfiguration.scan_file(Path(f.name), code, config)
            
            # Should find debug mode
            assert len(findings) >= 1
            assert any(f.cwe == "CWE-16" for f in findings)
            
            Path(f.name).unlink()


class TestScanner:
    """Test main scanner functionality"""
    
    def test_scanner_initialization(self):
        """Test scanner initialization"""
        config = Config(target_path=Path("."))
        scanner = Scanner(config)
        assert scanner.config == config
        assert len(scanner.detectors) > 0
    
    def test_file_discovery(self):
        """Test file discovery"""
        config = Config(target_path=Path("."))
        scanner = Scanner(config)
        files = scanner._discover_files()
        assert len(files) > 0
    
    def test_scan_vulnerable_code(self):
        """Test scanning example vulnerable code"""
        vulnerable_file = Path("examples/vulnerable_code.py")
        
        if vulnerable_file.exists():
            config = Config(
                target_path=vulnerable_file,
                categories=["A02", "A10"]
            )
            scanner = Scanner(config)
            results = scanner.scan()
            
            # Should find multiple issues
            assert len(results.findings) > 0
            assert results.has_critical_issues()
            
            # Check for specific vulnerability types
            severity_counts = results.get_severity_counts()
            assert severity_counts[SeverityLevel.CRITICAL] > 0


class TestReporting:
    """Test report generation"""
    
    def test_json_export(self):
        """Test JSON report generation"""
        config = Config(target_path=Path("."))
        scanner = Scanner(config)
        results = scanner.scan()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            results.to_json(Path(f.name))
            assert Path(f.name).exists()
            Path(f.name).unlink()
    
    def test_html_export(self):
        """Test HTML report generation"""
        config = Config(target_path=Path("."))
        scanner = Scanner(config)
        results = scanner.scan()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
            results.to_html(Path(f.name))
            assert Path(f.name).exists()
            Path(f.name).unlink()


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--cov=owasp_scanner"])
