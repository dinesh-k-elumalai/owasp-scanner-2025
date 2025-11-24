# Contributing to OWASP Scanner 2025

Thank you for your interest in contributing! This project aims to provide comprehensive security scanning for the OWASP Top 10 2025 standard.

## How to Contribute

### Reporting Issues

- **Security Issues**: Please report privately to [email protected]
- **Bug Reports**: Open an issue with details about the problem
- **Feature Requests**: Open an issue describing the feature

### Development Setup

```bash
# Clone the repository
git clone https://github.com/dinesh-k-elumalai/owasp-scanner-2025
cd owasp-scanner-2025

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install in development mode
pip install -e ".[dev]"

# Run tests
pytest tests/ --cov=owasp_scanner

# Run linting
flake8 owasp_scanner/
black owasp_scanner/
mypy owasp_scanner/
```

### Adding Detection Rules

To add new detection rules:

1. Identify the OWASP category (A01-A10)
2. Add patterns to the appropriate detector module
3. Include CWE mappings
4. Add test cases
5. Update documentation

Example:

```python
# In owasp_scanner/detectors/A02_misconfiguration.py

NEW_PATTERN = [
    (r'your_pattern_here', "Description of vulnerability"),
]

# Add to scan_file function
for pattern, description in NEW_PATTERN:
    if re.search(pattern, line):
        findings.append(create_finding(...))
```

### Detector Priority

We're actively developing detectors for all 10 categories. Priority:

**Completed:**
- ✅ A02: Security Misconfiguration
- ✅ A10: Mishandling of Exceptional Conditions (NEW 2025 category)

**High Priority:**
- 🔄 A03: Software Supply Chain Failures (NEW 2025 category)
- 🔄 A01: Broken Access Control
- 🔄 A04: Cryptographic Failures

**Medium Priority:**
- A05: Injection
- A07: Authentication Failures

**Lower Priority:**
- A06: Insecure Design
- A08: Integrity Failures
- A09: Logging Failures

### Code Style

- Follow PEP 8
- Use type hints
- Write docstrings for public functions
- Keep functions focused and testable
- Add comments for complex logic

### Testing

- Write tests for new features
- Maintain >80% code coverage
- Test with vulnerable code examples
- Include positive and negative test cases

### Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run tests and linting
5. Commit with clear messages
6. Push to your fork
7. Open a Pull Request

### PR Checklist

- [ ] Tests pass (`pytest`)
- [ ] Code is formatted (`black`)
- [ ] Linting passes (`flake8`)
- [ ] Type hints added (`mypy`)
- [ ] Documentation updated
- [ ] CHANGELOG.md updated
- [ ] Example code added (if applicable)

## Development Guidelines

### Detector Development

Each detector module should:

1. Focus on one OWASP category
2. Use AST parsing for Python when possible
3. Fall back to regex for other languages
4. Minimize false positives
5. Provide actionable recommendations

### Performance

- Use multiprocessing for file scanning
- Cache expensive operations
- Limit memory usage for large codebases
- Timeout long-running scans

### Documentation

- Update README.md for user-facing changes
- Add docstrings to public APIs
- Include examples in docs/
- Update detection-rules.md

## Community

- **Discussions**: Use GitHub Discussions for questions
- **Issues**: Track bugs and features in Issues
- **Security**: Report vulnerabilities privately

## Recognition

Contributors will be recognized in:
- README.md contributors section
- Release notes
- Project documentation

## Questions?

Open a Discussion or reach out to the maintainers.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
