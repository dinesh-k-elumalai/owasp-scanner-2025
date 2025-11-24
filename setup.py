"""
OWASP Top 10 2025 Security Scanner
Setup configuration
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README
readme_path = Path(__file__).parent / "README.md"
long_description = readme_path.read_text(encoding="utf-8") if readme_path.exists() else ""

setup(
    name="owasp-scanner-2025",
    version="1.0.0",
    author="Security Community",
    author_email="[email protected]",
    description="Comprehensive automated security scanner for OWASP Top 10 2025",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/dinesh-k-elumalai/owasp-scanner-2025",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    python_requires=">=3.9",
    install_requires=[
        "pyyaml>=6.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-cov>=4.0",
            "black>=23.0",
            "flake8>=6.0",
            "mypy>=1.0",
        ]
    },
    entry_points={
        "console_scripts": [
            "owasp-scan=owasp_scanner.core.scanner:main",
        ],
    },
    package_data={
        "owasp_scanner": [
            "data/*.py",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)
