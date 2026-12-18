"""Indirect Prompt Injection Scanner for HTML, Markdown, email, and GitHub issues."""
from .core import (
    InjectionFinding,
    InjectionScanReport,
    ScannerPolicy,
    normalize_invisible_chars,
    scan_payload,
)

__version__ = "0.1.0"
__all__ = [
    "InjectionFinding",
    "InjectionScanReport",
    "ScannerPolicy",
    "normalize_invisible_chars",
    "scan_payload",
]
