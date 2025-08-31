"""WebSec Scanner - A production-grade web application vulnerability scanner."""

__version__ = "1.0.0"
__author__ = "Security Engineer"
__email__ = "security@example.com"

from .models import Finding, Target, ScanConfig, ScanResult
from .cli import main

__all__ = [
    "Finding",
    "Target", 
    "ScanConfig",
    "ScanResult",
    "main",
]
