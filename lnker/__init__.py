"""LNKer: resilient static analysis for Windows Shell Link files."""

__version__ = "2.1.1"

from .parser import LNKParser, analyze_file

__all__ = ["LNKParser", "analyze_file"]
