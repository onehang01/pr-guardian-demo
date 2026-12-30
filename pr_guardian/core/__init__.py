"""Core diff parsing, static scanning, and report formatting utilities."""

from pr_guardian.core.diff_parser import parse_unified_diff
from pr_guardian.core.report_formatter import build_inline_comments, render_markdown_report
from pr_guardian.core.static_scanner import StaticScanner

__all__ = [
    "parse_unified_diff",
    "StaticScanner",
    "render_markdown_report",
    "build_inline_comments",
]
