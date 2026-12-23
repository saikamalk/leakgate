"""Reporting: turn scored results into text, markdown, and JSON."""

from .diagnosis import diagnose_results
from .report import build_report, render_json, render_markdown, render_text

__all__ = ["build_report", "diagnose_results", "render_json",
           "render_markdown", "render_text"]
