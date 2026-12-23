"""Compatibility shim: this module moved to leakgate.reporting.report; import from there in new code."""

from .reporting.diagnosis import diagnose_results
from .reporting.report import (
    build_report,
    render_json,
    render_markdown,
    render_text,
)

__all__ = ["build_report", "diagnose_results", "render_json",
           "render_markdown", "render_text"]
