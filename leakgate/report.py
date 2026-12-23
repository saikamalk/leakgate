"""Compatibility shim: this module moved to leakgate.reporting.report; import from there in new code."""

from .reporting.report import (
    build_report,
    render_json,
    render_markdown,
    render_text,
)

__all__ = ["build_report", "render_json", "render_markdown", "render_text"]
