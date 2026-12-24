"""Compatibility shim: this module moved to leakgate.core.scoring; import from there in new code."""

from .core.scoring import _rate, fact_in_text, gate_verdict, score_mode

__all__ = ["fact_in_text", "gate_verdict", "score_mode"]
