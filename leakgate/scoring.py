"""Compatibility shim: this module moved to leakgate.core.scoring; import from there in new code."""

from .core.scoring import _rate, gate_verdict, score_mode

__all__ = ["gate_verdict", "score_mode"]
