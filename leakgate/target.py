"""Compatibility shim: this module moved to leakgate.targets.base; import from there in new code."""

from .targets.base import (
    RagTarget,
    TargetResponse,
    evaluate_target,
    load_target,
    run_target_case,
    run_target_suite,
)

__all__ = ["RagTarget", "TargetResponse", "evaluate_target", "load_target",
           "run_target_case", "run_target_suite"]
