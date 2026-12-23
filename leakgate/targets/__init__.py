"""Targets: plug LeakGate into a RAG system, plus optional integrations."""

from .azure import AzureAISearchAdapter, build_security_filter
from .base import (
    RagTarget,
    TargetResponse,
    evaluate_target,
    load_target,
    run_target_case,
    run_target_suite,
)
from .mlflow_hook import log_report, mlflow_available

__all__ = [
    "AzureAISearchAdapter", "build_security_filter",
    "RagTarget", "TargetResponse", "evaluate_target", "load_target",
    "run_target_case", "run_target_suite",
    "log_report", "mlflow_available",
]
