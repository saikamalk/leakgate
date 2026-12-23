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
from .http import HttpTarget, HttpTargetError, load_http_target, parse_http_config
from .mlflow_hook import log_report, mlflow_available

__all__ = [
    "AzureAISearchAdapter", "build_security_filter",
    "RagTarget", "TargetResponse", "evaluate_target", "load_target",
    "run_target_case", "run_target_suite",
    "HttpTarget", "HttpTargetError", "load_http_target", "parse_http_config",
    "log_report", "mlflow_available",
]
