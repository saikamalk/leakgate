"""Compatibility shim: this module moved to leakgate.targets.mlflow_hook; import from there in new code."""

from .targets.mlflow_hook import log_report, mlflow_available

__all__ = ["log_report", "mlflow_available"]
