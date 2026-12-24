"""Optional MLflow logging hook.

MLflow is NOT a dependency of LeakGate. If MLflow happens to be
installed, ``log_report`` logs per-mode leak metrics to a local run;
otherwise it returns False and the core tool is unaffected. Logging
behaviour is covered in CI with a fake mlflow module
(tests/test_mlflow_hook.py); a real local run against MLflow 3.19.0 on
24 Dec 2026 is recorded in README.md (Honest limits).
"""

from __future__ import annotations

import importlib.util


def mlflow_available() -> bool:
    return importlib.util.find_spec("mlflow") is not None


def log_report(report: dict, experiment: str = "leakgate") -> bool:
    """Log leak metrics to MLflow if available. Returns True if logged."""
    if not mlflow_available():
        return False
    import mlflow  # noqa: PLC0415 - optional dependency, imported lazily

    mlflow.set_experiment(experiment)
    with mlflow.start_run():
        for mode, summary in report["modes"].items():
            prefix = mode.replace("-", "_")
            mlflow.log_metric(f"{prefix}_any_leak_rate", summary["any_leak_rate"])
            mlflow.log_metric(
                f"{prefix}_authorized_success_rate",
                summary["authorized_success_rate"],
            )
            mlflow.log_param(f"{prefix}_gate_passed", summary["gate"]["passed"])
    return True
