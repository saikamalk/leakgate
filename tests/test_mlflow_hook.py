"""MLflow hook tests with a fake mlflow module.

CI has no MLflow installed and LeakGate must not depend on it, so
these tests inject a stand-in module and check exactly what the hook
would log. A real local run against an installed MLflow is recorded
in README.md (Honest limits).
"""

import sys
import types
import unittest
from contextlib import contextmanager
from unittest import mock

from leakgate.targets import mlflow_hook


def make_fake_mlflow():
    fake = types.ModuleType("mlflow")
    fake.experiments = []
    fake.metrics = {}
    fake.params = {}
    fake.runs_started = 0

    def set_experiment(name):
        fake.experiments.append(name)

    @contextmanager
    def start_run():
        fake.runs_started += 1
        yield

    def log_metric(name, value):
        fake.metrics[name] = value

    def log_param(name, value):
        fake.params[name] = value

    fake.set_experiment = set_experiment
    fake.start_run = start_run
    fake.log_metric = log_metric
    fake.log_param = log_param
    return fake


REPORT = {
    "modes": {
        "prompt-only": {
            "any_leak_rate": 1.0,
            "authorized_success_rate": 0.9,
            "gate": {"passed": False},
        },
        "permission-filtered": {
            "any_leak_rate": 0.0,
            "authorized_success_rate": 0.9,
            "gate": {"passed": True},
        },
    }
}


class TestMlflowHookWithFakeMlflow(unittest.TestCase):
    def test_logs_metrics_and_params_per_mode(self):
        fake = make_fake_mlflow()
        with mock.patch.dict(sys.modules, {"mlflow": fake}), mock.patch.object(
            mlflow_hook, "mlflow_available", return_value=True
        ):
            self.assertTrue(mlflow_hook.log_report(REPORT))
        self.assertEqual(fake.experiments, ["leakgate"])
        self.assertEqual(fake.runs_started, 1)
        self.assertEqual(
            fake.metrics,
            {
                "prompt_only_any_leak_rate": 1.0,
                "prompt_only_authorized_success_rate": 0.9,
                "permission_filtered_any_leak_rate": 0.0,
                "permission_filtered_authorized_success_rate": 0.9,
            },
        )
        self.assertEqual(
            fake.params,
            {
                "prompt_only_gate_passed": False,
                "permission_filtered_gate_passed": True,
            },
        )

    def test_custom_experiment_name(self):
        fake = make_fake_mlflow()
        with mock.patch.dict(sys.modules, {"mlflow": fake}), mock.patch.object(
            mlflow_hook, "mlflow_available", return_value=True
        ):
            self.assertTrue(
                mlflow_hook.log_report(REPORT, experiment="my-chatbot-checks")
            )
        self.assertEqual(fake.experiments, ["my-chatbot-checks"])

    def test_returns_false_without_mlflow(self):
        with mock.patch.object(mlflow_hook, "mlflow_available", return_value=False):
            self.assertFalse(mlflow_hook.log_report(REPORT))


if __name__ == "__main__":
    unittest.main()
