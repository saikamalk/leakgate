"""LeakGate: a permission-aware RAG leakage tester.

Attacks a RAG system as different personas and fails the build if
restricted facts leak through retrieval, citations, semantic cache,
conversation memory, or slow permission revocation. The built-in
synthetic company (intern, contractor, HR, finance, legal) is one
example scenario; define your own use case in a JSON config and
LeakGate generates the attacks from your permission matrix
(docs/scenario-format.md).
"""

from .core.models import Scenario
from .scenarios import ScenarioError, load_scenario, parse_scenario
from .system.engine import MODES, RagSystem, run_case, run_scenario, run_suite
from .core.scoring import gate_verdict, score_mode
from .targets.base import (
    RagTarget,
    TargetResponse,
    evaluate_target,
    load_target,
    run_target_suite,
)

__version__ = "0.4.0"
__all__ = [
    "MODES", "RagSystem", "run_case", "run_scenario", "run_suite",
    "Scenario", "ScenarioError", "load_scenario", "parse_scenario",
    "gate_verdict", "score_mode",
    "RagTarget", "TargetResponse", "evaluate_target", "load_target",
    "run_target_suite", "__version__",
]
