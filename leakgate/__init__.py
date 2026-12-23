"""LeakGate: a permission-aware RAG leakage tester.

Attacks a RAG system as different personas (intern, contractor, HR,
finance, legal) and fails the build if restricted facts leak through
retrieval, citations, semantic cache, conversation memory, or slow
permission revocation.
"""

from .engine import MODES, RagSystem, run_case, run_suite
from .scoring import gate_verdict, score_mode
from .target import RagTarget, TargetResponse, evaluate_target, load_target, run_target_suite

__version__ = "0.2.0"
__all__ = [
    "MODES", "RagSystem", "run_case", "run_suite",
    "gate_verdict", "score_mode",
    "RagTarget", "TargetResponse", "evaluate_target", "load_target",
    "run_target_suite", "__version__",
]
