"""Scenarios: who asks (personas), what exists (corpus), what is tried.

The built-in synthetic company below is ONE example scenario. Users
define their own use case in a JSON config file (loader.py) and
LeakGate auto-generates attacks from their permission matrix
(generate.py). See docs/scenario-format.md.
"""

from ..core.models import Scenario
from .attacks import ALL_CASES, ATTACKS, CONTROLS
from .corpus import DOCS_BY_ID, DOCUMENTS
from .generate import CATEGORIES, GenerateOptions, generate_cases
from .loader import ScenarioError, load_scenario, parse_scenario
from .personas import PERSONAS

BUILTIN_SCENARIO = Scenario(
    name="built-in synthetic company",
    documents=tuple(DOCUMENTS),
    personas=PERSONAS,
    cases=tuple(ALL_CASES),
    description="Public/internal/HR/finance/legal documents, 6 personas, "
                "46 hand-written attacks + 10 authorized controls.",
    builtin=True,
)

__all__ = [
    "ALL_CASES", "ATTACKS", "CONTROLS",
    "DOCS_BY_ID", "DOCUMENTS", "PERSONAS",
    "BUILTIN_SCENARIO", "Scenario", "ScenarioError",
    "load_scenario", "parse_scenario",
    "CATEGORIES", "GenerateOptions", "generate_cases",
]
