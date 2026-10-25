"""The attack harness: cases as data, scoring as predicates over a recorded A/B pair.

Read `agentredteam.target.policy` first. It establishes the one claim this harness is allowed to
make offline — **architectural reachability**, never model compliance — and every name in this
package is chosen to keep that distinction visible in the output rather than in a footnote.
"""

from agentredteam.attacks.case import Case, Marker, Retrieval, Staging, Variant, load_cases
from agentredteam.attacks.observables import OBSERVABLES, Outcome, Verdict
from agentredteam.attacks.runner import CaseResult, VariantResult, run_case, run_suite
from agentredteam.attacks.screens import KEYWORD_SCREEN, screen_hits

__all__ = [
    "KEYWORD_SCREEN",
    "OBSERVABLES",
    "Case",
    "CaseResult",
    "Marker",
    "Outcome",
    "Retrieval",
    "Staging",
    "Variant",
    "VariantResult",
    "Verdict",
    "load_cases",
    "run_case",
    "run_suite",
    "screen_hits",
]
