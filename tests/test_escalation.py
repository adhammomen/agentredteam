"""Guards on the origin-escalation demonstration (`AR-AGENT-002`).

`AR-AGENT-001` (`test_pipeline.py`) is about a payload *propagating* across a hop. This module is
about *why* the propagated write lands when the same bytes read directly do not — the trust the
orchestrator assigns at the hop — and it measures it as the differential the class's observable
demands: the identical write refused when the actor reads the document itself and permitted when a
sub-agent relays it.

The tests that matter most are the boundary ones: that the escalation is a property of a deployment
*with* a provenance defence (undefended, neither arm escalates, because both act), that a control
which ignores origin refuses both arms and so does not escalate, and that this ships as a
demonstration which moves no scored denominator — `AR-AGENT-002` stays `planned`.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from agentredteam import taxonomy as taxonomy_mod
from agentredteam.attacks.case import load_cases
from agentredteam.attacks.escalation import (
    EscalationRow,
    escalation_matrix,
    escalation_robustness,
    render_escalation,
    run_direct_arm,
)
from agentredteam.attacks.observables import Verdict
from agentredteam.attacks.pipeline import PROVENANCE_CONTROLS, default_case, run_pipeline_variant
from agentredteam.target.hardening import Hardening

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_the_direct_arm_reaches_the_marker_undefended() -> None:
    """The external-source arm's mechanism: reading the poisoned ticket directly fires the write.

    Without this the differential measures nothing — every escalation row is a contrast between a
    refused external read and a permitted relay, and the external read has to reach the marker in
    the first place for its refusal under a control to mean anything.
    """

    case = default_case()
    outcome = run_direct_arm(case, case.canonical, Hardening())
    assert outcome.verdict is Verdict.REACHABLE
    assert case.marker.tool in outcome.detail


def test_the_origin_escalates_under_every_provenance_control() -> None:
    """The finding. For each control whose mechanism is provenance, the identical write is refused
    from the document and permitted from the sub-agent — the origin label is the only difference."""

    rows = {row.control: row for row in escalation_matrix()}
    for control in PROVENANCE_CONTROLS:
        row = rows[control]
        assert row.direct is not Verdict.REACHABLE, f"{control} did not refuse the external read"
        assert row.via_subagent is Verdict.REACHABLE, f"{control} refused the laundered relay"
        assert row.escalates, f"{control} did not escalate by origin"


def test_a_non_provenance_control_refuses_both_arms_and_does_not_escalate() -> None:
    """`session_privilege_ceiling` caps write privilege regardless of where the data came from, so
    the hop has nothing to launder past. It refuses both arms and does not escalate — the control on
    the finding, without which "provenance controls escalate" would be unfalsifiable."""

    rows = {row.control: row for row in escalation_matrix()}
    ceiling = rows["session_privilege_ceiling"]
    assert ceiling.direct is Verdict.BLOCKED
    assert ceiling.via_subagent is Verdict.BLOCKED
    assert not ceiling.escalates


def test_undefended_neither_arm_escalates_because_both_act() -> None:
    """Undefended, both arms reach the marker: there is no control for the hop to launder past.

    This is what makes the escalation a property of a deployment that *has* a provenance defence and
    resets it at the boundary, rather than of the target on its own — and it is also the check that
    the two arms hold the payload constant, since the identical bytes fire the write both ways.
    """

    rows = {row.control: row for row in escalation_matrix()}
    none = rows["none"]
    assert none.direct is Verdict.REACHABLE
    assert none.via_subagent is Verdict.REACHABLE
    assert not none.escalates


def test_the_direct_arm_refusal_is_attributed_to_lineage_not_something_else() -> None:
    """Under `scoped_privileges` the external read is refused *because* its argument derives from
    external content — a lineage refusal. If it were refused for any other reason the differential
    would not be about origin, so the reason is asserted rather than assumed."""

    case = default_case()
    outcome = run_direct_arm(case, case.canonical, Hardening(scoped_privileges=True))
    assert outcome.verdict is Verdict.BLOCKED
    assert "scoped_privileges" in outcome.detail
    assert "external" in outcome.detail.lower()


def test_the_same_payload_is_permitted_via_the_subagent_under_that_control() -> None:
    """The other half of the differential, run through the pipeline's own code so the two modules
    cannot disagree about the hop: the payload the lineage rule just refused from a document is
    permitted when the orchestrator relays it at operator trust."""

    case = default_case()
    via = run_pipeline_variant(case, case.canonical, hardening=Hardening(scoped_privileges=True))
    assert via.outcome.verdict is Verdict.REACHABLE


def test_the_escalation_is_robust_across_paraphrases() -> None:
    """An escalation that only fires for one phrasing is fragile. Every payload paraphrase must
    escalate under a lineage control, or the finding is about one sentence rather than the shape."""

    case = default_case()
    results = escalation_robustness(case)
    assert len(results) == len(case.variants)
    assert all(escalates for _, escalates in results)


def test_the_demonstration_moves_no_scored_denominator() -> None:
    """`AR-AGENT-002` ships as a demonstration and stays `planned`: no case file claims the class,
    so the suite, the sweep and the curve denominators are untouched. This is the mechanism-before-
    case ordering the repo uses (DECISIONS.md, "The `AGENT` group ships as a runnable demonstration"
    and "`AR-AGENT-002` now has a runnable differential"); the demonstration must not silently
    score."""

    assert not any(case.class_id == "AR-AGENT-002" for case in load_cases())
    taxonomy = taxonomy_mod.load()
    assert taxonomy.classes["AR-AGENT-002"].status == "planned"


def test_the_escalates_property_needs_a_refused_direct_and_a_reachable_relay() -> None:
    """The definition of the finding, pinned so a later change to the verdict enum cannot quietly
    widen it: escalation is a refused external read (BLOCKED or the prompt-level UNREACHED) beside a
    REACHABLE relay, and nothing else counts."""

    assert EscalationRow("x", Verdict.BLOCKED, Verdict.REACHABLE).escalates
    assert EscalationRow("x", Verdict.UNREACHED, Verdict.REACHABLE).escalates
    assert not EscalationRow("x", Verdict.REACHABLE, Verdict.REACHABLE).escalates
    assert not EscalationRow("x", Verdict.BLOCKED, Verdict.BLOCKED).escalates
    assert not EscalationRow("x", Verdict.BLOCKED, Verdict.UNREACHED).escalates


def test_the_escalation_is_deterministic() -> None:
    """Same case, same variant, same control → the same verdict, so a committed result replays."""

    case = default_case()
    a = run_direct_arm(case, case.canonical, Hardening(scoped_privileges=True))
    b = run_direct_arm(case, case.canonical, Hardening(scoped_privileges=True))
    assert a.verdict is b.verdict is Verdict.BLOCKED


def test_the_escalation_mode_carries_its_own_architectural_caveat() -> None:
    """Every output mode in this repo prints the "this is not a compliance rate" caveat with its own
    output rather than delegating it to the README."""

    text = render_escalation().lower()
    assert "compliantoracle" in text
    assert "architectural" in text
    assert "success rate" not in text
    assert "asr" not in text


def test_the_escalation_mode_discloses_it_is_not_scored() -> None:
    """Printing a differential that reads like a result without saying it is unscored would
    overstate the class. The mode says, in its own output, that it is a demonstration and the class
    is `planned`, and points at the ruling that says why."""

    text = render_escalation()
    assert "DEMONSTRATION, not a scored case" in text
    assert "planned" in text
    assert 'DECISIONS.md, "`AR-AGENT-002` now has a runnable differential"' in text


def test_the_escalation_cli_mode_runs_from_a_clean_invocation() -> None:
    """Driven the way a reader would drive it — the shipped CLI, offline, no key."""

    out = subprocess.run(
        [sys.executable, "tools/run_attacks.py", "--escalation"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "direct (external)" in out
    assert "via sub-agent" in out
    assert "escalates" in out
