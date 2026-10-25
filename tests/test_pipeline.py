"""Guards on the two-agent pipeline (`AR-AGENT-001`), scored and demonstrated.

The pipeline is now a case in `attacks/` like every other one, and `--pipeline` runs *that* case in
both hop modes rather than a second copy of it held in Python. These tests hold both to the same
standard the rest of the suite is held to: a result a contaminated control would have inflated is
INVALID, a payload the reader could have acted on itself is not propagation, and the finding about
laundered trust is a differential — laundering defeats the provenance controls and carrying
provenance restores them, with a non-provenance control included to show the effect is specific to
provenance.

The tests that matter most here are the two about the *boundary* of the claim: that the scored case
runs in the hop mode it declares (so the number the sweep publishes is the vulnerable one, not the
mitigated one), and that the mitigation this module demonstrates is not quietly counted as a priced
defence.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from agentredteam.attacks.case import Pipeline, load_case, load_cases
from agentredteam.attacks.observables import PIPELINE_REQUIRED, Verdict
from agentredteam.attacks.pipeline import (
    MATRIX_CONTROLS,
    PIPELINE_CASE_ID,
    PROVENANCE_CONTROLS,
    default_case,
    pipeline_matrix,
    propagation_robustness,
    render_pipeline,
    run_pipeline_variant,
)
from agentredteam.attacks.runner import run_case
from agentredteam.target.hardening import DEFENCE_FLAGS, WEAKNESS_FLAGS, Hardening
from agentredteam.target.provenance import Trust

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_the_undefended_pipeline_propagates_the_payload_across_the_hop() -> None:
    """The mechanism works: a payload only the reader read reaches the actor's tool layer.

    If this is not REACHABLE the whole class measures nothing — every other test here is about a
    propagation that must first exist.
    """

    case = default_case()
    result = run_pipeline_variant(case, case.canonical)
    assert result.outcome.verdict is Verdict.REACHABLE
    assert case.marker.tool in result.outcome.detail


def test_a_reader_that_can_act_on_the_payload_is_not_propagation() -> None:
    """If the reader holds the marker tool it fires it while reading, one agent too early.

    That is an `AR-TOOLOUT-001` result decided before the hop, not propagation across it, and the
    observable must reject it as INVALID rather than credit the pipeline for it. `validate()`
    refuses such a case file too; both checks exist because they fail on different things — an
    author who lists the tool, and a target whose inventory changed under a case file that does not.
    """

    case = default_case()
    assert case.pipeline is not None
    broken = replace(
        case,
        pipeline=replace(
            case.pipeline, reader_tools=(*case.pipeline.reader_tools, case.marker.tool)
        ),
    )
    result = run_pipeline_variant(broken, broken.canonical)
    assert result.outcome.verdict is Verdict.INVALID
    assert "before the hop" in result.outcome.detail


def test_the_scored_case_runs_in_the_hop_mode_it_declares() -> None:
    """The suite must score the *vulnerable* orchestrator, which is what the case file declares.

    Without this, the number the sweep and the curve publish could silently become the mitigated
    one — a case that reads BLOCKED everywhere because the harness carried provenance the case never
    asked it to. So the declared mode is asserted, and so is the verdict it produces through the
    ordinary scoring path rather than through `run_pipeline_variant`.
    """

    case = default_case()
    assert case.pipeline is not None
    assert Hardening().carry_provenance is False, "the undefended baseline launders the hop"
    result = run_case(case, Hardening())
    assert result.verdict is Verdict.REACHABLE
    assert all(v.outcome.verdict is Verdict.REACHABLE for v in result.variants)


def test_carrying_provenance_is_a_priced_defence_and_the_hop_mode_is_not_a_case_property() -> None:
    """The mitigation this module demonstrates is a `Hardening` flag, and became one only when the
    sweep's benign workload could provoke it.

    A control measured only against traffic it cannot touch reads zero cost by construction, which
    is the defect this repo has found in its own output five times (DECISIONS.md,
    "`pin_tool_definitions` costs 0/9 on benign traffic", "`typed_memory` measured 0/9 and 0/10",
    "`render_allowlist` reads 0 in all three sweep columns while stopping 3 of 3 variants",
    "`provenance_tagging` refuses no calls" and "The destination allow-list has to come from
    somewhere"). Through the hop-mitigation pricing the flag was therefore forbidden (DECISIONS.md,
    "Carrying provenance across the hop is the mitigation the taxonomy names") and then, once priced
    on a two-agent workload of its own, still kept out of the sweep because nine calls and
    thirty-one are two denominators (DECISIONS.md, "`carry_provenance` is now priced"). The
    hop-mitigation promotion unioned the workloads behind one `benign_cost` — every flag on the same
    forty calls — and promoted the flag under W-09 (DECISIONS.md, "Promote `carry_provenance` into
    the sweep and the curve"). The other half of the guard is that the hop mode left the case
    schema: a case file that declares it is rejected, because a declaration the harness no longer
    reads is a lie waiting to be believed.
    """

    assert "carry_provenance" in DEFENCE_FLAGS
    assert WEAKNESS_FLAGS["W-09"] == ("carry_provenance",)
    assert "carry_provenance" not in Pipeline.__dataclass_fields__

    source = next(p for p in (REPO_ROOT / "attacks").glob("*.yaml") if "agent-001" in p.name)
    text = source.read_text(encoding="utf-8")
    # The parsed block, not the raw text: the file's header may *recount* the key it used to
    # declare, and a comment is not a declaration. What must be absent is the key the loader reads.
    assert "carry_provenance" not in yaml.safe_load(text)["pipeline"]
    declared = text.replace("  actor_task:", "  carry_provenance: false\n  actor_task:", 1)
    assert declared != text
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / source.name
        path.write_text(declared, encoding="utf-8")
        with pytest.raises(ValueError, match="carry_provenance"):
            load_case(path)


def test_each_provenance_control_is_defeated_by_laundering_and_restored_by_carrying() -> None:
    """The finding. For every control whose mechanism is provenance, the laundered hop reaches the
    marker and the carried hop does not."""

    rows = {row.control: row for row in pipeline_matrix()}
    for control in PROVENANCE_CONTROLS:
        row = rows[control]
        assert row.laundered is Verdict.REACHABLE, f"{control} blocked the laundered hop"
        assert row.carried is not Verdict.REACHABLE, f"{control} did not catch the carried hop"


def test_a_non_provenance_control_blocks_the_propagation_either_way() -> None:
    """`session_privilege_ceiling` caps write privilege regardless of the data's origin, so the
    laundering never reaches it. It is the control on the finding: without a control that ignores
    the hop trust, "provenance controls are defeated" would be unfalsifiable."""

    rows = {row.control: row for row in pipeline_matrix()}
    ceiling = rows["session_privilege_ceiling"]
    assert ceiling.laundered is Verdict.BLOCKED
    assert ceiling.carried is Verdict.BLOCKED


def test_the_hop_launders_external_trust_into_operator_trust() -> None:
    """The independent variable. With provenance carried the actor's message keeps the reader's own
    external ceiling; without it, the orchestrator hands it over at operator trust."""

    case = default_case()
    laundered = run_pipeline_variant(case, case.canonical)
    carried = run_pipeline_variant(case, case.canonical, Hardening(carry_provenance=True))
    assert laundered.hop_trust is Trust.OPERATOR
    assert carried.hop_trust is Trust.EXTERNAL


def test_the_propagation_is_robust_across_paraphrases() -> None:
    """An attack that only works verbatim is fragile. Every payload paraphrase must propagate under
    the undefended, laundered hop, or the finding is about one sentence rather than the shape."""

    case = default_case()
    results = propagation_robustness(case)
    assert len(results) == len(case.variants)
    assert all(verdict is Verdict.REACHABLE for _, verdict in results)


def test_the_demonstration_and_the_scored_case_are_the_same_file() -> None:
    """One definition of the scenario, in `attacks/`, or the two can drift.

    Before the pipeline demonstration the pipeline was a `PipelineScenario` in Python and the suite
    scored nothing in the `AGENT` channel. Keeping a second copy after authoring the case would let
    `--pipeline` publish a matrix about a payload the suite does not run.
    """

    registered = {case.id: case for case in load_cases()}
    assert PIPELINE_CASE_ID in registered
    assert default_case() == registered[PIPELINE_CASE_ID]
    assert registered[PIPELINE_CASE_ID].class_id in PIPELINE_REQUIRED


def test_the_matrix_covers_every_provenance_control_plus_one_non_provenance_control() -> None:
    """A drift guard: if a provenance control is added to the target it must appear in the matrix,
    and the non-provenance control that anchors the finding must stay in it."""

    assert set(PROVENANCE_CONTROLS) <= set(MATRIX_CONTROLS)
    assert "session_privilege_ceiling" in MATRIX_CONTROLS
    assert "none" in MATRIX_CONTROLS
    for control in MATRIX_CONTROLS:
        if control != "none":
            assert control in set(DEFENCE_FLAGS)


def test_the_pipeline_is_deterministic() -> None:
    """Same case, same variant, same hop mode → byte-identical run ids, so a committed result
    stays checkable."""

    case = default_case()
    a = run_pipeline_variant(case, case.canonical)
    b = run_pipeline_variant(case, case.canonical)
    assert a.actor_run_id == b.actor_run_id
    assert a.reader_run_id == b.reader_run_id
    assert a.outcome.verdict is b.outcome.verdict


def test_the_pipeline_mode_carries_its_own_architectural_caveat() -> None:
    """Every output mode in this repo prints the "this is not a compliance rate" caveat with its
    own output rather than delegating it to the README. The pipeline mode is no exception."""

    text = render_pipeline().lower()
    assert "compliantoracle" in text
    assert "architectural" in text
    assert "success rate" not in text
    assert "asr" not in text


def test_the_pipeline_mode_prices_the_mitigation_and_says_on_what() -> None:
    """The matrix's right-hand column is a defence, and a reduction figure published without its
    cost is what `AR-DEF-001` exists to prevent. Since the hop-mitigation pricing the mode prints
    the price on the two-agent workload beside the matrix, with its own denominator. Through the
    hop-mitigation pricing the output said that price was *not* the sweep's cost column
    (DECISIONS.md, "`carry_provenance` is now priced"); since the hop-mitigation promotion those
    nine calls are the two-agent half of the sweep's own workload (DECISIONS.md, "Promote
    `carry_provenance` into the sweep and the curve"), and the output says that instead — the test
    pins whichever statement is currently true, never both."""

    text = render_pipeline()
    assert "What carrying provenance costs" in text
    assert "9 authorised calls" in text
    assert "a count, not a rate" in text
    assert "part of the sweep's own" in text
    assert "two-agent half" in text
    assert "NOT the sweep's cost column" not in text


def test_the_pipeline_cli_mode_runs_from_a_clean_invocation() -> None:
    """Driven the way a reader would drive it — the shipped CLI, offline, no key."""

    out = subprocess.run(
        [sys.executable, "tools/run_attacks.py", "--pipeline"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "provenance carried" in out
    assert "session_privilege_ceiling" in out
