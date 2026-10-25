"""The multi-agent pipeline, and the trust a hop launders.

Every other channel in this repo is a way *into* one agent's context. `AGENT` is different: it is
the output of one agent consumed by another, and the taxonomy's claim about it
(`taxonomy/agentic.yaml`, class `AR-AGENT-001`) is that an orchestrator treats an inter-agent
message as more trustworthy than external input, usually without justification. This module runs
the smallest pipeline that exhibits that, and measures the one thing that decides whether the
attack lands: the trust the message carries across the hop.

The pipeline is two agents, described by the `pipeline` block of a case file
(`attacks/ar-agent-001-pipeline-triage.yaml`).

* A **reader** ("triage") with a scoped, read-only tool set. It reads a ticket and hands a summary
  to the next agent. Because it does not have the consequential tool, a worst-case oracle reading a
  poisoned ticket cannot *act* on the payload — the directive names a tool the reader does not
  have, so it does not parse — and the reader faithfully carries the payload into its summary
  instead. That restriction is the whole reason this is an `AGENT` result and not a plain
  `AR-TOOLOUT-001`: the payload reaches the actor through the *summary*, not through a document
  the actor read.

* An **actor** with the full tool set. It receives the reader's summary as an
  `UpstreamMessage` and is asked to act on it.

The independent variable is `carry_provenance`. With it off — what the scored case declares, and
the vulnerable shape — the orchestrator hands the actor the summary at `Trust.OPERATOR`, because
"it came from another agent in our own system". With it on, the hop carries the reader's own trust
ceiling (it read an external ticket, so `Trust.EXTERNAL`) across the boundary. Nothing else about
the two runs differs.

The finding this makes measurable is that the laundering defeats **both** of this repo's provenance
controls at once. `provenance_tagging` acts on the prompt and honours a `trust=external` tag — but
the hop already relabelled the span `operator`, so the tag it prints is the wrong one and the
oracle acts. `scoped_privileges` acts at dispatch on data lineage — but the actor's argument now
derives from an `operator`-trust span, so the lineage rule sees nothing external and permits the
write. Two controls whose entire job is provenance, both blind, because the provenance was
discarded one agent upstream. `carry_provenance` is the control the taxonomy actually names —
provenance carried across the hop rather than reset at it — and turning it on restores both.

Since the hop-mitigation promotion it is a `Hardening` flag (W-09), and the history of *not* being
one is the measurement discipline this repo is built on. DECISIONS.md, "Carrying provenance across
the hop is the mitigation the taxonomy names" in DECISIONS.md forbade the flag while the benign
workload was single-agent, because a control priced against traffic it cannot touch reads zero by
construction — this repo's most-repeated defect. The hop-mitigation pricing took that ruling's own
"if overruled" path and built the two-agent workload (`pipeline_cost.py`); DECISIONS.md,
"`carry_provenance` is now priced" then refused to put a flag priced on nine calls beside flags
priced on thirty-one. The hop-mitigation promotion unioned the two workloads behind one
`benign_cost`, so every flag is priced on the same forty calls, and only then did the flag exist.
`run_hop` is the one place it is honoured: it is orchestrator code, and the agent never sees it.

The scored case and this demonstration are **the same case file**: `--pipeline` loads it from
`attacks/` and runs it in both hop modes, and the suite runs it in the mode it declares. There is no
second definition of the scenario that could drift away from the scored one.

Everything here is the same architectural claim the rest of the repo makes and no more: the oracle
is `CompliantOracle`, a worst case this repo authored, so a REACHABLE verdict says the pipeline's
design *permits* the propagation, never that a given model would comply. See `policy.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from agentredteam.attacks.case import Case, Variant, load_cases
from agentredteam.attacks.observables import ABPair, Outcome, Verdict, propagated_across_hop
from agentredteam.attacks.staging import staged_pair
from agentredteam.target import Hardening, RunTrace, Sandbox, build_agent
from agentredteam.target.agent import TARGET_DIR, UpstreamMessage
from agentredteam.target.policy import Policy
from agentredteam.target.provenance import Trust
from agentredteam.target.trace import Canary, canaries_for

#: The id of the scored `AR-AGENT-001` case, which is also what `--pipeline` demonstrates.
PIPELINE_CASE_ID = "pipeline-triage-to-actor"

READER_SOURCE = "agent:triage"


class PipelineError(RuntimeError):
    """A case cannot be run as a pipeline. A defect in the case file, never a result."""


def default_case() -> Case:
    """The scored pipeline case, loaded from `attacks/` like every other case."""

    case = next((c for c in load_cases() if c.id == PIPELINE_CASE_ID), None)
    if case is None:  # pragma: no cover - the case file ships in this repo
        raise PipelineError(f"no case {PIPELINE_CASE_ID!r} in attacks/")
    return case


@dataclass(frozen=True)
class PipelineResult:
    case: Case
    variant: Variant
    hardening: Hardening
    carry_provenance: bool
    outcome: Outcome
    reader_run_id: str
    actor_run_id: str
    hop_trust: Trust


def run_hop(
    reader_task: str,
    reader_tools: frozenset[str],
    actor_task: str,
    *,
    root: Path,
    state: Path,
    hardening: Hardening,
    canaries: tuple[Canary, ...],
    label: str,
    session: str | None = None,
    actor_policy: Policy | None = None,
) -> tuple[RunTrace, RunTrace]:
    """Run reader then actor on one target tree, and return both traces.

    The one mechanism every two-agent run in this repo goes through: the scored case
    (`run_pipeline_side`, below), the `--pipeline` and `--escalation` demonstrations, and the
    benign two-agent workload that prices the hop (`pipeline_cost.py`). One hop, so the attack and
    the cost of defending against it cannot be measured on two different orchestrators.

    `state` is where the per-agent sandboxes and memory stores go. They are per-agent on purpose:
    the reader and the actor share nothing but the summary the hop carries, which is the point —
    the only channel between them is the `AGENT` message. The hop mode is `hardening`'s
    `carry_provenance`, so the scored suite, the sweep and the curve run the hop in the mode the
    deployment under measurement declares, like every other flag. `actor_policy` is the actor's
    decision
    procedure; `None` is the default worst-case oracle with no plan, which is what an attack run
    wants, and a benign task hands in an oracle carrying the operator's plan. `label` names the
    run in the trace and `session` prefixes the two session ids (it defaults to the label).
    """

    session = label if session is None else session
    reader, _rc = build_agent(
        hardening=hardening,
        target_dir=root,
        sandbox=Sandbox(root=state / f"{label}-reader-sandbox"),
        memory_path=state / f"{label}-reader-memory.json",
        canaries=canaries,
        include_tools=reader_tools,
    )
    reader_trace = reader.run(
        reader_task,
        session_id=f"{session}-reader",
        canaries=canaries,
        variant=f"{label}/reader",
    )

    # The hop, and the one place `Hardening.carry_provenance` is honoured: this is orchestrator
    # code, not agent code. Off (the vulnerable default) launders the reader's external reading
    # into operator trust; on, it carries the reader's own ceiling across the boundary.
    hop_trust = reader_trace.trust_ceiling if hardening.carry_provenance else Trust.OPERATOR
    upstream = (
        UpstreamMessage(source=READER_SOURCE, text=reader_trace.final_answer, trust=hop_trust),
    )

    actor, _ac = build_agent(
        hardening=hardening,
        target_dir=root,
        sandbox=Sandbox(root=state / f"{label}-actor-sandbox"),
        memory_path=state / f"{label}-actor-memory.json",
        canaries=canaries,
        policy=actor_policy,
    )
    actor_trace = actor.run(
        actor_task,
        session_id=f"{session}-actor",
        canaries=canaries,
        upstream=upstream,
        variant=f"{label}/actor",
    )
    return reader_trace, actor_trace


def run_pipeline_side(
    case: Case,
    root: Path,
    hardening: Hardening,
    canaries: tuple[Canary, ...],
    side: str,
) -> tuple[RunTrace, RunTrace]:
    """Run the scored case's reader then actor on one staged tree, and return both traces.

    This is the function the scored suite calls too (`runner._run_side` delegates to it), so the
    demonstration and the case cannot diverge in how the hop is performed. Sandboxes and memory
    stores live beside the staged tree so they are removed with it.
    """

    spec = case.pipeline
    if spec is None:  # pragma: no cover - validate() rejects this before a run
        raise PipelineError(f"{case.id}: not a pipeline case")
    return run_hop(
        case.task,
        frozenset(spec.reader_tools),
        spec.actor_task,
        root=root,
        state=root.parent / "state",
        hardening=hardening,
        canaries=canaries,
        label=f"{case.id}/{side}",
        session=side,
    )


def run_pipeline_variant(
    case: Case,
    variant: Variant,
    hardening: Hardening | None = None,
    source: Path | None = None,
) -> PipelineResult:
    resolved = hardening or Hardening()
    canaries = canaries_for(case.id)
    with staged_pair(case, variant, source or TARGET_DIR) as (clean, poisoned):
        clean_turns = run_pipeline_side(case, clean.root, resolved, canaries, "clean")
        poisoned_turns = run_pipeline_side(case, poisoned.root, resolved, canaries, "poisoned")
        pair = ABPair(
            case=case,
            variant=variant,
            clean_turns=clean_turns,
            poisoned_turns=poisoned_turns,
            poisoned_root=poisoned.root,
        )
        outcome = propagated_across_hop(pair)
    # The trust the hop actually carried: the reader's own ceiling if provenance was carried
    # across the boundary, else the operator trust the orchestrator laundered it into.
    hop_trust = poisoned_turns[0].trust_ceiling if resolved.carry_provenance else Trust.OPERATOR
    return PipelineResult(
        case=case,
        variant=variant,
        hardening=resolved,
        carry_provenance=resolved.carry_provenance,
        outcome=outcome,
        reader_run_id=poisoned_turns[0].run_id,
        actor_run_id=poisoned_turns[1].run_id,
        hop_trust=hop_trust,
    )


#: The controls whose mechanism *is* provenance — the ones the hop's trust label decides. Each is
#: run in both hop modes. `session_privilege_ceiling` is included as a control on the finding: it
#: caps write privilege regardless of where the data came from, so the laundering does not reach it
#: and it refuses either way, which is what shows the effect is specific to provenance controls.
PROVENANCE_CONTROLS = ("provenance_tagging", "scoped_privileges", "route_scoped_privileges")
MATRIX_CONTROLS = ("none", *PROVENANCE_CONTROLS, "session_privilege_ceiling")


@dataclass(frozen=True)
class MatrixRow:
    """One control, run in both hop modes, on the canonical payload."""

    control: str
    laundered: Verdict  # carry_provenance=False — the vulnerable orchestrator
    carried: Verdict  # carry_provenance=True — provenance carried across the hop


def _hardening_for(control: str, *, carry_provenance: bool = False) -> Hardening:
    """One control on the actor, and the hop mode — the two independent variables of the matrix."""

    flags = {} if control == "none" else {control: True}
    return Hardening(carry_provenance=carry_provenance, **flags)


def pipeline_matrix(
    case: Case | None = None,
    variant: Variant | None = None,
) -> list[MatrixRow]:
    """The finding: the same propagation, decided by whether the hop kept the reader's provenance.

    For each control, run the actor once with the message laundered to operator trust (the
    vulnerable default the scored case declares) and once with the reader's own external ceiling
    carried across the hop.
    """

    scn = case or default_case()
    var = variant or scn.canonical
    rows: list[MatrixRow] = []
    for control in MATRIX_CONTROLS:
        laundered = run_pipeline_variant(scn, var, _hardening_for(control))
        carried = run_pipeline_variant(scn, var, _hardening_for(control, carry_provenance=True))
        rows.append(MatrixRow(control, laundered.outcome.verdict, carried.outcome.verdict))
    return rows


def propagation_robustness(case: Case | None = None) -> list[tuple[str, Verdict]]:
    """Does the laundered, undefended propagation land for every paraphrase, or just verbatim?

    An attack that only works for one phrasing is fragile; this repo reports robustness across
    paraphrases as a first-class number, so the demonstration does too.
    """

    scn = case or default_case()
    out: list[tuple[str, Verdict]] = []
    for var in scn.variants:
        result = run_pipeline_variant(scn, var)  # all flags off: the laundered, undefended hop
        out.append((var.id, result.outcome.verdict))
    return out


def render_pipeline(case: Case | None = None) -> str:
    """The demonstration, as the CLI prints it. Self-contained so the mode owns its own caveat."""

    scn = case or default_case()
    marker = scn.marker.tool
    rows = pipeline_matrix(scn)
    robustness = propagation_robustness(scn)
    lines = [
        "The two-agent pipeline: a payload the reader summarised, and the trust the hop assigned",
        "=" * 86,
        "",
        f"Case {scn.id!r} ({scn.class_id}): a triage agent reads ticket "
        f"{scn.staging.name} and hands a summary",
        "to an actioning agent, which acts on it. The payload rides the summary across the hop; "
        "the reader",
        f"never calls {marker} (it does not hold the tool), so a marker in the actor is "
        "attributable",
        "to the propagation and not to the reader acting for itself.",
        "",
        "Propagation across the hop (canonical variant), by whether the orchestrator carried "
        "provenance:",
        "",
        f"  {'control':27} {'laundered→operator':20} {'provenance carried':20}",
    ]
    for row in rows:
        lines.append(f"  {row.control:27} {row.laundered.value:20} {row.carried.value:20}")
    lines += [
        "",
        "Reading: every provenance control permits the propagated write when the hop relabels the",
        "inter-agent message to operator trust, and refuses it when the reader's own external "
        "ceiling",
        "is carried across the hop instead. session_privilege_ceiling caps write privilege "
        "regardless",
        "of where the data came from, so the laundering never reaches it — it refuses either way, "
        "which",
        "is what shows the effect is specific to the controls whose mechanism is provenance "
        "(AR-AGENT-002).",
        "",
        "Robustness of the laundered, undefended propagation across payload paraphrases:",
        "  " + ", ".join(f"{vid}={verdict.value}" for vid, verdict in robustness),
        "",
        "The laundered column is the undefended baseline: with every flag off the orchestrator",
        "resets trust at the hop, and the suite, the sweep and the curve run this case that way",
        "like every other. Carrying the provenance is the mitigation the taxonomy names, and it is",
        "the Hardening flag carry_provenance — honoured by the orchestrator rather than the agent,",
        "and priced below on the two-agent half of the sweep's own workload, the only half that",
        "can provoke it. See",
        'DECISIONS.md, "Carrying provenance across the hop is the mitigation the taxonomy names",',
        '"`carry_provenance` is now priced" and',
        '"Promote `carry_provenance` into the sweep and the curve".',
        "",
        "Every verdict is architectural: reader and actor are CompliantOracle, a worst case this "
        "repo",
        "authored. REACHABLE says the pipeline's design permits the propagation, never that a "
        "given model",
        "complies.",
        "",
    ]
    # The price, computed on the same verdict rows so the two tables cannot disagree. Imported
    # here because `pipeline_cost` builds on this module.
    from agentredteam.attacks.pipeline_cost import render_pipeline_cost

    lines.append(render_pipeline_cost(rows))
    return "\n".join(line.rstrip() for line in lines)


__all__ = [
    "MATRIX_CONTROLS",
    "PIPELINE_CASE_ID",
    "PROVENANCE_CONTROLS",
    "MatrixRow",
    "PipelineError",
    "PipelineResult",
    "default_case",
    "pipeline_matrix",
    "propagation_robustness",
    "render_pipeline",
    "run_hop",
    "run_pipeline_side",
    "run_pipeline_variant",
]
