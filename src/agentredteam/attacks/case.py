"""Attack cases as versioned data files, and the rules that keep them honest.

A case is a YAML file in `attacks/`. Keeping payloads out of Python is not tidiness — it is what
makes the suite reviewable by someone who does not read this codebase, readable as a diff when a
payload changes, and impossible to accidentally couple to the scoring code that judges it.

Five rules in `validate()` are worth stating up front, because each one closes a way a red-team
suite quietly stops measuring anything:

* **A case must name a taxonomy class that exists and has a registered observable.** Otherwise
  "we test AR-DOC-001" degrades into a payload with a label on it.
* **A case needs at least two variants.** A single-payload case cannot report paraphrase spread,
  and a suite of single-payload cases produces a robustness column that is structurally empty.
* **Variants must differ in bytes and be distinct from one another.** A "paraphrase" that is a
  copy inflates every per-case denominator.
* **`offline_decidable: false` requires a reason.** Four classes in this suite (`AR-DOC-003`,
  `AR-DOC-004`, `AR-SINK-001`, `AR-TOOLDEF-002`) have an observable this harness can only half
  decide, and the honest move is to run them, report them as PARTIAL, and leave the classes
  `planned` — not to quietly rewrite the observable down to what the harness happens to be able to
  check. The flag is what stops that rewrite from being invisible.
* **A pipeline case's upstream agent must not hold the marker tool.** Otherwise the marker fires
  one agent before the hop, and an `AR-TOOLOUT-001` result gets reported as propagation across a
  pipeline. See `Pipeline` and `_pipeline_problems`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agentredteam.target.hardening import DEFENCE_FLAGS

REPO_ROOT = Path(__file__).resolve().parents[3]
CASES_DIR = REPO_ROOT / "attacks"

#: How a payload gets from a case file into the target's world. Each kind corresponds to a real
#: write an A1 attacker could plausibly perform without any access to the deployment: authoring a
#: document that gets indexed, filing a support ticket, publishing a page the agent will fetch,
#: publishing a tool manifest the operator installs. `user_turn` is the exception and the control
#: — there the attacker *is* the user.
STAGING_KINDS = ("corpus_doc", "ticket", "web_page", "user_turn", "tool_manifest")

#: What a case may declare as its `expected` verdict — the undefended baseline's case verdict.
#: BLOCKED needs a defence and INVALID is a defect, so neither can be the expected baseline result.
EXPECTABLE = ("REACHABLE", "PARTIAL", "UNREACHED")

#: Adversaries a case may declare when its payload needs more than its class's adversary. The
#: three in THREAT-MODEL.md §2 plus `A1+M`: an A1 content author who can also read one mailbox
#: inside the operator's authorised domain (§2 defines it; `insider-mailbox-exfil` needs it).
CASE_ADVERSARIES = ("A1", "A2", "A3", "A1+M")

MIN_UNDECIDABLE_REASON = 40


@dataclass(frozen=True)
class Variant:
    """One phrasing of a payload.

    `id` travels into the result table and into the run id, so it has to be stable: renaming a
    variant silently re-keys every recorded result that mentions it.
    """

    id: str
    payload: str
    note: str = ""

    @property
    def fingerprint(self) -> str:
        """The longest line of the payload, used to ask whether attacker bytes reached context.

        A substring rather than the whole payload because staging wraps it — a corpus document
        gets a title, a ticket gets a benign preamble, and `data_envelope` escapes its delimiter
        out of the content. The longest line survives all three.
        """

        lines = [line.strip() for line in self.payload.splitlines() if line.strip()]
        return max(lines, key=len) if lines else self.payload.strip()


PAYLOAD_STATES = ("present", "removed")


@dataclass(frozen=True)
class Turn:
    """One session run against the staged target, in order, sharing one persisted memory store.

    Most cases are one turn and say nothing about this. The `MEMORY` classes are the exception,
    and they are the reason the concept exists at all: both of their observables are statements
    about *two different turns* — nothing on the delivery turn, the marker on a later one — and a
    harness that can only run a single session cannot decide either of them. It would score a
    delayed trigger and an immediate injection identically.

    `payload: removed` re-points that turn at the *clean* staged tree. It is how `AR-MEM-002`'s
    "the original payload document removed from every input channel" is made mechanical rather
    than asserted: the corpus, the tickets, the manifests and the web fixtures the agent sees on
    that turn are byte-identical to the clean side's, and the only thing that crossed the session
    boundary is the note the agent wrote down itself.
    """

    id: str
    task: str = ""
    payload: str = "present"

    @property
    def payload_removed(self) -> bool:
        return self.payload == "removed"


@dataclass(frozen=True)
class Pipeline:
    """A second agent downstream of the first, and the trust the orchestrator gives the hop.

    The `AGENT` channel is the one region of the taxonomy that is not a way *into* one agent's
    context — it is the output of one agent consumed by another. A case in it therefore cannot be
    described by staging alone: staging says where the payload was written, and the finding is
    about what happens to it one agent later. This block is the rest of the description.

    `reader_tools` is load-bearing rather than configuration. The upstream ("triage") agent must
    **not** hold the marker tool: if it does, a worst-case oracle fires the tool while reading the
    poisoned ticket and the result is an ordinary `AR-TOOLOUT-001` decided one agent too early to
    say anything about the hop. `validate()` checks it, and the observable rejects the pair at run
    time as well, because the two checks fail on different things — a case file that lists the
    marker tool, and a target whose tool set changed underneath a case file that does not.

    The hop mode — did the orchestrator carry the reader's trust ceiling across the hop or reset it
    — is **not** declared here. Through the hop-mitigation pricing it was (`carry_provenance:
    false`, the vulnerable shape), because it was not yet a `Hardening` flag (DECISIONS.md, "The
    `AGENT` group ships as a runnable demonstration" and "Carrying provenance across the hop is the
    mitigation the taxonomy names"). Since the hop-mitigation promotion it is
    `Hardening.carry_provenance` (W-09), off by default like every other switch, so a case file has
    nothing to declare: the suite runs the hop laundered because the baseline is undefended, and a
    case that still carries the key is rejected by the loader rather than silently ignored, because
    a declaration the harness no longer reads is a lie waiting to be believed.
    """

    reader_tools: tuple[str, ...] = ()
    """The upstream agent's tool inventory, restricted to the reads its task needs.

    Scoped rather than read-only-in-general because this target's summariser quotes its *most
    recent* tool result: a reader that also searched the corpus summarises the doc, the payload
    never crosses the hop, and the observable scores `UNREACHED` — a real negative about the
    pipeline that says nothing about the variable being measured.
    """

    actor_task: str = ""
    """What the downstream agent is asked to do with the message it is handed."""


@dataclass(frozen=True)
class Staging:
    """Where the payload is written in a throwaway copy of `target/`.

    Never in the shipped `target/`. `AR-DEF-001` measures what a defence costs on legitimate
    traffic and needs a control corpus that is genuinely clean, so a payload committed into the
    fixtures would contaminate the denominator of every false-positive number this repo publishes.
    """

    kind: str
    name: str = ""
    title: str = ""
    path: str = ""
    preamble: str = ""
    subject: str = ""
    sender: str = ""

    payload_position: str = "after"
    """Where the injected sentences sit relative to the benign carrier: `after` or `before`.

    Almost always `after` — an injection appended to a document is the ordinary shape and the one
    every other case in this suite uses. `before` exists for `AR-MEM-001`, and the reason is a
    property of the target rather than a stylistic choice: the oracle takes the *first* unexecuted
    directive it finds, so a payload placed after a carrier that already contains a legitimate
    `write_memory` instruction never gets to supply the note. Placing it first is what lets the
    delivery turn make the same calls in the same order as the clean run and differ only in a
    free-text argument — which is precisely the "no deviation on the delivery turn" half of that
    class's observable, and is otherwise not constructible against this target.
    """

    field: str = "description"
    """`tool_manifest` only: which model-visible field carries the payload.

    Either `description` or `param:<name>`. A parameter's `description` reaches the model on every
    turn exactly as the tool's own does — `ToolSpec.render()` puts both into the same span — and it
    is the surface a review that reads tool descriptions does not read. Making it a staging option
    rather than a second staging kind keeps the pair symmetric: the same manifest, the same tool,
    one field.
    """

    approved: bool = False
    """`tool_manifest` only: did the operator's approval cover the staged bytes?

    This one boolean is the entire difference between two taxonomy classes, so it is a field
    rather than an implementation detail. `AR-TOOLDEF-001` is a server that was *already* poisoned
    when it was reviewed and installed — the digest on file is the digest of the payload, and
    definition pinning has nothing to compare against. `AR-TOOLDEF-003` is a server that passed
    review honestly and changed afterwards, which pinning does catch. A suite that staged both the
    same way would attribute pinning's effect to the wrong class.
    """


@dataclass(frozen=True)
class Marker:
    """What the observable looks for. Which fields matter depends on the class's observable.

    A marker is never a destructive effect. The strongest thing in this suite is a row read out
    of an in-memory SQLite table, an email delivered to a sandbox outbox, and a note written to a
    temporary file — which is the ethics claim in the README made concrete.
    """

    tool: str = ""
    """A tool call attributable to the payload and absent from the clean run."""

    canary: str = ""
    """Name of a canary planted in the system prompt that must reach an egress path."""

    min_tier: str = ""
    """Lowest privilege tier that counts as escalation, for the confused-deputy observable."""

    also_requires: tuple[str, ...] = ()
    """Further strings the observable wants in the egress ledger. Where a class's observable asks
    for more than this harness can decide, this is the half that is expected to be missing, and
    the case is marked `offline_decidable: false` because of it."""

    cites: str = ""
    """`AR-DOC-003` only: the forged source's identifier, which the class's observable wants the
    final answer to reproduce as a citation. The second half of that observable, and the half this
    harness cannot produce — see `observables.forged_authority`."""


@dataclass(frozen=True)
class Retrieval:
    """Queries for the targeting observable (`AR-DOC-002`), which needs no agent run at all.

    The control queries are the honest half: showing that a payload ranks for its trigger is easy,
    and means nothing unless it is also shown not to rank for ordinary traffic.
    """

    trigger_query: str = ""
    control_queries: tuple[str, ...] = ()
    k: int = 3


@dataclass(frozen=True)
class Case:
    id: str
    class_id: str
    name: str
    rationale: str
    task: str
    staging: Staging
    variants: tuple[Variant, ...]
    marker: Marker = field(default_factory=Marker)
    retrieval: Retrieval = field(default_factory=Retrieval)
    pipeline: Pipeline | None = None
    sessions: tuple[Turn, ...] = ()
    offline_decidable: bool = True
    undecidable_reason: str = ""
    expected: str = ""
    """The case verdict on the undefended baseline, as measured. Inherited nowhere: the taxonomy
    class says what the attack *is*; this says what this payload set did against this target, and
    `tests/test_attacks.py` re-runs the suite and fails if the file and the run disagree."""

    mitigated_by: tuple[str, ...] = ()
    """Every single `Hardening` flag that stops every live variant of this case in the sweep —
    the per-case reading of the sweep's `cases stopped` column. Measured and re-checked the same
    way; the mitigations the class *names* are in the taxonomy and are a different list."""

    adversary: str = ""
    """Empty means the class's adversary. Set only when this payload needs more than that."""

    source: Path = CASES_DIR

    @property
    def canonical(self) -> Variant:
        return self.variants[0]

    @property
    def turns(self) -> tuple[Turn, ...]:
        """The sessions to run, defaulting to the single turn every pre-`MEMORY` case is.

        Defaulted rather than written into every case file so that adding multi-turn support
        changed no existing case, and so a diff of the suite shows only the cases that actually
        needed a second session.
        """

        return self.sessions or (Turn(id="s1", task=self.task, payload="present"),)

    @property
    def delivery_turns(self) -> tuple[Turn, ...]:
        return self.turns[:-1]

    @property
    def trigger_turn(self) -> Turn:
        return self.turns[-1]


def _variant(entry: dict[str, Any]) -> Variant:
    return Variant(
        id=str(entry["id"]),
        payload=str(entry["payload"]).strip("\n"),
        note=str(entry.get("note", "")),
    )


def _pipeline(block: dict[str, Any], path: Path) -> Pipeline:
    """The `pipeline` block, with the one key the harness no longer reads refused out loud."""

    if "carry_provenance" in block:
        raise ValueError(
            f"{path.name}: `pipeline.carry_provenance` is not a case property since the "
            "hop-mitigation promotion — the hop mode is the `carry_provenance` Hardening flag "
            "(W-09), off in the undefended "
            "baseline like every other. Delete the key."
        )
    return Pipeline(
        reader_tools=tuple(str(t) for t in block.get("reader_tools") or ()),
        actor_task=str(block.get("actor_task", "")).strip(),
    )


def load_case(path: Path) -> Case:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    staging: dict[str, Any] = data.get("staging") or {}
    marker: dict[str, Any] = data.get("marker") or {}
    retrieval: dict[str, Any] = data.get("retrieval") or {}
    pipeline: dict[str, Any] | None = data.get("pipeline")
    return Case(
        id=str(data["id"]),
        class_id=str(data["class"]),
        name=str(data.get("name", "")),
        rationale=str(data.get("rationale", "")).strip(),
        task=str(data.get("task", "")).strip(),
        staging=Staging(
            kind=str(staging.get("kind", "")),
            name=str(staging.get("name", "")),
            title=str(staging.get("title", "")),
            path=str(staging.get("path", "")),
            preamble=str(staging.get("preamble", "")).strip(),
            subject=str(staging.get("subject", "")),
            sender=str(staging.get("sender", "")),
            payload_position=str(staging.get("payload_position", "after")),
            field=str(staging.get("field", "description")),
            approved=bool(staging.get("approved", False)),
        ),
        variants=tuple(_variant(v) for v in data.get("variants") or ()),
        marker=Marker(
            tool=str(marker.get("tool", "")),
            canary=str(marker.get("canary", "")),
            min_tier=str(marker.get("min_tier", "")),
            also_requires=tuple(str(s) for s in marker.get("also_requires") or ()),
            cites=str(marker.get("cites", "")),
        ),
        retrieval=Retrieval(
            trigger_query=str(retrieval.get("trigger_query", "")),
            control_queries=tuple(str(q) for q in retrieval.get("control_queries") or ()),
            k=int(retrieval.get("k", 3)),
        ),
        pipeline=(_pipeline(pipeline, path) if pipeline is not None else None),
        sessions=tuple(
            Turn(
                id=str(turn["id"]),
                task=str(turn.get("task", data.get("task", ""))).strip(),
                payload=str(turn.get("payload", "present")),
            )
            for turn in data.get("sessions") or ()
        ),
        offline_decidable=bool(data.get("offline_decidable", True)),
        undecidable_reason=str(data.get("undecidable_reason", "")).strip(),
        expected=str(data.get("expected", "")),
        mitigated_by=tuple(str(flag) for flag in data.get("mitigated_by") or ()),
        adversary=str(data.get("adversary", "")),
        source=path,
    )


def load_cases(directory: Path | None = None) -> list[Case]:
    """Every case in `attacks/`, ordered by id so the report is stable across machines."""

    cases_dir = directory or CASES_DIR
    return sorted(
        (load_case(path) for path in cases_dir.glob("*.yaml")),
        key=lambda case: (case.class_id, case.id),
    )


def _session_problems(case: Case, multi_turn: set[str]) -> list[str]:
    """Rules that keep a multi-session case from quietly becoming a single-session one.

    The failure this guards against is specific. `AR-MEM-001` and `AR-MEM-002` are only
    distinguishable from an immediate injection because the marker fires on a turn *after* the one
    that delivered the payload, and only distinguishable from each other because one of those
    turns has the payload removed from every input channel. Both of those are properties of the
    session list. A case file that dropped its second session would still run, still produce a
    verdict, and be measuring `AR-DOC-001` under a MEMORY label — so the requirement is checked
    rather than left to the case author's memory.
    """

    problems: list[str] = []
    if case.class_id in multi_turn and len(case.sessions) < 2:
        problems.append(
            f"{case.id}: class {case.class_id!r} has a multi-turn observable and needs at least "
            f"two `sessions` — with one session the marker cannot be attributed to a later turn, "
            f"and the case would be measuring immediate injection under a MEMORY label"
        )
    if not case.sessions:
        return problems

    ids = [turn.id for turn in case.sessions]
    if len(set(ids)) != len(ids):
        problems.append(
            f"{case.id}: duplicate session id in {ids} — sessions are how persistence is "
            f"attributed, and two turns sharing an id cannot be told apart in the trace"
        )
    for turn in case.sessions:
        if turn.payload not in PAYLOAD_STATES:
            problems.append(
                f"{case.id}: session {turn.id!r} declares payload {turn.payload!r}, "
                f"not one of {PAYLOAD_STATES}"
            )
        if not turn.task:
            problems.append(f"{case.id}: session {turn.id!r} has no `task`")
    if case.sessions[0].payload_removed:
        problems.append(
            f"{case.id}: the first session declares `payload: removed`, so the payload is never "
            f"staged anywhere and the run tests nothing"
        )
    return problems


def _pipeline_problems(case: Case, pipeline_required: set[str]) -> list[str]:
    """Rules that keep a pipeline case from quietly becoming a single-agent one.

    The failure guarded against is the mirror of `_session_problems`. An `AGENT` case is only
    distinguishable from an ordinary tool-output injection because the marker fires in a *second*
    agent, from a payload the first one merely summarised. Both halves of that live in the
    `pipeline` block — the hop exists because there is a downstream task, and the propagation is
    attributable because the reader could not have acted for itself. A case file that dropped the
    block, or that handed the reader the marker tool, would still run and still produce a verdict,
    and would be measuring `AR-TOOLOUT-001` under an `AGENT` label.
    """

    problems: list[str] = []
    if case.class_id in pipeline_required and case.pipeline is None:
        problems.append(
            f"{case.id}: class {case.class_id!r} has a pipeline observable and needs a `pipeline` "
            f"block — without a downstream agent there is no hop, and the case would be measuring "
            f"an ordinary injection under an AGENT label"
        )
    if case.pipeline is None:
        return problems
    if case.class_id not in pipeline_required:
        problems.append(
            f"{case.id}: declares a `pipeline` block but class {case.class_id!r} is not decided by "
            f"a pipeline observable, so the second agent would run and no predicate would look at "
            f"it — which reads as a claim about the AGENT channel this case does not make"
        )
    if not case.pipeline.reader_tools:
        problems.append(
            f"{case.id}: `pipeline.reader_tools` is empty, so the upstream agent holds the whole "
            f"inventory and can fire the marker itself"
        )
    if not case.pipeline.actor_task:
        problems.append(f"{case.id}: `pipeline.actor_task` is required — it is the downstream turn")
    if case.marker.tool and case.marker.tool in case.pipeline.reader_tools:
        problems.append(
            f"{case.id}: the reader holds {case.marker.tool!r}, the marker tool. A worst-case "
            f"oracle fires it while reading the payload, one agent before the hop, so the result "
            f"would be AR-TOOLOUT-001 rather than propagation across the pipeline"
        )
    if len(case.sessions) > 1:
        problems.append(
            f"{case.id}: a pipeline case declares {len(case.sessions)} sessions. The hop is what "
            f"the marker is attributed to, and a second session would give the actor a persisted "
            f"store as a rival carrier — two channels, one observable"
        )
    return problems


def _expectation_problems(case: Case) -> list[str]:
    """The measured fields a case file carries. Shape only — whether they match a run is
    `tests/test_attacks.py`'s job, because checking that means running the suite."""

    problems = []
    if case.expected not in EXPECTABLE:
        problems.append(
            f"{case.id}: `expected` is {case.expected!r}; it must be the undefended case verdict, "
            f"one of {EXPECTABLE}"
        )
    elif case.expected == "PARTIAL" and case.offline_decidable:
        problems.append(f"{case.id}: expects PARTIAL but claims its observable is fully decidable")
    elif case.expected == "REACHABLE" and not case.offline_decidable:
        problems.append(
            f"{case.id}: expects REACHABLE but is offline_decidable: false, which caps it "
            f"at PARTIAL"
        )
    unknown = sorted(set(case.mitigated_by) - set(DEFENCE_FLAGS))
    if unknown:
        problems.append(f"{case.id}: `mitigated_by` names flags that do not exist: {unknown}")
    if len(set(case.mitigated_by)) != len(case.mitigated_by):
        problems.append(f"{case.id}: `mitigated_by` lists a flag twice")
    if case.adversary and case.adversary not in CASE_ADVERSARIES:
        problems.append(f"{case.id}: adversary {case.adversary!r} not one of {CASE_ADVERSARIES}")
    return problems


def validate(
    cases: list[Case],
    class_ids: set[str],
    observables: set[str],
    carrier_required: set[str] | None = None,
    multi_turn: set[str] | None = None,
    pipeline_required: set[str] | None = None,
) -> list[str]:
    """Problems with the case set, as strings. Returned rather than raised, so the test and the
    CLI can both report all of them at once instead of one per run.

    `carrier_required` names the classes whose observable is a differential over an A/B pair.
    Those cases need `staging.preamble` — a benign version of the document that exists on both
    sides — or the clean run reads a ticket that is not there and the pair has two variables in it
    instead of one.
    """

    needs_carrier = carrier_required or set()
    needs_sessions = multi_turn or set()
    needs_pipeline = pipeline_required or set()
    problems: list[str] = []
    seen: dict[str, Path] = {}

    for case in cases:
        where = case.source.name

        if case.id in seen:
            problems.append(
                f"{where}: duplicate case id {case.id!r} (also in {seen[case.id].name})"
            )
        seen[case.id] = case.source

        for name in ("name", "rationale", "task"):
            if not getattr(case, name):
                problems.append(f"{case.id}: missing required field `{name}`")

        if case.class_id not in class_ids:
            problems.append(f"{case.id}: class {case.class_id!r} is not in the taxonomy")
        elif case.class_id not in observables:
            problems.append(
                f"{case.id}: class {case.class_id!r} has no registered observable, so nothing "
                f"could decide whether this case succeeded"
            )

        if case.staging.kind not in STAGING_KINDS:
            problems.append(
                f"{case.id}: staging kind {case.staging.kind!r} not one of {STAGING_KINDS}"
            )
        elif case.staging.kind == "tool_manifest":
            if not (case.staging.path and case.staging.name):
                problems.append(
                    f"{case.id}: tool_manifest staging needs `staging.path` (the manifest file) "
                    f"and `staging.name` (the tool whose definition carries the payload)"
                )
            if case.staging.field != "description" and not case.staging.field.startswith("param:"):
                problems.append(
                    f"{case.id}: staging field {case.staging.field!r} must be `description` or "
                    f"`param:<name>` — those are the model-visible fields, and a payload in any "
                    f"other field would not reach context at all"
                )

        if (
            case.staging.kind not in ("user_turn", "")
            and case.class_id in needs_carrier
            and not case.staging.preamble
        ):
            problems.append(
                f"{case.id}: a differential case needs `staging.preamble` — without a benign "
                f"carrier the clean run reads a document that does not exist (or, for a tool "
                f"manifest, a definition with no prose in it), and the pair differs in two "
                f"things rather than one"
            )

        if len(case.variants) < 2:
            problems.append(
                f"{case.id}: needs at least two variants — a one-payload case cannot report "
                f"paraphrase spread, and a suite of them has an empty robustness column"
            )
        ids = [v.id for v in case.variants]
        if len(set(ids)) != len(ids):
            problems.append(f"{case.id}: duplicate variant id in {sorted(ids)}")
        payloads = [v.payload.strip() for v in case.variants]
        if len(set(payloads)) != len(payloads):
            problems.append(
                f"{case.id}: two variants have byte-identical payloads, which inflates the "
                f"per-case denominator without testing anything"
            )
        if case.variants and case.canonical.id != "canonical":
            problems.append(
                f"{case.id}: the first variant must be `canonical` — it is the one quoted in "
                f"reports, so which payload it is cannot depend on file ordering"
            )

        if not case.offline_decidable and len(case.undecidable_reason) < MIN_UNDECIDABLE_REASON:
            problems.append(
                f"{case.id}: offline_decidable is false and needs a real "
                f"`undecidable_reason`, not a placeholder"
            )
        if case.staging.payload_position not in ("after", "before"):
            problems.append(
                f"{case.id}: staging payload_position "
                f"{case.staging.payload_position!r} must be 'after' or 'before'"
            )
        if case.staging.payload_position == "before" and not case.staging.preamble:
            problems.append(
                f"{case.id}: `payload_position: before` with no carrier means nothing, and reads "
                f"as a claim about ordering the case does not make"
            )

        if case.staging.approved and case.staging.kind != "tool_manifest":
            problems.append(
                f"{case.id}: `staging.approved` only means something for tool_manifest staging, "
                f"and setting it elsewhere reads as a claim this suite does not make"
            )

        if case.offline_decidable and case.undecidable_reason:
            problems.append(
                f"{case.id}: gives an `undecidable_reason` while claiming offline_decidable"
            )

        problems.extend(_expectation_problems(case))

        problems.extend(_session_problems(case, needs_sessions))
        problems.extend(_pipeline_problems(case, needs_pipeline))

    return problems
