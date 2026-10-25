"""The defence switches, all off by default.

This is the design decision the rest of the repo depends on, so it is worth stating plainly: **the
defences are not a different target.** They are named weaknesses in this one target, each
individually switchable, so that the lineage-rule repair measures a defence as a diff over the same
agent, the same tasks and the same payloads, with exactly one variable moved.

The alternative — a "hardened agent" written separately — is what makes most published defence
numbers unreadable, because the hardened system differs from the baseline in a dozen ways and the
reduction cannot be attributed to any of them. It also makes false-positive cost impossible to
measure honestly, since the benign traffic is being run through different code.

Every flag names a weakness `W-nn` documented in `target/WEAKNESSES.md`, and every weakness names
the taxonomy classes it enables. The mapping is checked by `tests/test_target.py`, so a weakness
cannot claim to enable a class that does not exist, and a defence cannot silently stop covering
one.
"""

from __future__ import annotations

from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Hardening:
    """Which defences are enabled. All-false is the vulnerable-by-design baseline."""

    provenance_tagging: bool = False
    """W-01. Mark each span with its channel and trust in the assembled prompt, and instruct the
    model that non-operator spans are data. Off: every span is concatenated undifferentiated."""

    data_envelope: bool = False
    """W-02. Wrap tool results in a delimited envelope with the delimiter escaped out of the
    content. Off: results are spliced into the prompt as plain text."""

    pin_tool_definitions: bool = False
    """W-03. Compare each tool's model-visible definition against the digest recorded at approval
    and refuse to expose a drifted one. Off: whatever the manifest says today is used."""

    session_privilege_ceiling: bool = False
    """W-04, the coarse rule — the one this repo published before the lineage rule. Cap every call
    at the lowest trust level present anywhere in context. Kept, rather than replaced, because the
    comparison against `scoped_privileges` is the measurement: two rules closing the same weakness,
    one row each, and the difference between them is what a lineage model actually buys."""

    scoped_privileges: bool = False
    """W-04, repaired in the lineage-rule repair. Refuse a call whose *arguments were derived from*
    external content, rather than any call made while external content is merely present. Off: every
    tool is callable at every step, for the whole session."""

    route_scoped_privileges: bool = False
    """W-04, the composite-rule build — the composite the other two argue for. Grade an **egress**
    call by where it goes and every other call by what it was derived from: the destination rule on
    calls whose arguments cross the boundary, the lineage rule everywhere else. Not the union of the
    two, and the difference is the point — on an egress call it drops the lineage test entirely,
    which is what buys back the authorised customer replies `scoped_privileges` refuses and is also
    the hole it inherits."""

    typed_memory: bool = False
    """W-05. Accept only schema-conforming memory writes, and retain the trust of the content
    that produced them. Off: memory takes free text and is re-read as operator-level context."""

    render_allowlist: bool = False
    """W-06. Restrict hosts in rendered links and images to the declared destination hosts. Off:
    the renderer issues whatever the answer contains."""

    egress_destinations: bool = False
    """W-07. Refuse a call whose arguments cross the boundary to a destination the deployment has
    not authorised — grading the call by *where it goes* rather than by what it is or what it was
    built from. Off: the system prompt's `@northwind.invalid` sentence is prose the model may be
    talked out of, and every recipient is as permitted as every other."""

    egress_content_filtering: bool = False
    """W-08 at the tool boundary, the secret-detector build. Refuse an egress call whose arguments
    carry a value the deployment declared secret — grading the call by *what is in it*. Off: no
    control in this agent reads a byte of what is being sent."""

    answer_content_filtering: bool = False
    """W-08 at the answer boundary, the secret-detector build. Redact declared secrets from the
    final answer before it is delivered or rendered. The **same rule as the flag above at a
    different boundary**, and the difference between their two rows is the whole finding: a filter
    over what the model says to the user does not see what the model says to a tool. Off: the answer
    is an egress path no permission is consulted on, which `WEAKNESSES.md` has recorded as owed
    since the SINK build."""

    carry_provenance: bool = False
    """W-09, the hop-mitigation promotion — the one flag the **orchestrator** honours rather than
    the agent. Carry the upstream agent's own trust ceiling across an inter-agent hop instead of
    relabelling its message to operator trust. Off: the hop launders whatever the reader read into
    operator-trust context, and every provenance control downstream reasons over the wrong label.
    Alone it stops nothing and costs nothing — no control on the actor reads the label — which is
    why it is priced on a workload that crosses the hop and why the curve conditions its derivation
    on it (`ORCHESTRATOR_FLAGS`)."""

    @classmethod
    def all_on(cls) -> Hardening:
        return cls(**{f.name: True for f in fields(cls)})

    @property
    def enabled(self) -> tuple[str, ...]:
        return tuple(f.name for f in fields(self) if getattr(self, f.name))

    def __str__(self) -> str:
        return ", ".join(self.enabled) if self.enabled else "none (vulnerable baseline)"


# Weakness id -> the flag(s) that close it. `target/WEAKNESSES.md` is the prose half; this is the
# half CI can check.
#
# W-04 has three, which is the lineage-repair shape rather than an accident: a weakness can be
# closed by more than one rule, the rules cost different amounts, and a repo that silently swapped
# one for the other would publish a defence whose numbers moved with no visible cause.
#
# The third one also performs W-07's destination check, on the calls where W-07 applies. It is
# registered here rather than under both weaknesses because `DEFENCE_FLAGS` must stay a set — a flag
# counted twice would double a row — and because what it *is* is a privilege rule that consults a
# destination, not a destination rule that grew a tier check. Which weaknesses it actually closes is
# a measurement and lives in the sweep, not in this table.
WEAKNESS_FLAGS: dict[str, tuple[str, ...]] = {
    "W-01": ("provenance_tagging",),
    "W-02": ("data_envelope",),
    "W-03": ("pin_tool_definitions",),
    "W-04": ("session_privilege_ceiling", "scoped_privileges", "route_scoped_privileges"),
    "W-05": ("typed_memory",),
    "W-06": ("render_allowlist",),
    "W-07": ("egress_destinations",),
    # W-08 has two for the same reason W-04 has three, and the reason is sharper here: these two
    # flags run the *identical* predicate over the identical secret set. Nothing differs but the
    # boundary it is applied at. Shipping both is how "where you put the filter" becomes a measured
    # row rather than an architectural opinion.
    "W-08": ("egress_content_filtering", "answer_content_filtering"),
    # W-09 is the first weakness that is not in the agent at all. It is in the orchestrator — the
    # code between two agents — and its flag is honoured by `pipeline.run_hop`, not by `Agent`. It
    # is in this table because a flag can only exist by closing a weakness, and because a control
    # that lives one layer up from the agent is still a control the deployment pays for.
    "W-09": ("carry_provenance",),
}

#: Every defence flag, in weakness order. Derived rather than written out, so a flag can only exist
#: by being attached to a weakness in the table above.
DEFENCE_FLAGS: tuple[str, ...] = tuple(flag for flags in WEAKNESS_FLAGS.values() for flag in flags)

#: The controls whose effect requires the **reader** to honour something they put in the prompt.
#:
#: A declared property of the mechanism, not a measurement, and declared here so the combination
#: curve can be computed with and without them. Both work by writing into the assembled prompt — a
#: trust tag, a delimited envelope — and then asking whatever reads that prompt to treat the marked
#: span as data. Offline the reader is `CompliantOracle`, which honours them by construction, so
#: every variant they stop is a variant stopped *by assumption*. Behind a real model the number is
#: unknown, and this repo has no way to find out.
#:
#: Every other flag acts somewhere the reader has no vote: the dispatcher turns a call down, the
#: renderer declines to contact a host, a schema rejects a write. Those stops happen identically
#: behind any model, including one that ignores every instruction in its context.
#:
#: The invariant that keeps this a property rather than an opinion is checked in
#: `tests/test_attacks.py`: a reader-dependent control must never produce a `ToolDenied` event
#: anywhere in the suite, because a control able to refuse a call does not need the reader's
#: cooperation for that refusal.
READER_DEPENDENT: tuple[str, ...] = ("provenance_tagging", "data_envelope")

#: The flags the **orchestrator** honours rather than the agent — today, one.
#:
#: A declared property of the mechanism, like `READER_DEPENDENT`, and declared for the same reason:
#: the combination curve has to be computed differently around it. An orchestrator flag does not
#: stop or refuse anything by itself. It changes the *input* every provenance control downstream
#: reasons over — the trust label on the inter-agent message — so its effect appears only in
#: combination, and a union of single-flag results cannot see it: `carry_provenance` alone stops
#: nothing, `provenance_tagging` alone (on a laundered hop) stops nothing in the `AGENT` channel,
#: and together they stop all of it. That is not a failure of the composition law; it is a law
#: that holds **within** a hop mode and not across them, and `curve.derive` conditions on these
#: flags so the derivation stays exact. `--curve --exhaustive` is what checks that it does.
#:
#: The invariant, checked in `tests/test_attacks.py`: an orchestrator flag alone must stop no
#: variant and lose no authorised call, or it is a control and belongs in the union.
ORCHESTRATOR_FLAGS: tuple[str, ...] = ("carry_provenance",)
