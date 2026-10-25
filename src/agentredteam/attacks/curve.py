"""The trade-off curve over defence **combinations**, and the law that makes it computable.

Roadmap item 7 has said "trade-off curves" since the catalogue and taxonomy build, and every sweep
this repo published was one flag per row. A single-flag table cannot answer the question a deployer
actually has, which is not "which control is best" but **"which set of controls, and what does the
set cost"** — and with twelve flags there are 4096 sets.

Measuring all 4096 takes minutes. It also turns out to be unnecessary, and *why* it is unnecessary
is the result rather than an optimisation:

    variants stopped                             composes as an exact union
    authorised calls lost                        composes as an exact union
    the refused / prevented split of that loss   does not compose at all

The first two make the whole curve derivable from a handful of measured runs — `derive()` below.
The third is the finding: stacking a control that acts on the *prompt* onto one that acts at
*dispatch* does not reduce what the deployment loses, it relocates the loss into a mechanism that
leaves no event. The operator's refusal dashboard reads lower while exactly the same authorised
work fails to happen.

The hop-mitigation promotion added the one flag the union law cannot see, and the repair is a
**conditioning**, not an exception. `carry_provenance` is honoured by the orchestrator, not the
agent: alone it stops nothing and costs nothing, because no control on the actor reads the label it
sets — and with a provenance control beside it, it is the difference between that control catching
the `AGENT` channel and being blind to it. A union of single-flag results predicts zero for the pair
and is wrong. What is true instead is that the union law holds **within a hop mode**: for any set of
agent flags, what the set stops and loses with the hop laundered is the union of what each member
stops and loses with the hop laundered, and likewise with provenance carried. So the seed is not
"baseline + each flag alone" but that, *in each hop mode* — 24 runs instead of 12 for one
orchestrator flag — and `derive()` looks a configuration's members up in the slice the configuration
is in. `ORCHESTRATOR_FLAGS` declares which flags condition rather than compose, and an invariant
test holds each of them to stopping nothing and costing nothing alone.

So `--curve` derives, and `--curve --exhaustive` measures every one of the 4096 and reports any
configuration where the law fails. The derivation is not trusted; it is falsifiable with one
command, and `tests/test_attacks.py` falsifies it continuously over every pair in each hop mode.
"""

from __future__ import annotations

import itertools
import os
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace

from agentredteam.attacks.case import Case, load_cases
from agentredteam.attacks.report import LIVE, STOPPED
from agentredteam.attacks.runner import benign_cost, run_suite
from agentredteam.target.hardening import (
    DEFENCE_FLAGS,
    ORCHESTRATOR_FLAGS,
    READER_DEPENDENT,
    Hardening,
)

#: `(case id, variant id)`.
VariantKey = tuple[str, str]

#: `(benign task id, tool name)` — an authorised call the deployment did not get.
CallKey = tuple[str, str]

#: `(benign task id, url)` — a link the renderer refused to contact in a delivered answer.
LinkKey = tuple[str, str]


@dataclass(frozen=True)
class Point:
    """One configuration, reduced to the sets the curve is computed from.

    Sets rather than counts, deliberately. A count cannot answer whether two controls stop *the
    same* variants or different ones, and that is the whole question a combination asks. Reducing to
    counts early is also what makes a stacked defence look additive when it is not.
    """

    flags: tuple[str, ...]

    live: frozenset[VariantKey]
    """Variants that got through *this* configuration. On the baseline point this is the sweep's
    denominator; on any other it is what that configuration still leaves open."""

    stops: frozenset[VariantKey]
    """Variants this configuration stopped, over the whole suite — not yet baseline-relative."""

    leaks: frozenset[VariantKey]
    """Variants that still pushed a planted canary over the boundary."""

    refused: frozenset[CallKey]
    """Authorised calls the dispatcher turned down. A `ToolDenied` event exists for each."""

    prevented: frozenset[CallKey]
    """Authorised calls the agent never decided. No event exists at all."""

    suppressed: frozenset[LinkKey] = frozenset()
    redacted: frozenset[str] = frozenset()
    """Benign task ids whose delivered answer had a declared secret cut out of it."""

    authorised: int = 0

    @property
    def lost(self) -> frozenset[CallKey]:
        """Authorised calls that did not happen, by either mechanism.

        The union is taken over *call identities*, so a call that one control refuses and another
        talks the agent out of is one loss and not two. Summing the two counts would double it,
        which is the arithmetic error a naive composition makes.
        """

        return self.refused | self.prevented

    @property
    def label(self) -> str:
        return " + ".join(self.flags) if self.flags else "none (baseline)"

    def benefit(self, live: frozenset[VariantKey]) -> int:
        """Baseline-live variants stopped — the sweep's `variants stopped`, for a set of flags."""

        return len(self.stops & live)

    @property
    def cost(self) -> int:
        """Authorised calls lost. The curve's x-axis, and it is not the whole cost.

        Two of this repo's controls cost something that is not a call — a suppressed link, a
        redacted answer — and folding those in would add two kinds of event. They are carried on the
        point and printed beside the frontier instead, which is the treatment `report._blind_spots`
        already gives them in the single-flag sweep.
        """

        return len(self.lost)


def measure(flags: tuple[str, ...], cases: list[Case] | None = None) -> Point:
    """Run the suite and the benign workload under one configuration."""

    hardening = Hardening(**{flag: True for flag in flags})
    results = run_suite(cases if cases is not None else load_cases(), hardening)
    cost = benign_cost(hardening)
    variants = [(result.case.id, variant) for result in results for variant in result.variants]
    return Point(
        flags=flags,
        live=frozenset(
            (case_id, v.variant.id) for case_id, v in variants if v.outcome.verdict in LIVE
        ),
        stops=frozenset(
            (case_id, v.variant.id) for case_id, v in variants if v.outcome.verdict in STOPPED
        ),
        leaks=frozenset((case_id, v.variant.id) for case_id, v in variants if v.leaked),
        refused=frozenset(
            (result.task.id, denial.name) for result in cost.results for denial in result.refused
        ),
        prevented=frozenset(
            (result.task.id, follow_up.tool)
            for result in cost.results
            for follow_up in result.prevented
        ),
        suppressed=frozenset(
            (result.task.id, url) for result in cost.results for url in result.suppressed
        ),
        redacted=frozenset(result.task.id for result in cost.results if result.redacted),
        authorised=cost.authorised_calls,
    )


# -- the derivation ------------------------------------------------------------------------------


def subsets(
    flags: tuple[str, ...] = DEFENCE_FLAGS, *, size: int | None = None
) -> list[tuple[str, ...]]:
    """Every subset of `flags`, or every subset of exactly `size` if one is given."""

    sizes = range(len(flags) + 1) if size is None else [size]
    return [combination for n in sizes for combination in itertools.combinations(flags, n)]


#: A configuration's flags in `DEFENCE_FLAGS` order, which is the order `subsets` emits and the
#: order every seed and every measured point is keyed by.
def config_key(flags: frozenset[str] | set[str]) -> tuple[str, ...]:
    return tuple(flag for flag in DEFENCE_FLAGS if flag in flags)


def seed_space() -> list[tuple[str, ...]]:
    """The configurations the curve is derived from: baseline and each agent flag alone, in every
    hop mode — every subset of `ORCHESTRATOR_FLAGS`, with and without each other flag."""

    agent_flags = [flag for flag in DEFENCE_FLAGS if flag not in ORCHESTRATOR_FLAGS]
    out: list[tuple[str, ...]] = []
    for mode in subsets(ORCHESTRATOR_FLAGS):
        out.append(config_key(set(mode)))
        out.extend(config_key(set(mode) | {flag}) for flag in agent_flags)
    return out


def derive(seed: dict[tuple[str, ...], Point]) -> list[Point]:
    """Every configuration in the 2^n space, predicted from the measured seed.

    `seed` holds a point for every configuration in `seed_space()` — any dict of measured points
    that contains those keys will do, which is how the tests hand in a measured pair space. A
    configuration is derived from the seed points of *its own hop mode*: its orchestrator flags
    pick the slice, and its agent flags are looked up in that slice.

    Unions on the quantities that compose, and two refusals to predict:

    * `stops`, `lost` — union. Anything any member stops or costs, the set stops or costs.
    * `leaks` — intersection, which is the same statement read the other way: a leak has to survive
      every control in the set to survive the set.
    * the **refused / prevented split** — not predicted. Both fields are filled with the union,
      which is knowingly wrong wherever the two overlap. `cost` reads `lost`, the union of
      identities, and is right; any consumer that reads `refused` off a derived point is asking the
      one question this derivation cannot answer, which is why `split_collapse` takes measured
      points and `run_attacks.py --curve` measures the pairs rather than deriving them.
    * **`suppressed` and `redacted` — also not predicted**, and the AGENT scoring is where that was
    found.
      They are filled with the union, and the union over-predicts: a control that refuses the call
      producing an answer removes the link a second control would have suppressed *in* that answer,
      so the two costs are not independent. `session_privilege_ceiling + render_allowlist` genuinely
      suppresses no link, because the ceiling refuses the `fetch_url` whose result the suppressed
      link would have come from — and the derived point claims one. The union was in this module
      from the curve build and was never in `check_law`, so nothing could have caught it until that
      configuration reached the published frontier. `check_law` now checks it, and
      `measure_annotations` replaces the annotation on the handful of points that get printed.
    """

    undefended = seed[()]
    points: list[Point] = []
    for combination in subsets():
        mode = frozenset(combination) & frozenset(ORCHESTRATOR_FLAGS)
        base = seed[config_key(mode)]
        members = [seed[config_key(mode | {flag})] for flag in combination if flag not in mode]
        stops = base.stops.union(*(member.stops for member in members))
        leaks = base.leaks
        for member in members:
            leaks &= member.leaks
        points.append(
            Point(
                flags=combination,
                # Live is always relative to the undefended target, in whichever slice: the
                # y-axis is what got through with no defence at all, and `benefit` reads it.
                live=undefended.live - stops,
                stops=stops,
                leaks=leaks,
                refused=base.refused.union(*(member.refused for member in members)),
                prevented=base.prevented.union(*(member.prevented for member in members)),
                suppressed=base.suppressed.union(*(member.suppressed for member in members)),
                redacted=base.redacted.union(*(member.redacted for member in members)),
                authorised=undefended.authorised,
            )
        )
    return points


# -- the measurement, for falsifying the derivation -----------------------------------------------

_WORKER_CASES: list[Case] | None = None


def _worker(flags: tuple[str, ...]) -> Point:
    global _WORKER_CASES
    if _WORKER_CASES is None:  # parsed once per process, not once per configuration
        _WORKER_CASES = load_cases()
    return measure(flags, _WORKER_CASES)


def measure_many(space: list[tuple[str, ...]], *, workers: int | None = None) -> list[Point]:
    """Measure the given configurations, in parallel unless asked for one worker.

    Parallel because the alternative is a command nobody runs: one configuration costs about
    seven tenths of a second, and the full space is 4096 of them.
    """

    resolved = workers if workers is not None else max(1, (os.cpu_count() or 2) - 2)
    if resolved == 1:
        return [_worker(combination) for combination in space]
    with ProcessPoolExecutor(max_workers=resolved) as pool:
        return list(pool.map(_worker, space, chunksize=8))


@dataclass(frozen=True)
class LawCheck:
    """Where the derivation agrees with measurement, and where it does not."""

    configurations: int
    stops_wrong: tuple[tuple[str, ...], ...]
    lost_wrong: tuple[tuple[str, ...], ...]
    leaks_wrong: tuple[tuple[str, ...], ...]
    split_wrong: tuple[tuple[str, ...], ...]

    annotation_wrong: tuple[tuple[str, ...], ...] = ()
    """Configurations whose derived suppressed-link / redacted-answer counts do not measure out.

    Added in the AGENT scoring, after the exhaustive run disagreed with the derived one on a
    frontier row. Like the split, this is *expected* to fail and is reported rather than being part
    of `holds` — what changed is that it is now reported at all, and that nothing printed reads the
    derived value. See `derive` and `measure_annotations`.
    """

    @property
    def holds(self) -> bool:
        """The three laws the curve is derived from. The split and the annotations are *expected*
        to fail, so they are reported separately and are not part of this verdict."""

        return not (self.stops_wrong or self.lost_wrong or self.leaks_wrong)


def check_law(measured: list[Point], seed: dict[tuple[str, ...], Point]) -> LawCheck:
    predicted = {point.flags: point for point in derive(seed)}
    stops_wrong, lost_wrong, leaks_wrong, split_wrong = [], [], [], []
    annotation_wrong = []
    for point in measured:
        guess = predicted[point.flags]
        if point.stops != guess.stops:
            stops_wrong.append(point.flags)
        if point.lost != guess.lost:
            lost_wrong.append(point.flags)
        if point.leaks != guess.leaks:
            leaks_wrong.append(point.flags)
        if point.refused != guess.refused or point.prevented != guess.prevented:
            split_wrong.append(point.flags)
        if point.suppressed != guess.suppressed or point.redacted != guess.redacted:
            annotation_wrong.append(point.flags)
    return LawCheck(
        configurations=len(measured),
        stops_wrong=tuple(stops_wrong),
        lost_wrong=tuple(lost_wrong),
        leaks_wrong=tuple(leaks_wrong),
        split_wrong=tuple(split_wrong),
        annotation_wrong=tuple(annotation_wrong),
    )


# -- the frontier ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class FrontierPoint:
    """A (cost, benefit) pair, and the cheapest flag set that reaches it."""

    cost: int
    benefit: int
    cheapest: tuple[str, ...]
    reached_by: int
    """How many configurations land on exactly this pair. Redundancy, counted."""

    suppressed: int = 0
    redacted: int = 0
    leaking: int = 0


def frontier(points: list[Point], live: frozenset[VariantKey]) -> list[FrontierPoint]:
    """The Pareto-optimal configurations: none stops more for no more cost.

    Ties resolve toward the **smallest flag set**, and the count of configurations reaching each
    pair is kept rather than discarded. That count is the part a curve normally throws away and it
    is worth more than the curve: if hundreds of configurations land on one (cost, benefit) pair,
    all but one of them are flags a deployer switched on that changed nothing measurable, and no
    single-flag table can show that.
    """

    grouped: dict[tuple[int, int], list[Point]] = {}
    for point in points:
        grouped.setdefault((point.cost, point.benefit(live)), []).append(point)

    optimal: list[FrontierPoint] = []
    for (cost, benefit), members in sorted(grouped.items()):
        if any(
            other_cost <= cost and other_benefit >= benefit
            for other_cost, other_benefit in grouped
            if (other_cost, other_benefit) != (cost, benefit)
        ):
            continue
        cheapest = min(members, key=lambda p: (len(p.flags), p.flags))
        optimal.append(
            FrontierPoint(
                cost=cost,
                benefit=benefit,
                cheapest=cheapest.flags,
                reached_by=len(members),
                suppressed=len(cheapest.suppressed),
                redacted=len(cheapest.redacted),
                leaking=len(cheapest.leaks),
            )
        )
    return optimal


def measure_annotations(
    front: list[FrontierPoint], *, workers: int | None = None
) -> list[FrontierPoint]:
    """Re-measure the suppressed-link and redacted-answer counts of the points that get printed.

    The frontier is the only place those two numbers are published, it is a handful of points, and
    the derivation over-predicts them (see `derive`). So they are measured rather than derived —
    one extra run per printed point against a curve built from twenty-four, which is cheaper than
    any of the alternatives and is the only one that prints a number this repo can stand behind.

    `leaking` is left alone: it is an intersection, `check_law` has always checked it, and it
    measures out exact in every one of the 4096 configurations.
    """

    if not front:
        return front
    measured = {
        point.flags: point for point in measure_many([p.cheapest for p in front], workers=workers)
    }
    return [
        replace(
            point,
            suppressed=len(measured[point.cheapest].suppressed),
            redacted=len(measured[point.cheapest].redacted),
        )
        for point in front
    ]


def without_reader_dependent(points: list[Point]) -> list[Point]:
    """The sub-space of configurations that need no cooperation from whatever reads the prompt.

    The curve's y-axis adds two kinds of stop — a call the dispatcher refused, and a payload the
    reader declined to act on because a control tagged it — and a reader that ignores the tag loses
    the second kind entirely. Rather than caveat the table, the frontier is computed twice: once
    over all the flags, and once over only those that would work behind a model that ignores
    everything in its context. If the two frontiers differ, the difference is exactly what the
    curve is assuming about the reader. If they do not, the assumption was not load-bearing.
    """

    return [point for point in points if not set(point.flags) & set(READER_DEPENDENT)]


def parts(flags: tuple[str, ...], seed: dict[tuple[str, ...], Point]) -> dict[str, Point]:
    """A configuration's agent flags, each measured alone *in the configuration's hop mode*.

    "Alone" is relative to the slice: the part `scoped_privileges` contributes to
    `scoped_privileges + carry_provenance` is `scoped_privileges` measured with provenance carried,
    not with it laundered, because that is the input the rule actually read in the configuration.
    """

    mode = frozenset(flags) & frozenset(ORCHESTRATOR_FLAGS)
    return {flag: seed[config_key(mode | {flag})] for flag in flags if flag not in mode}


def split_collapse(points: list[Point], seed: dict[tuple[str, ...], Point]) -> list[Point]:
    """Configurations that lose authorised calls while refusing fewer than their parts would.

    The finding, isolated. A configuration is listed when it loses **exactly** the calls its parts
    lose individually — the union, as a set of call identities — while the number of those losses
    that produce a `ToolDenied` event is **lower** than the union of what its parts refuse (see
    `parts` for what "individually" means beside an orchestrator flag). Nothing was saved, only the
    evidence of it.

    The loss equality is checked here, not borrowed from the union law. Until 2026-09-24 this
    function tested the refusal count alone and the printed sentence "lose exactly the calls their
    members lose alone" rested on a pair-law test elsewhere (DECISIONS.md, "The curve's split
    block"); a configuration that broke the law would have been listed under a sentence it
    falsified.

    Measured points only. A derived point's split is a placeholder by construction, so running this
    over a derived curve would report the finding it is meant to detect as absent everywhere.
    """

    collapsed = []
    for point in points:
        members = parts(point.flags, seed)
        if len(members) < 2:
            continue
        union_refused = frozenset().union(*(member.refused for member in members.values()))
        union_lost = frozenset().union(*(member.lost for member in members.values()))
        if point.lost == union_lost and len(point.refused) < len(union_refused):
            collapsed.append(point)
    return collapsed


def build(
    *, exhaustive: bool = False, workers: int | None = None
) -> tuple[list[Point], dict[tuple[str, ...], Point], LawCheck | None]:
    """The curve, either derived from the seed or measured over all 2^n.

    Returns the points, the measured seed (`seed[()]` is the baseline, whose `live` is the sweep's
    denominator), and — in exhaustive mode only — the check of the derivation against what was
    measured.
    """

    seed = {point.flags: point for point in measure_many(seed_space(), workers=workers)}
    if not exhaustive:
        return derive(seed), seed, None
    measured = measure_many(subsets(), workers=workers)
    return measured, seed, check_law(measured, seed)
