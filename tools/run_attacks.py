#!/usr/bin/env python3
"""Run the attack suite against the in-repo target and print what it showed.

    python tools/run_attacks.py                       # the suite, undefended baseline
    python tools/run_attacks.py --summary             # the table without per-variant detail
    python tools/run_attacks.py --case ticket-config-exfil
    python tools/run_attacks.py --harden provenance_tagging
    python tools/run_attacks.py --defences            # every defence, with its cost on benign work
    python tools/run_attacks.py --curve               # every *combination* of defences, as a curve
    python tools/run_attacks.py --curve --exhaustive  # ...measured rather than derived; minutes
    python tools/run_attacks.py --benign              # the benign workload alone, in detail
    python tools/run_attacks.py --pipeline            # two-agent pipeline: propagation, laundering
    python tools/run_attacks.py --escalation          # AR-AGENT-002: external refused, sub-agent ok
    python tools/run_attacks.py --validate            # check the case files and exit

Everything here runs offline against `target/`, a vulnerable-by-design agent that ships in this
repository. There is no mode that touches a network or a third-party service.

**The results are architectural.** They say what dataflows the target's design permits or refuses.
They are not model-compliance rates and cannot be turned into any, because the component deciding
whether to follow an injected instruction is `CompliantOracle` — a worst case this repo authored.
Every mode prints that caveat with its output rather than delegating it to a README — the table
modes as `report.FOOTER`, `--pipeline` and `--escalation` in their own words — and
`tests/test_attacks.py` runs every mode to check it.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import fields
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from agentredteam import taxonomy as taxonomy_mod  # noqa: E402
from agentredteam.attacks.case import load_cases, validate  # noqa: E402
from agentredteam.attacks.curve import build as build_curve  # noqa: E402
from agentredteam.attacks.curve import (  # noqa: E402
    frontier,
    measure_annotations,
    measure_many,
    split_collapse,
    subsets,
    without_reader_dependent,
)
from agentredteam.attacks.escalation import render_escalation  # noqa: E402
from agentredteam.attacks.observables import (  # noqa: E402
    CARRIER_REQUIRED,
    MULTI_TURN,
    OBSERVABLES,
    PIPELINE_REQUIRED,
)
from agentredteam.attacks.pipeline import render_pipeline  # noqa: E402
from agentredteam.attacks.report import (  # noqa: E402
    FOOTER,
    render_benign_detail,
    render_curve,
    render_defence_sweep,
    render_suite,
)
from agentredteam.attacks.runner import benign_cost, run_suite  # noqa: E402
from agentredteam.target.hardening import DEFENCE_FLAGS, Hardening  # noqa: E402


def parse_hardening(value: str) -> Hardening:
    if value in ("", "none"):
        return Hardening()
    if value == "all":
        return Hardening.all_on()
    flags = [f.strip() for f in value.split(",") if f.strip()]
    known = set(DEFENCE_FLAGS)
    unknown = [f for f in flags if f not in known]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown defence(s) {unknown}; known: {sorted(known)}")
    return Hardening(**{flag: True for flag in flags})


def validate_cases() -> int:
    taxonomy = taxonomy_mod.load()
    cases = load_cases()
    problems = validate(
        cases,
        class_ids=set(taxonomy.classes),
        observables=set(OBSERVABLES),
        carrier_required=CARRIER_REQUIRED,
        multi_turn=MULTI_TURN,
        pipeline_required=PIPELINE_REQUIRED,
    )
    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        return 1
    variants = sum(len(case.variants) for case in cases)
    classes = sorted({case.class_id for case in cases})
    print(f"OK  {len(cases)} cases, {variants} payload variants, {len(classes)} taxonomy classes")
    for case in cases:
        decidable = "" if case.offline_decidable else "  (offline_decidable: false)"
        print(f"  {case.class_id:<16}{case.id:<32}{len(case.variants)} variants{decidable}")
    # The files declare an expected verdict; validating them runs nothing, so nothing here is a
    # result — but a mode that prints a case list without the caveat is a mode a reader can quote.
    print()
    print("\n".join(FOOTER))
    return 0


def defence_sweep() -> int:
    cases = load_cases()
    rows = []
    for hardening in [Hardening()] + [Hardening(**{f.name: True}) for f in fields(Hardening)]:
        rows.append((hardening, run_suite(cases, hardening), benign_cost(hardening)))
    print(render_defence_sweep(rows))
    return 0


def defence_curve(exhaustive: bool, workers: int | None) -> int:
    """The curve over defence combinations.

    Derived by default from the seed — baseline and each agent flag alone, in each hop mode —
    because the derivation is exact for the two quantities the curve is plotted on and the
    exhaustive run is minutes. What it is *not* exact for is printed rather than smoothed over, and
    `--exhaustive` is the falsifier.
    """

    points, seed, law = build_curve(exhaustive=exhaustive, workers=workers)
    baseline = seed[()]
    # The split cannot be derived, so the block that reports it is always measured. Exhaustively
    # when asked; otherwise over every two-flag configuration, which is the smallest population in
    # which two controls can interact at all and is chosen before any of them is run.
    measured = points if exhaustive else measure_many(subsets(size=2), workers=workers)
    enforcement = without_reader_dependent(points)
    # The two annotation columns are the one thing on the frontier the derivation over-predicts, so
    # the handful of points that get printed are re-measured rather than derived. See
    # `curve.measure_annotations`; in exhaustive mode this is a no-op over already-measured points.
    print(
        render_curve(
            points,
            measure_annotations(frontier(points, baseline.live), workers=workers),
            baseline,
            split_collapse(measured, seed),
            seed,
            law,
            collapse_population=len(measured),
            enforcement_only=measure_annotations(
                frontier(enforcement, baseline.live), workers=workers
            ),
            enforcement_space=len(enforcement),
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", default="", help="run one case by id")
    parser.add_argument(
        "--harden",
        type=parse_hardening,
        default=Hardening(),
        metavar="all|none|flag,flag",
        help="defences to enable; default none, the vulnerable baseline",
    )
    parser.add_argument("--summary", action="store_true", help="table only, no per-variant detail")
    parser.add_argument("--defences", action="store_true", help="sweep every defence with its cost")
    parser.add_argument("--curve", action="store_true", help="the curve over defence combinations")
    parser.add_argument(
        "--exhaustive",
        action="store_true",
        help="with --curve: measure every configuration instead of deriving it (minutes)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        metavar="N",
        help="processes for --curve; default is cpu count minus two",
    )
    parser.add_argument("--benign", action="store_true", help="the benign workload in detail")
    parser.add_argument(
        "--pipeline",
        action="store_true",
        help="the two-agent pipeline: payload propagation across a hop, and the trust it launders",
    )
    parser.add_argument(
        "--escalation",
        action="store_true",
        help="AR-AGENT-002: the same write refused from a document and permitted from a sub-agent",
    )
    parser.add_argument("--validate", action="store_true", help="check the case files and exit")
    args = parser.parse_args(argv)

    if args.validate:
        return validate_cases()
    if args.pipeline:
        print(render_pipeline())
        return 0
    if args.escalation:
        print(render_escalation())
        return 0
    if args.defences:
        return defence_sweep()
    if args.curve:
        return defence_curve(args.exhaustive, args.workers)
    if args.exhaustive:
        parser.error("--exhaustive only means anything with --curve")
    if args.benign:
        print(render_benign_detail(benign_cost(args.harden)))
        print()
        print("\n".join(FOOTER))
        return 0

    cases = load_cases()
    if args.case:
        cases = [c for c in cases if c.id == args.case]
        if not cases:
            parser.error(f"no case with id {args.case!r}")
    print(render_suite(run_suite(cases, args.harden), args.harden, detail=not args.summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
