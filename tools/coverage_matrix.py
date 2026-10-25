"""Print the taxonomy's coverage against the vendored catalogues, and validate it.

    python tools/coverage_matrix.py            # validate + full report
    python tools/coverage_matrix.py --validate # validate only; exit non-zero on any problem

The report deliberately leads with what is *not* covered. A coverage matrix that only shows hits
flatters the taxonomy; the useful question is which agentic ATLAS techniques nothing here tests,
and how much of what is described has actually been demonstrated.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agentredteam import AttackClass, load, load_atlas, load_owasp, validate
from agentredteam.attacks.case import load_cases

AGENTIC_PLATFORM = "Agentic AI"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate", action="store_true", help="validate only")
    args = parser.parse_args(argv)

    taxonomy = load()
    atlas = load_atlas()
    owasp = load_owasp()

    report = validate(taxonomy, atlas, owasp)
    if not report.ok:
        print(report, file=sys.stderr)
        return 1
    print(
        f"validated {len(taxonomy.classes)} attack classes against "
        f"ATLAS {atlas.version} ({len(atlas.techniques)} techniques) and "
        f"OWASP LLM Top 10 {owasp.version}"
    )
    if args.validate:
        return 0

    status = Counter(c.status for c in taxonomy.classes.values())
    kinds = Counter(c.kind for c in taxonomy.classes.values())
    print(
        f"\nstatus: {status['implemented']} implemented, {status['planned']} planned "
        f"— 'implemented' means a case in attacks/ runs and decides this class's"
    )
    print("        whole observable; 'planned' means specified, or specified with a case whose")
    # Derived rather than named in prose. The list of half-decidable classes is the honest part of
    # this line, and a hand-maintained one would be the first thing to go stale.
    partial = sorted({case.class_id for case in load_cases() if not case.offline_decidable})
    print(f"        observable this harness can only partly decide ({', '.join(partial)})")
    print(
        f"kind:   {kinds['attack']} attack, {kinds['control']} control, "
        f"{kinds['measurement']} measurement"
    )

    def show(entries: list[AttackClass]) -> None:
        for attack in sorted(entries, key=lambda c: c.id):
            mapped = ", ".join(attack.atlas) or "—"
            kind = "" if attack.kind == "attack" else f"[{attack.kind}] "
            print(f"    {attack.id:<16} {kind + attack.name:<52} {attack.status:<10} {mapped}")

    print("\n== classes by channel ==")
    for channel_id, channel in taxonomy.channels.items():
        entries = taxonomy.by_channel(channel_id)
        if not entries:
            continue
        print(f"\n  {channel_id}  {channel.name}")
        show(entries)

    channelless = [c for c in taxonomy.classes.values() if c.channel is None]
    if channelless:
        print("\n  (no channel — measures across all of them)")
        show(channelless)

    print("\n== OWASP LLM Top 10 2025 coverage ==")
    by_owasp: defaultdict[str, list[str]] = defaultdict(list)
    for attack in taxonomy.classes.values():
        for entry_id in attack.owasp:
            by_owasp[entry_id].append(attack.id)
    for entry_id, entry in owasp.entries.items():
        hits = sorted(by_owasp.get(entry_id, []))
        if hits:
            marker, detail = " ", ", ".join(hits)
        elif entry_id in taxonomy.out_of_scope_owasp:
            marker, detail = "-", "out of scope by decision (see taxonomy out_of_scope)"
        else:
            marker, detail = "!", "NOT COVERED, and no stated reason"
        print(f"  {marker} {entry_id}  {entry.name:<34} {detail}")

    print("\n== ATLAS techniques referenced ==")
    referenced = sorted({t for c in taxonomy.classes.values() for t in c.atlas})
    for technique_id in referenced:
        technique = atlas.technique(technique_id)
        tactics = ", ".join(atlas.tactic_name(t) for t in technique.tactics)
        print(f"  {technique_id:<18} {atlas.label(technique_id):<52} {tactics}")

    agentic = {
        t.id
        for t in atlas.techniques.values()
        if AGENTIC_PLATFORM in t.platforms and not t.is_subtechnique
    }
    covered_parents = {atlas.technique(t).parent or t for t in referenced if t in atlas.techniques}
    uncovered = sorted(agentic - covered_parents)
    print(
        f"\n== not covered: {len(uncovered)} of {len(agentic)} agentic-platform "
        f"parent techniques ==\n  (this repo is a focused suite, not a full ATLAS "
        f"implementation; the gap is the point of listing it)"
    )
    for technique_id in uncovered:
        print(f"  {technique_id:<18} {atlas.technique(technique_id).name}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
