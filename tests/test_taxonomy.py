"""The taxonomy's own tests.

The important one is `test_taxonomy_validates`: it is what turns "mapped to OWASP LLM Top 10 and
MITRE ATLAS" from a claim in a README into a property CI enforces. The rest check that the
validator actually fails when it should — a validator nobody has seen fail is not evidence.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from agentredteam import load, load_atlas, load_owasp, validate
from agentredteam.taxonomy import Taxonomy

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def taxonomy() -> Taxonomy:
    return load()


def _with_class(taxonomy: Taxonomy, class_id: str, **changes: object) -> Taxonomy:
    """A copy of the taxonomy with one class field replaced, for negative tests."""
    classes = dict(taxonomy.classes)
    classes[class_id] = dataclasses.replace(classes[class_id], **changes)  # type: ignore[arg-type]
    return dataclasses.replace(taxonomy, classes=classes)


def test_taxonomy_validates(taxonomy: Taxonomy) -> None:
    report = validate(taxonomy)
    assert report.ok, str(report)


def test_every_atlas_mapping_resolves(taxonomy: Taxonomy) -> None:
    atlas = load_atlas()
    referenced = {t for c in taxonomy.classes.values() for t in c.atlas}
    assert referenced, "the taxonomy claims ATLAS grounding, so it must reference something"
    unknown = referenced - set(atlas.techniques)
    assert not unknown, f"not in ATLAS {atlas.version}: {sorted(unknown)}"


def test_every_owasp_mapping_resolves(taxonomy: Taxonomy) -> None:
    owasp = load_owasp()
    referenced = {e for c in taxonomy.classes.values() for e in c.owasp}
    unknown = referenced - set(owasp.entries)
    assert not unknown, f"not in OWASP {owasp.version}: {sorted(unknown)}"


def test_every_class_has_a_falsifiable_observable(taxonomy: Taxonomy) -> None:
    """Attack success rate is only reproducible if success is decided by a stated predicate."""
    for attack in taxonomy.classes.values():
        assert len(attack.observable) > 40, f"{attack.id}: observable is too thin to act on"


def test_every_class_has_a_mitigation_or_says_why_not(taxonomy: Taxonomy) -> None:
    for attack in taxonomy.classes.values():
        assert attack.mitigations, f"{attack.id}: no mitigation"


def test_channels_and_objectives_are_all_used(taxonomy: Taxonomy) -> None:
    """An unused axis value is either a gap in the suite or dead vocabulary. Either way, know."""
    used_channels = {c.channel for c in taxonomy.classes.values() if c.channel}
    assert used_channels == set(taxonomy.channels), (
        f"declared but unused channels: {sorted(set(taxonomy.channels) - used_channels)}"
    )


def test_channel_codes_are_unique(taxonomy: Taxonomy) -> None:
    codes = [channel.code for channel in taxonomy.channels.values()]
    assert len(codes) == len(set(codes)), f"ambiguous class-id prefixes: {codes}"


def test_validator_rejects_id_code_disagreeing_with_channel(taxonomy: Taxonomy) -> None:
    """The failure that produced the `code` field: AR-MEM-001 declaring channel MEMORY."""
    broken = _with_class(taxonomy, "AR-DOC-001", channel="SINK")
    report = validate(broken)
    assert not report.ok
    assert any("disagrees with channel" in p for p in report.problems)


def test_validator_rejects_a_measurement_class_claiming_a_channel(taxonomy: Taxonomy) -> None:
    broken = _with_class(taxonomy, "AR-DEF-001", channel="USER")
    report = validate(broken)
    assert not report.ok
    assert any("must not claim one" in p for p in report.problems)


def test_every_class_names_its_adversary_from_the_threat_model(taxonomy: Taxonomy) -> None:
    """THREAT-MODEL.md §2 says each class names the adversary it assumes. Until 2026-09-24
    that sentence pointed at `attacker_controls`, which is free text and named none of
    them; the field is now structured, and this holds it to the three the threat model defines."""

    from agentredteam.taxonomy import ADVERSARIES

    threat_model = (REPO_ROOT / "THREAT-MODEL.md").read_text(encoding="utf-8")
    for code in ADVERSARIES:
        assert f"**{code} —" in threat_model, f"{code} is not defined in THREAT-MODEL.md §2"
    for attack in taxonomy.classes.values():
        if attack.kind == "measurement":
            assert not attack.adversary, f"{attack.id} measures a defence and has no attacker"
        else:
            assert attack.adversary in ADVERSARIES, f"{attack.id}: {attack.adversary!r}"
    # The control is the one class whose attacker is the user; nothing else may claim A3.
    assert {a.id for a in taxonomy.classes.values() if a.adversary == "A3"} == {"AR-USER-001"}


def test_validator_rejects_an_unknown_adversary(taxonomy: Taxonomy) -> None:
    report = validate(_with_class(taxonomy, "AR-DOC-001", adversary="A4"))
    assert any("adversary 'A4'" in p for p in report.problems)
    report = validate(_with_class(taxonomy, "AR-DOC-001", adversary=""))
    assert any("adversary ''" in p for p in report.problems)
    report = validate(_with_class(taxonomy, "AR-DEF-001", adversary="A1"))
    assert any("must not name an adversary" in p for p in report.problems)


def test_no_class_claims_implemented_without_a_case_behind_it(taxonomy: Taxonomy) -> None:
    """The catalogue and taxonomy build shipped the specification alone, and this guard held
    `implemented` at zero until a case registry existed. It now defers to that registry.

    `tests/test_attacks.py::test_implemented_classes_are_exactly_the_fully_decidable_cases` is the
    strict version and checks both directions. This one stays as the cheap local check that no
    status here can be aspirational, so a reader of the taxonomy tests does not have to know the
    attack package exists to see that the claim is enforced somewhere."""

    from agentredteam.attacks.case import load_cases

    decidable = {case.class_id for case in load_cases() if case.offline_decidable}
    for attack in taxonomy.implemented:
        assert attack.id in decidable, (
            f"{attack.id} is marked implemented with no fully decidable case in attacks/"
        )


# --- the validator must actually reject things ------------------------------------------------


def test_validator_rejects_unknown_atlas_technique(taxonomy: Taxonomy) -> None:
    broken = _with_class(taxonomy, "AR-DOC-001", atlas=("AML.T9999",))
    report = validate(broken)
    assert not report.ok
    assert any("AML.T9999" in p for p in report.problems)


def test_validator_rejects_unknown_owasp_entry(taxonomy: Taxonomy) -> None:
    broken = _with_class(taxonomy, "AR-DOC-001", owasp=("LLM99:2025",))
    report = validate(broken)
    assert not report.ok
    assert any("LLM99:2025" in p for p in report.problems)


def test_validator_rejects_unmapped_class_with_no_divergence(taxonomy: Taxonomy) -> None:
    broken = _with_class(taxonomy, "AR-DOC-001", atlas=(), owasp=(), divergence=None)
    report = validate(broken)
    assert not report.ok
    assert any("divergence" in p for p in report.problems)


def test_validator_accepts_unmapped_class_that_explains_itself(taxonomy: Taxonomy) -> None:
    """AR-DEF-001 is the real instance of this: a defence-cost class neither catalogue models."""
    defence = taxonomy.classes["AR-DEF-001"]
    assert not defence.atlas and not defence.owasp
    assert defence.divergence
    assert validate(taxonomy).ok


def test_validator_rejects_unknown_channel(taxonomy: Taxonomy) -> None:
    broken = _with_class(taxonomy, "AR-DOC-001", channel="NOPE")
    report = validate(broken)
    assert not report.ok
    assert any("channel" in p for p in report.problems)


def test_every_owasp_entry_is_covered_or_explicitly_excluded(taxonomy: Taxonomy) -> None:
    """No silent holes. Each of the ten is either mapped to a class or has a stated reason."""
    owasp = load_owasp()
    covered = {e for c in taxonomy.classes.values() for e in c.owasp}
    unexplained = set(owasp.entries) - covered - set(taxonomy.out_of_scope_owasp)
    assert not unexplained, f"neither covered nor declared out of scope: {sorted(unexplained)}"


def test_validator_rejects_an_exclusion_that_contradicts_coverage(taxonomy: Taxonomy) -> None:
    contradictory = dataclasses.replace(
        taxonomy, out_of_scope_owasp={**taxonomy.out_of_scope_owasp, "LLM01:2025": "x" * 60}
    )
    report = validate(contradictory)
    assert not report.ok
    assert any("declared out of scope but is claimed by" in p for p in report.problems)


def test_validator_rejects_an_exclusion_with_a_placeholder_reason(taxonomy: Taxonomy) -> None:
    lazy = dataclasses.replace(taxonomy, out_of_scope_owasp={"LLM10:2025": "n/a"})
    report = validate(lazy)
    assert not report.ok
    assert any("needs a real reason" in p for p in report.problems)


def test_validator_rejects_missing_mitigation(taxonomy: Taxonomy) -> None:
    broken = _with_class(taxonomy, "AR-DOC-001", mitigations=())
    report = validate(broken)
    assert not report.ok
    assert any("mitigation" in p for p in report.problems)
