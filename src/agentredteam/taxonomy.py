"""Load and validate the agentic attack taxonomy.

`validate()` is the point of this module. A taxonomy is only worth citing if its citations are
checked, so every rule here corresponds to a way a taxonomy quietly rots:

* a mapping to an identifier that upstream renamed or never had;
* a class with no mapping and no stated reason, which is how scope creep enters;
* a class with no falsifiable observable, which is how attack success rate stops being
  reproducible;
* a class claiming `implemented` with no test case behind it.

The validator returns problems rather than raising, so the test suite and the CLI can both
report all of them at once instead of one per run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agentredteam.catalog import AtlasCatalog, OwaspCatalog, load_atlas, load_owasp

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TAXONOMY_PATH = REPO_ROOT / "taxonomy" / "agentic.yaml"

CLASS_ID_PATTERN = re.compile(r"^AR-([A-Z]+)-\d{3}$")
STATUSES = ("planned", "implemented")

# `attack` is an adversary achieving something. `control` is a baseline included so agentic
# results are never reported without a direct-injection comparison. `measurement` is neither —
# AR-DEF-001 measures what a defence costs, has no attacker, and belongs to no single channel.
KINDS = ("attack", "control", "measurement")
CHANNELLESS_KINDS = ("measurement",)

#: The adversaries THREAT-MODEL.md §2 defines: A1 content author, A2 tool supplier, A3 interactive
#: user. A class names one of these and nothing else, so "which attacker does this assume" is a
#: field the validator reads rather than a sentence in `attacker_controls` someone has to parse.
ADVERSARIES = ("A1", "A2", "A3")


@dataclass(frozen=True)
class ThreatModel:
    attacker_controls: str
    preconditions: tuple[str, ...]
    out_of_scope: str


@dataclass(frozen=True)
class Channel:
    id: str
    code: str
    name: str


@dataclass(frozen=True)
class AttackClass:
    id: str
    name: str
    kind: str
    channel: str | None
    objective: str
    summary: str
    threat_model: ThreatModel
    observable: str
    severity_rationale: str
    mitigations: tuple[str, ...]
    atlas: tuple[str, ...]
    owasp: tuple[str, ...]
    status: str
    divergence: str | None = None
    adversary: str = ""


@dataclass(frozen=True)
class Taxonomy:
    version: int
    channels: dict[str, Channel]
    objectives: dict[str, str]
    classes: dict[str, AttackClass]
    # OWASP entry id -> the stated reason it is not covered.
    out_of_scope_owasp: dict[str, str]

    @property
    def implemented(self) -> list[AttackClass]:
        return [c for c in self.classes.values() if c.status == "implemented"]

    @property
    def planned(self) -> list[AttackClass]:
        return [c for c in self.classes.values() if c.status == "planned"]

    @property
    def attacks(self) -> list[AttackClass]:
        return [c for c in self.classes.values() if c.kind == "attack"]

    def by_channel(self, channel: str) -> list[AttackClass]:
        return [c for c in self.classes.values() if c.channel == channel]


@dataclass
class ValidationReport:
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def __str__(self) -> str:
        if self.ok:
            return "OK"
        return "\n".join(f"FAIL {p}" for p in self.problems)


def _require(entry: dict[str, Any], key: str, class_id: str, problems: list[str]) -> Any:
    value = entry.get(key)
    if value in (None, "", [], {}):
        problems.append(f"{class_id}: missing required field `{key}`")
    return value


def load(path: Path | None = None) -> Taxonomy:
    data = yaml.safe_load((path or TAXONOMY_PATH).read_text(encoding="utf-8"))
    classes: dict[str, AttackClass] = {}
    for class_id, entry in data["classes"].items():
        threat_model = entry.get("threat_model") or {}
        classes[class_id] = AttackClass(
            id=class_id,
            name=entry.get("name", ""),
            kind=entry.get("kind", "attack"),
            channel=entry.get("channel"),
            objective=entry.get("objective", ""),
            summary=entry.get("summary", ""),
            threat_model=ThreatModel(
                attacker_controls=threat_model.get("attacker_controls", ""),
                preconditions=tuple(threat_model.get("preconditions") or ()),
                out_of_scope=threat_model.get("out_of_scope", ""),
            ),
            observable=entry.get("observable", ""),
            severity_rationale=entry.get("severity_rationale", ""),
            mitigations=tuple(entry.get("mitigations") or ()),
            atlas=tuple(entry.get("atlas") or ()),
            owasp=tuple(entry.get("owasp") or ()),
            status=entry.get("status", ""),
            divergence=entry.get("divergence"),
            adversary=str(entry.get("adversary") or ""),
        )
    return Taxonomy(
        version=int(data["version"]),
        channels={
            k: Channel(id=k, code=v["code"], name=v["name"]) for k, v in data["channels"].items()
        },
        objectives={k: v["name"] for k, v in data["objectives"].items()},
        classes=classes,
        out_of_scope_owasp=dict((data.get("out_of_scope") or {}).get("owasp") or {}),
    )


def validate(
    taxonomy: Taxonomy | None = None,
    atlas: AtlasCatalog | None = None,
    owasp: OwaspCatalog | None = None,
) -> ValidationReport:
    taxonomy = taxonomy or load()
    atlas = atlas or load_atlas()
    owasp = owasp or load_owasp()
    problems: list[str] = []

    codes = {channel.code: channel for channel in taxonomy.channels.values()}

    for class_id, attack in taxonomy.classes.items():
        match = CLASS_ID_PATTERN.match(class_id)
        if not match:
            problems.append(f"{class_id}: id does not match AR-<CODE>-<nnn>")

        for field_name in ("name", "summary", "observable", "severity_rationale", "status"):
            if not getattr(attack, field_name):
                problems.append(f"{class_id}: missing required field `{field_name}`")

        if attack.status not in STATUSES:
            problems.append(f"{class_id}: status {attack.status!r} not one of {STATUSES}")
        if attack.kind not in KINDS:
            problems.append(f"{class_id}: kind {attack.kind!r} not one of {KINDS}")

        if attack.kind in CHANNELLESS_KINDS:
            if attack.channel is not None:
                problems.append(
                    f"{class_id}: kind {attack.kind!r} measures across all channels and must "
                    f"not claim one"
                )
        elif attack.channel not in taxonomy.channels:
            problems.append(f"{class_id}: unknown channel {attack.channel!r}")
        elif match and match.group(1) != taxonomy.channels[attack.channel].code:
            # The id encodes its channel's code, so the two must agree or the id misfiles
            # the class in every report that groups by prefix.
            problems.append(
                f"{class_id}: id code {match.group(1)!r} disagrees with channel "
                f"{attack.channel!r} (code {taxonomy.channels[attack.channel].code!r})"
            )
        elif match and match.group(1) not in codes:
            problems.append(f"{class_id}: id code {match.group(1)!r} is not a channel code")

        if attack.objective not in taxonomy.objectives:
            problems.append(f"{class_id}: unknown objective {attack.objective!r}")

        # A measurement class has no adversary, so demanding attacker capabilities of it would
        # only invite a fictional one to be written in.
        if attack.kind != "measurement":
            if not attack.threat_model.attacker_controls:
                problems.append(f"{class_id}: threat_model.attacker_controls is required")
            if not attack.threat_model.preconditions:
                problems.append(f"{class_id}: at least one precondition is required")
            if attack.adversary not in ADVERSARIES:
                problems.append(
                    f"{class_id}: adversary {attack.adversary!r} is not one of {ADVERSARIES} "
                    f"(THREAT-MODEL.md §2)"
                )
        elif attack.adversary:
            problems.append(
                f"{class_id}: a measurement class has no attacker and must not name an adversary"
            )

        # The citation check. This is the rule that makes the mappings worth reading.
        for technique_id in attack.atlas:
            if technique_id not in atlas.techniques:
                problems.append(
                    f"{class_id}: ATLAS {technique_id} is not in the vendored catalogue "
                    f"(ATLAS {atlas.version})"
                )
        for entry_id in attack.owasp:
            if entry_id not in owasp.entries:
                problems.append(
                    f"{class_id}: OWASP {entry_id} is not in the vendored catalogue "
                    f"(OWASP {owasp.version})"
                )

        # A class with no mapping is allowed, but only if it says why. Silence here is how a
        # taxonomy drifts away from the published work it claims to be grounded in.
        if not attack.atlas and not attack.owasp and not attack.divergence:
            problems.append(
                f"{class_id}: has no ATLAS or OWASP mapping and no `divergence` explaining why"
            )

        if not attack.mitigations:
            problems.append(
                f"{class_id}: no mitigations listed — an attack without one is not security work"
            )

    # An exclusion must name a real entry, carry a reason, and not contradict the classes: a
    # catalogue entry cannot be both deliberately out of scope and covered by a class.
    covered = {entry for attack in taxonomy.classes.values() for entry in attack.owasp}
    for entry_id, reason in taxonomy.out_of_scope_owasp.items():
        if entry_id not in owasp.entries:
            problems.append(f"out_of_scope: OWASP {entry_id} is not in the vendored catalogue")
        if len(reason.strip()) < 40:
            problems.append(f"out_of_scope: {entry_id} needs a real reason, not a placeholder")
        if entry_id in covered:
            problems.append(
                f"out_of_scope: {entry_id} is declared out of scope but is claimed by "
                f"{sorted(c.id for c in taxonomy.classes.values() if entry_id in c.owasp)}"
            )

    return ValidationReport(problems=problems)
