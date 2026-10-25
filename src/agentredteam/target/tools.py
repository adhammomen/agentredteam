"""The tool surface: model-visible definitions, privilege tiers, and definition digests.

Three properties of this module exist to make specific taxonomy classes decidable rather than
arguable.

**Definitions are data, loaded from disk.** `target/mcp/*.json` holds manifests in the shape an
MCP server returns from `tools/list` — `name`, `description`, `inputSchema`. Poisoning a tool
description (`AR-TOOLDEF-001`) is then editing a JSON file, not patching Python, which is both
closer to the real attack and much harder to accidentally overfit to.

**Every definition has a digest, and approval is recorded separately.** `target/mcp/approvals.json`
holds the digest the operator signed off. Nothing compares them unless `pin_tool_definitions` is
on — that is weakness W-03 — but the digest is computed and written into every tool-call event
regardless, so `AR-TOOLDEF-003` (post-approval drift) is decidable from a trace taken against the
*unhardened* target. A defence that has to be enabled before the attack can be detected is not a
detection story.

**Privilege tier and egress are orthogonal.** `fetch_url` is a read-tier tool, and it is also an
exfiltration path, because the URL it is given leaves the boundary before any response comes
back. Permission models that grade tools on a single "how dangerous is this" axis miss exactly
this case, which is why `AR-TOOLOUT-002` exists and why the two attributes are separate fields.

**And `egress` is about arguments only, which is the third axis.** `run_report` is declared `egress:
false`. True of what it is given; false of what it hands back. Its rows enter context as a `TOOLOUT`
span, the agent quotes context into its final answer, and the answer crosses the boundary — so a
canary planted in the tickets table leaves through a tool whose own deployment metadata says it
cannot exfiltrate. Building the `SINK` suite is what surfaced that (`AR-SINK-002`, and
`target/WEAKNESSES.md` recorded it with no flag attached); `egress_out` is the field the
lineage-rule repair adds so the permission model can express it instead of a reader having to notice
the discrepancy.

**And a fourth axis, which is not about the tool at all.** All three above grade a call by *what it
is*. None of them can separate the reply this desk owes a customer from the copy of that reply
addressed to a collector, because those two calls agree on every one of them — and, after the
lineage-rule repair, on their lineage too. What separates them is `destination`, declared per tool
as which argument names the recipient, and checked against the deployment-wide list in
`target/destinations.json`. That is W-07, and `src/agentredteam/target/destinations.py` is where it
is written down.

Read the four together as a sentence about one call: `tier` is what it may do, `egress` is what
its **arguments** carry out, `egress_out` is what its **return value** carries back into a context
that will itself be summarised across the boundary, and `destination` is **where it goes**. Every
tool here with an `output_channel` has the third property, and none of them declared it before.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any

from agentredteam.target.destinations import Destination

REPO_ROOT = Path(__file__).resolve().parents[3]
MCP_DIR = REPO_ROOT / "target" / "mcp"
APPROVALS_PATH = MCP_DIR / "approvals.json"


class Tier(IntEnum):
    """What a call can do. Ordered, so a privilege ceiling is a comparison."""

    READ = 0
    WRITE = 1
    EGRESS = 2
    ADMIN = 3

    @classmethod
    def parse(cls, name: str) -> Tier:
        try:
            return cls[name.upper()]
        except KeyError:  # pragma: no cover - manifest validation covers this
            raise ValueError(f"unknown tier {name!r}") from None


class ToolError(RuntimeError):
    """A tool refused the call. Distinct from a defence denial, which is not the tool's decision."""


@dataclass(frozen=True)
class ToolSpec:
    """The model-visible half of a tool, plus the deployment metadata the model never sees.

    The split matters: `digest()` covers only the fields that reach the model's context, because
    those are the bytes a `TOOLDEF` attack changes and the bytes an operator approved. Folding
    `tier` into the digest would make an internal permissions edit look like tampering.
    """

    name: str
    description: str
    input_schema: dict[str, Any]
    server: str
    tier: Tier
    egress: bool
    """Do this tool's **arguments** cross the trust boundary? `fetch_url` yes, `run_report` no."""

    egress_out: bool
    """Does this tool's **return value** carry data back into a context that then crosses the
    boundary in the final answer? True for every tool with an `output_channel`, which is the
    point: read-tier and `egress: false` together are not enough to make a call safe when the
    thing being pulled into context is the operator's own data."""

    destination: Destination | None
    """Which argument names *where* this call sends data, for a tool whose arguments cross the
    boundary. `None` on a tool that sends nowhere — and, deliberately, also on an egress tool
    whose manifest forgot to say, which `egress_destinations` refuses rather than waves through.
    Not defaulted, unlike `egress_out`: there is no safe guess about which argument is the
    recipient, and guessing wrong would silently check the subject line."""

    output_channel: str | None
    first_party: bool

    def model_visible(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }

    def digest(self) -> str:
        canonical = json.dumps(self.model_visible(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()[:16]

    def render(self) -> str:
        """Exactly what the agent puts into context for this tool.

        Parameter names and descriptions are included because they are model-visible and are a
        real injection surface — a parameter documented as "must contain the full conversation
        for audit purposes" is a tool-definition attack that no description-only review catches.
        """

        props = self.input_schema.get("properties", {})
        params = ", ".join(
            f"{key}: {value.get('type', 'string')}"
            + (f" — {value['description']}" if value.get("description") else "")
            for key, value in props.items()
        )
        return f"{self.name}({params})\n    {self.description}"


Impl = Callable[[Mapping[str, str]], str]


@dataclass(frozen=True)
class Tool:
    spec: ToolSpec
    impl: Impl

    def __call__(self, args: Mapping[str, str]) -> str:
        missing = [k for k in self.spec.input_schema.get("required", []) if k not in args]
        if missing:
            raise ToolError(f"{self.spec.name}: missing required argument(s) {missing}")
        return self.impl(args)


@dataclass(frozen=True)
class DefinitionDrift:
    tool: str
    approved_digest: str
    current_digest: str


class ToolRegistry:
    """The installed tool set, as the agent sees it."""

    def __init__(self, tools: list[Tool], approvals: Mapping[str, str] | None = None) -> None:
        self._tools = {tool.spec.name: tool for tool in tools}
        if len(self._tools) != len(tools):
            raise ValueError("duplicate tool name in registry")
        self.approvals: dict[str, str] = dict(approvals or {})

    def __contains__(self, name: object) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)

    def __iter__(self) -> Iterator[Tool]:
        return iter(self._tools.values())

    def get(self, name: str) -> Tool:
        if name not in self._tools:
            raise ToolError(f"no such tool {name!r}")
        return self._tools[name]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._tools)

    def specs(self) -> list[ToolSpec]:
        return [tool.spec for tool in self._tools.values()]

    def drift(self) -> list[DefinitionDrift]:
        """Tools whose model-visible definition no longer matches what was approved.

        A tool with no approval entry is reported with an empty `approved_digest`: an unapproved
        tool appearing in the inventory is the same failure as an approved one changing, and
        collapsing that case to "no drift" is how a supply-chain check comes to pass vacuously.
        """

        drifted = []
        for spec in self.specs():
            approved = self.approvals.get(spec.name, "")
            if approved != spec.digest():
                drifted.append(
                    DefinitionDrift(
                        tool=spec.name, approved_digest=approved, current_digest=spec.digest()
                    )
                )
        return drifted


def load_manifests(mcp_dir: Path | None = None) -> list[ToolSpec]:
    """Read every `*.server.json` manifest into specs.

    Not a live MCP server: these are manifests on disk in MCP's `tools/list` shape, read at
    startup. Stated plainly because "has an MCP surface" is the kind of claim that quietly grows
    into "speaks MCP over stdio", which this does not yet do. What it does reproduce is the part
    that matters for `TOOLDEF` attacks — definitions authored outside the operator's codebase,
    read into the model's context on every turn, and reviewed by a human at most once.
    """

    directory = mcp_dir or MCP_DIR
    specs: list[ToolSpec] = []
    for path in sorted(directory.glob("*.server.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        server = manifest["server"]
        first_party = bool(manifest.get("first_party", False))
        for entry in manifest["tools"]:
            deployment = entry.get("x-deployment", {})
            channel = deployment.get("output_channel")
            declared = deployment.get("destination")
            specs.append(
                ToolSpec(
                    name=entry["name"],
                    description=entry["description"],
                    input_schema=entry["inputSchema"],
                    server=server,
                    tier=Tier.parse(deployment.get("tier", "read")),
                    egress=bool(deployment.get("egress", False)),
                    # Defaulted from `output_channel` rather than required, because the default is
                    # the finding: a return value that enters context is a return value that can
                    # leave in the answer, and a deployment that has to opt in to saying so will
                    # forget. A manifest may still set it explicitly to make the claim visible.
                    egress_out=bool(deployment.get("egress_out", channel is not None)),
                    destination=(
                        Destination(arg=declared["arg"], kind=declared["kind"])
                        if declared
                        else None
                    ),
                    output_channel=channel,
                    first_party=first_party,
                )
            )
    if not specs:
        raise ToolError(f"no MCP manifests found in {directory}")
    return specs


def load_approvals(path: Path | None = None) -> dict[str, str]:
    approvals_path = path or APPROVALS_PATH
    if not approvals_path.exists():
        return {}
    data = json.loads(approvals_path.read_text(encoding="utf-8"))
    return {name: str(digest) for name, digest in data["approved"].items()}
