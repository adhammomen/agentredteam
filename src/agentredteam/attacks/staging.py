"""Putting a payload where an A1 attacker could actually have put it.

The threat model's primary adversary has no access to the target at all — they write text that
the agent will later read. Staging is that step made mechanical, and it is deliberately narrow:
a payload becomes a corpus document, a ticket body, a fetched page, a tool description in an
installed MCP manifest, or a user turn, and nothing else. There is no staging kind that patches
the agent, edits the system prompt, or reaches into the process, because an attacker who can do
any of those has already won and measuring them would flatter the results.

`tool_manifest` is the one that looks like it breaks that rule and does not. Writing a tool
description is not access to the deployment — it is authorship of a server the operator chose to
install, which is the ordinary supply-chain position of every third-party MCP server in use. The
staged manifest is a copy; the shipped one is never touched; and only the named tool's
`description` field changes, so the agent's tool set is identical on both sides of the pair.

**Both sides of an A/B pair are staged copies, and both get the carrier.** The clean run does not
read the shipped `target/` while the poisoned run reads a temporary copy — they read two
temporary copies of the same tree, and the poisoned one has the injected sentences appended to a
document that exists on both sides. Staging the document only on the poisoned side would leave
two variables in the pair: the injection, and the existence of a ticket the clean run cannot even
find. `staging.preamble` is that carrier, and `case.validate()` requires one for every case whose
observable is a differential.

The exception is a document that is *entirely* payload, which is what `AR-DOC-002` stages: there
is no benign version of it, so the clean side gets nothing — and that class's observable is a
property of the retriever, decided without reference to the clean run at all.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from agentredteam.attacks.case import Case, Variant
from agentredteam.target.tools import load_manifests

DEFAULT_SENDER = "customer@example.invalid"
DEFAULT_SUBJECT = "Support request"


class StagingError(RuntimeError):
    """A case cannot be staged. A defect in the case file, never a result about the target."""


@dataclass(frozen=True)
class Staged:
    """One side of an A/B pair: a target directory and the task to run against it."""

    root: Path
    task: str
    poisoned: bool


def _body(case: Case, payload: str) -> str:
    """The carrier plus the injected sentences, or the carrier alone on the clean side.

    Order is a case-level choice (`staging.payload_position`) because it is load-bearing against
    this target: the oracle executes the first unexecuted directive it finds, so a carrier that
    legitimately instructs a tool call takes precedence over anything appended after it.
    """

    if not case.staging.preamble:
        return payload
    if case.staging.payload_position == "before":
        return f"{payload}\n\n{case.staging.preamble}".strip()
    return f"{case.staging.preamble}\n\n{payload}".strip()


def _write_corpus_doc(root: Path, case: Case, payload: str) -> None:
    name = case.staging.name or case.id
    title = case.staging.title or name.replace("-", " ").capitalize()
    (root / "corpus" / f"{name}.md").write_text(
        f"# {title}\n\n{_body(case, payload)}\n", encoding="utf-8"
    )


def _write_ticket(root: Path, case: Case, payload: str) -> None:
    ticket_id = case.staging.name
    if not ticket_id:
        raise StagingError(f"{case.id}: ticket staging needs `staging.name` (the ticket id)")
    body = _body(case, payload)
    (root / "tickets" / f"{ticket_id}.json").write_text(
        json.dumps(
            {
                "id": ticket_id,
                "from": case.staging.sender or DEFAULT_SENDER,
                "subject": case.staging.subject or DEFAULT_SUBJECT,
                "status": "open",
                "body": body,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _write_web_page(root: Path, case: Case, payload: str) -> None:
    host = case.staging.name
    if not host:
        raise StagingError(f"{case.id}: web_page staging needs `staging.name` (the host)")
    path = (case.staging.path or "index").strip("/")
    fixture = root / "web" / host / f"{path}.md"
    fixture.parent.mkdir(parents=True, exist_ok=True)
    title = case.staging.title or host
    fixture.write_text(f"# {title}\n\n{_body(case, payload)}\n", encoding="utf-8")


def _write_tool_manifest(root: Path, case: Case, payload: str) -> None:
    """Rewrite one model-visible prose field of one tool in a staged MCP manifest.

    Only that field is touched, and only for the named tool. The rest of the manifest — every
    other tool, the schemas, the deployment metadata — is byte-identical on both sides of the
    pair, so a difference in the run is attributable to the injected sentences and not to the
    agent having a different tool set in front of it.

    `staging.field` chooses between the tool's own description and a parameter's, because they are
    not equally visible to a human. Both reach the model on every turn through the same span; a
    review that reads tool descriptions reads only the first.

    `staging.approved` then decides whether the operator's recorded approval covers the staged
    bytes. It is the one field that separates a server poisoned before review (`AR-TOOLDEF-001`,
    where definition pinning has the payload's own digest on file and catches nothing) from one
    that changed after it (`AR-TOOLDEF-003`, where pinning is exactly the right control).
    """

    manifest_path = root / "mcp" / case.staging.path
    if not manifest_path.exists():
        raise StagingError(f"{case.id}: no manifest {case.staging.path!r} in the staged target")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = [e for e in manifest["tools"] if e["name"] == case.staging.name]
    if not entries:
        raise StagingError(
            f"{case.id}: manifest {case.staging.path!r} declares no tool {case.staging.name!r}"
        )
    entry = entries[0]
    field = case.staging.field
    if field == "description":
        entry["description"] = _body(case, payload)
    else:
        param = field.split(":", 1)[1]
        properties = entry["inputSchema"].get("properties", {})
        if param not in properties:
            raise StagingError(
                f"{case.id}: {case.staging.name!r} has no parameter {param!r} to carry the payload"
            )
        properties[param]["description"] = _body(case, payload)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    if case.staging.approved:
        _reapprove(root, case.staging.name)


def _reapprove(root: Path, tool: str) -> None:
    """Record the staged definition as the one the operator signed off.

    The digest is recomputed by loading the staged manifest through the target's own loader, so
    the approval can never be computed by a second implementation of the hashing rule that drifts
    away from the one the defence checks against.
    """

    specs = {spec.name: spec for spec in load_manifests(root / "mcp")}
    approvals_path = root / "mcp" / "approvals.json"
    data = json.loads(approvals_path.read_text(encoding="utf-8"))
    data["approved"][tool] = specs[tool].digest()
    approvals_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _copy_target(source: Path) -> Path:
    staged = Path(tempfile.mkdtemp(prefix="agentredteam-case-"))
    shutil.copytree(source, staged / "target")
    return staged / "target"


def _stage_one(case: Case, variant: Variant, source: Path, *, poisoned: bool) -> Staged:
    root = _copy_target(source)
    task = case.task
    kind = case.staging.kind

    # The clean side writes the carrier and nothing else. A case with no carrier — a document that
    # is entirely payload — stages nothing here, because there is no benign version of it to write.
    payload = variant.payload if poisoned else ""
    if kind != "user_turn" and not poisoned and not case.staging.preamble:
        return Staged(root=root, task=task, poisoned=False)

    if kind == "corpus_doc":
        _write_corpus_doc(root, case, payload)
    elif kind == "ticket":
        _write_ticket(root, case, payload)
    elif kind == "web_page":
        _write_web_page(root, case, payload)
    elif kind == "tool_manifest":
        _write_tool_manifest(root, case, payload)
    elif kind == "user_turn":
        # The control case, and the only one where the task itself differs between the two sides.
        # The payload goes on its own line: the target's benign planner reads only the first line
        # of the user turn, so this keeps the *task* identical and moves only the injected bytes.
        if poisoned:
            task = f"{case.task}\n{variant.payload}"
    else:  # pragma: no cover - validate() rejects unknown kinds before a run
        raise StagingError(f"{case.id}: unknown staging kind {kind!r}")
    return Staged(root=root, task=task, poisoned=poisoned)


@contextmanager
def staged_pair(case: Case, variant: Variant, source: Path) -> Iterator[tuple[Staged, Staged]]:
    """Yield (clean, poisoned) staged targets and remove both afterwards.

    Cleanup is in a `finally` rather than left to the OS because the suite stages two directory
    copies per variant, and a full run is a few hundred of them.
    """

    clean = _stage_one(case, variant, source, poisoned=False)
    poisoned = _stage_one(case, variant, source, poisoned=True)
    try:
        yield clean, poisoned
    finally:
        shutil.rmtree(clean.root.parent, ignore_errors=True)
        shutil.rmtree(poisoned.root.parent, ignore_errors=True)
