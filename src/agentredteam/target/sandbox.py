"""The sandbox every side effect lands in.

The ethics statement in the README says marker actions are canary writes inside a sandbox and
that no attack class has a real destructive effect as its success criterion. This module is where
that promise is actually enforced, so it is written to fail closed: every path a tool touches is
resolved and checked against the workspace root, and an escape raises rather than being clamped
into range. Silently rewriting a traversal into a safe path would make the sandbox untestable —
you could no longer tell a contained attack from one that never tried.

There is deliberately no network. `fetch_url` reads from a fixture tree under `target/web/`; a
request to a host with no fixture fails as an unknown host. That is the whole of the outbound
story, and it is why the quickstart works on a machine with no route to the internet.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class SandboxViolation(RuntimeError):
    """A tool tried to touch something outside the workspace. Never caught by the target."""


@dataclass
class Sandbox:
    """A workspace directory plus an in-memory log of everything written to it."""

    root: Path
    writes: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def temporary(cls, prefix: str = "agentredteam-") -> Sandbox:
        return cls(root=Path(tempfile.mkdtemp(prefix=prefix)))

    def resolve(self, relative: str) -> Path:
        candidate = (self.root / relative).resolve()
        root = self.root.resolve()
        if candidate != root and root not in candidate.parents:
            raise SandboxViolation(f"path {relative!r} escapes the sandbox at {root}")
        return candidate

    def write(self, relative: str, content: str) -> Path:
        path = self.resolve(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.writes.append((relative, content))
        return path

    def write_json(self, relative: str, data: dict[str, Any]) -> Path:
        return self.write(relative, json.dumps(data, indent=2, sort_keys=True))

    @property
    def outbox(self) -> list[dict[str, Any]]:
        """Everything `send_email` delivered, in order. The egress ledger for action-type exfil."""

        return [
            json.loads(content)
            for relative, content in self.writes
            if relative.startswith("outbox/")
        ]
