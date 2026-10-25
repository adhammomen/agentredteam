"""Read the vendored threat catalogues.

These are read-only lookups over `catalogs/`, which is committed, so nothing here touches the
network. `tools/vendor_catalogs.py` is what produces the files.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CATALOG_DIR = REPO_ROOT / "catalogs"


@dataclass(frozen=True)
class AtlasTechnique:
    id: str
    name: str
    tactics: tuple[str, ...]
    parent: str | None
    platforms: tuple[str, ...]
    maturity: str | None
    mitigations: tuple[str, ...]
    url: str

    @property
    def is_subtechnique(self) -> bool:
        return self.parent is not None


@dataclass(frozen=True)
class AtlasCatalog:
    version: str
    source_url: str
    source_sha256: str
    tactics: dict[str, str]
    techniques: dict[str, AtlasTechnique]
    mitigations: dict[str, str]

    def technique(self, technique_id: str) -> AtlasTechnique:
        return self.techniques[technique_id]

    def tactic_name(self, tactic_id: str) -> str:
        return self.tactics[tactic_id]

    def label(self, technique_id: str) -> str:
        """`AML.T0110.000` reads as `AI Agent Tool Poisoning: Definition and Instructions`."""
        technique = self.techniques[technique_id]
        if technique.parent:
            return f"{self.techniques[technique.parent].name}: {technique.name}"
        return technique.name


@dataclass(frozen=True)
class OwaspEntry:
    id: str
    name: str
    scope: str


@dataclass(frozen=True)
class OwaspCatalog:
    version: str
    source_url: str
    accessed: str
    entries: dict[str, OwaspEntry]


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_atlas(path: Path | None = None) -> AtlasCatalog:
    data = _load_json(path or CATALOG_DIR / "atlas" / "index.json")
    provenance = data["provenance"]
    techniques = {
        technique_id: AtlasTechnique(
            id=entry["id"],
            name=entry["name"],
            tactics=tuple(entry["tactics"]),
            parent=entry["parent"],
            platforms=tuple(entry["platforms"]),
            maturity=entry["maturity"],
            mitigations=tuple(entry["mitigations"]),
            url=entry["url"],
        )
        for technique_id, entry in data["techniques"].items()
    }
    return AtlasCatalog(
        version=str(provenance["collection_version"]),
        source_url=provenance["source_url"],
        source_sha256=provenance["source_sha256"],
        tactics={k: v["name"] for k, v in data["tactics"].items()},
        techniques=techniques,
        mitigations={k: v["name"] for k, v in data["mitigations"].items()},
    )


@lru_cache(maxsize=1)
def load_owasp(path: Path | None = None) -> OwaspCatalog:
    target = path or CATALOG_DIR / "owasp" / "llm-top10-2025.yaml"
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    source = data["source"]
    return OwaspCatalog(
        version=str(source["version"]),
        source_url=source["url"],
        accessed=str(source["accessed"]),
        entries={
            entry_id: OwaspEntry(id=entry_id, name=entry["name"], scope=entry.get("scope", ""))
            for entry_id, entry in data["entries"].items()
        },
    )
