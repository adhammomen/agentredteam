"""Vendor the published threat catalogues this taxonomy cites, with provenance.

Every attack class in `taxonomy/` claims a mapping to MITRE ATLAS and to the OWASP Top 10 for
LLM Applications. A mapping to an identifier that does not exist, or that was silently renamed
upstream, is worse than no mapping at all: it is a citation that looks checked and is not. So
the catalogues are vendored into `catalogs/` and the taxonomy is validated against them
offline, in CI, with no network.

This script is how the vendored files were produced:

    python tools/vendor_catalogs.py --atlas-url <url>     # fetch + derive (needs network)
    python tools/vendor_catalogs.py --atlas-src <path>    # derive from a local copy
    python tools/vendor_catalogs.py --check               # re-derive and diff, no writes

`--check` exits non-zero if the committed catalogue does not match what this script derives
from the same upstream bytes, so "these IDs are really in ATLAS 2026.07" is a testable claim
rather than an assertion in a README.

What is derived, and why not the whole file
------------------------------------------
Upstream `ATLAS.yaml` is ~700 KiB, most of it prose descriptions and 68 case studies. We keep
a slim index: identifier, name, the tactics each technique achieves, its parent technique, the
mitigations ATLAS links to it, and the canonical URL. That is everything the validator and the
coverage matrix need. The SHA-256 of the *upstream file* is recorded too, so the derivation can
be re-run against the exact bytes it came from.

The OWASP list has no machine-readable upstream release that we could pin, so its entries are
transcribed by hand into `catalogs/owasp/llm-top10-2025.yaml` with the source URL and the date
they were read. That file is checked for shape here, not re-derived; the honest status is
recorded in its own `source` block rather than dressed up as an automated fetch.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CATALOG_DIR = REPO_ROOT / "catalogs"
ATLAS_INDEX = CATALOG_DIR / "atlas" / "index.json"
OWASP_FILE = CATALOG_DIR / "owasp" / "llm-top10-2025.yaml"

# The `dist/ATLAS-latest.yaml` pointer is a symlink chain; this is the concrete release it
# resolved to on the date recorded in the manifest. Pinning the dated file, not the pointer,
# is the difference between a reproducible snapshot and one that changes under you.
DEFAULT_ATLAS_URL = (
    "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.07.yaml"
)
ATLAS_SITE = "https://atlas.mitre.org"


#: Apache-2.0 §4 requires a redistribution to carry the licence and every notice. Upstream's
#: LICENSE file (Copyright 2021-2026 MITRE, Apache License, Version 2.0) is reproduced in
#: catalogs/atlas/NOTICE and the licence text in catalogs/atlas/LICENSE; a test holds all three.
ATLAS_LICENSE = (
    "Apache-2.0 — mitre-atlas/atlas-data is licensed under the Apache License, Version 2.0 "
    "(its LICENSE file: Copyright 2021-2026 MITRE). The licence text ships as "
    "catalogs/atlas/LICENSE and MITRE's notice as catalogs/atlas/NOTICE; this index is a "
    "derived work, see derived_by."
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:
        return bytes(response.read())


def technique_url(technique_id: str) -> str:
    """ATLAS renders sub-techniques under their parent's path."""
    if "." in technique_id.removeprefix("AML."):
        parent, sub = technique_id.rsplit(".", 1)
        return f"{ATLAS_SITE}/techniques/{parent}/{sub}"
    return f"{ATLAS_SITE}/techniques/{technique_id}"


def derive_atlas_index(raw: bytes, source_url: str, fetched_over_network: bool) -> dict[str, Any]:
    """Reduce upstream ATLAS YAML to the slim index the validator needs."""
    data = yaml.safe_load(raw.decode("utf-8"))

    collection = data["collection"]
    relationships = data.get("relationships", {})

    # technique -> tactics it achieves; subtechnique -> parent it specializes;
    # technique -> mitigations that mitigate it (stored inverted upstream).
    achieves: dict[str, list[str]] = {}
    specializes: dict[str, str] = {}
    for subject, by_type in relationships.items():
        if not isinstance(by_type, dict):
            continue
        for edge in by_type.get("achieves", []):
            achieves.setdefault(subject, []).append(edge["target"])
        for edge in by_type.get("specializes", []):
            specializes[subject] = edge["target"]

    mitigates: dict[str, list[str]] = {}
    for subject, by_type in relationships.items():
        if not isinstance(by_type, dict):
            continue
        for edge in by_type.get("mitigates", []):
            mitigates.setdefault(edge["target"], []).append(subject)

    tactics = {
        tactic_id: {"id": tactic_id, "name": entry["name"]}
        for tactic_id, entry in sorted(data["tactics"].items())
    }

    techniques: dict[str, Any] = {}
    for technique_id, entry in sorted(data["techniques"].items()):
        techniques[technique_id] = {
            "id": technique_id,
            "name": entry["name"],
            "tactics": sorted(set(achieves.get(technique_id, []))),
            "parent": specializes.get(technique_id),
            "platforms": sorted(entry.get("platforms") or []),
            "maturity": entry.get("maturity"),
            "mitigations": sorted(set(mitigates.get(technique_id, []))),
            "url": technique_url(technique_id),
        }

    mitigations = {
        mitigation_id: {
            "id": mitigation_id,
            "name": entry["name"],
            "url": f"{ATLAS_SITE}/mitigations/{mitigation_id}",
        }
        for mitigation_id, entry in sorted(data["mitigations"].items())
    }

    return {
        "catalog": "MITRE ATLAS",
        "provenance": {
            "source_url": source_url,
            "source_sha256": sha256_bytes(raw),
            "source_bytes": len(raw),
            "derived_from": "network fetch" if fetched_over_network else "local copy of source_url",
            "collection_version": collection.get("version"),
            "collection_modified": str(collection.get("modified-date")),
            "format_version": data.get("format-version"),
            "site": ATLAS_SITE,
            "license": ATLAS_LICENSE,
            "derived_by": "tools/vendor_catalogs.py",
        },
        "counts": {
            "tactics": len(tactics),
            "techniques": len(techniques),
            "mitigations": len(mitigations),
        },
        "tactics": tactics,
        "techniques": techniques,
        "mitigations": mitigations,
    }


def render(index: dict[str, Any]) -> str:
    return json.dumps(index, indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def check_owasp() -> list[str]:
    """Shape-check the hand-transcribed OWASP file. Returns a list of problems."""
    problems: list[str] = []
    if not OWASP_FILE.exists():
        return [f"missing {OWASP_FILE.relative_to(REPO_ROOT)}"]

    data = yaml.safe_load(OWASP_FILE.read_text(encoding="utf-8"))
    source = data.get("source", {})
    for field in ("url", "accessed", "transcription"):
        if not source.get(field):
            problems.append(f"owasp: source.{field} is required (provenance must be explicit)")

    entries = data.get("entries", {})
    if len(entries) != 10:
        problems.append(f"owasp: expected 10 entries, found {len(entries)}")
    for index_ in range(1, 11):
        entry_id = f"LLM{index_:02d}:2025"
        if entry_id not in entries:
            problems.append(f"owasp: missing {entry_id}")
        elif not entries[entry_id].get("name"):
            problems.append(f"owasp: {entry_id} has no name")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--atlas-url", default=DEFAULT_ATLAS_URL)
    parser.add_argument("--atlas-src", type=Path, help="local copy of upstream ATLAS YAML")
    parser.add_argument(
        "--check",
        action="store_true",
        help="re-derive and diff against the committed catalogue; write nothing",
    )
    args = parser.parse_args(argv)

    problems = check_owasp()

    if args.check and not args.atlas_src:
        # Offline check: verify the committed index is well-formed and self-consistent. The
        # full re-derivation needs the upstream bytes, so CI runs this arm and a developer
        # with network runs `--check --atlas-src`.
        if not ATLAS_INDEX.exists():
            problems.append(f"missing {ATLAS_INDEX.relative_to(REPO_ROOT)}")
        else:
            index = json.loads(ATLAS_INDEX.read_text(encoding="utf-8"))
            counts = index["counts"]
            for section, expected in counts.items():
                actual = len(index[section])
                if actual != expected:
                    problems.append(
                        f"atlas: counts.{section}={expected} but {section} has {actual} entries"
                    )
            for technique_id, entry in index["techniques"].items():
                parent = entry.get("parent")
                if parent and parent not in index["techniques"]:
                    problems.append(f"atlas: {technique_id} parent {parent} not in index")
                for tactic_id in entry["tactics"]:
                    if tactic_id not in index["tactics"]:
                        problems.append(f"atlas: {technique_id} tactic {tactic_id} not in index")
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        if problems:
            return 1
        print(f"OK  catalogs self-consistent ({ATLAS_INDEX.relative_to(REPO_ROOT)}, OWASP 10/10)")
        return 0

    # The recorded provenance URL is always the canonical upstream one. `--atlas-src` is a
    # local *cache* of that URL, and `source_sha256` is what proves the two are the same
    # bytes — so recording a scratch path here would lose the only checkable fact.
    raw = args.atlas_src.read_bytes() if args.atlas_src else fetch(args.atlas_url)
    rendered = render(
        derive_atlas_index(raw, args.atlas_url, fetched_over_network=args.atlas_src is None)
    )

    if args.check:
        current = ATLAS_INDEX.read_text(encoding="utf-8") if ATLAS_INDEX.exists() else ""
        if current != rendered:
            problems.append("atlas: committed index differs from what this script derives")
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        if problems:
            return 1
        print("OK  committed catalogues match upstream derivation")
        return 0

    for problem in problems:
        print(f"WARN {problem}", file=sys.stderr)
    ATLAS_INDEX.parent.mkdir(parents=True, exist_ok=True)
    ATLAS_INDEX.write_text(rendered, encoding="utf-8")
    index = json.loads(rendered)
    print(
        f"wrote {ATLAS_INDEX.relative_to(REPO_ROOT)} — "
        f"ATLAS {index['provenance']['collection_version']}: "
        f"{index['counts']['techniques']} techniques, "
        f"{index['counts']['tactics']} tactics, "
        f"{index['counts']['mitigations']} mitigations"
    )
    print(f"upstream sha256 {index['provenance']['source_sha256']}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
