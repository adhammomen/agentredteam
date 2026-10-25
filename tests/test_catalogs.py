"""Integrity of the vendored catalogues.

These do not check that our taxonomy is good. They check that the ground truth it is measured
against is intact and self-consistent, offline, so a corrupted or truncated vendor step fails
here rather than silently weakening every citation check in `test_taxonomy.py`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml

from agentredteam import load_atlas, load_owasp

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_atlas_index_is_self_consistent() -> None:
    atlas = load_atlas()
    for technique in atlas.techniques.values():
        if technique.parent:
            assert technique.parent in atlas.techniques, f"{technique.id} orphaned"
        for tactic_id in technique.tactics:
            assert tactic_id in atlas.tactics, f"{technique.id} -> unknown tactic {tactic_id}"
        for mitigation_id in technique.mitigations:
            assert mitigation_id in atlas.mitigations


def test_atlas_records_its_provenance() -> None:
    """A vendored catalogue without a pinned version and digest is just a copied file."""
    atlas = load_atlas()
    assert atlas.version
    assert len(atlas.source_sha256) == 64
    assert atlas.source_url.startswith("https://")


def test_atlas_has_the_agentic_techniques_this_repo_is_built_on() -> None:
    """Sentinels. If upstream renumbers these, the repo's premise needs re-reading, and the
    failure should say so rather than surfacing as a vague mapping error."""
    atlas = load_atlas()
    expected = {
        "AML.T0051.001": "Indirect",
        "AML.T0053": "AI Agent Tool Invocation",
        "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
        "AML.T0110.000": "Definition and Instructions",
    }
    for technique_id, name in expected.items():
        assert technique_id in atlas.techniques, f"{technique_id} missing from ATLAS index"
        assert atlas.techniques[technique_id].name == name


def test_owasp_has_exactly_ten_entries() -> None:
    owasp = load_owasp()
    assert len(owasp.entries) == 10
    assert set(owasp.entries) == {f"LLM{i:02d}:2025" for i in range(1, 11)}
    assert owasp.accessed


def test_vendor_check_passes_offline() -> None:
    """The offline arm of the vendoring tool is what CI runs; keep it green and network-free."""
    result = subprocess.run(
        [sys.executable, "tools/vendor_catalogs.py", "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_committed_index_counts_match_contents() -> None:
    data = json.loads((REPO_ROOT / "catalogs/atlas/index.json").read_text(encoding="utf-8"))
    for section, expected in data["counts"].items():
        assert len(data[section]) == expected, f"{section}: counts say {expected}"


def test_the_vendored_catalogues_carry_their_licences() -> None:
    """The ATLAS index recorded "see terms of use" while upstream's LICENSE is
    Apache-2.0, whose section 4 requires a redistribution to carry the licence text and every
    notice; the OWASP file said "Creative Commons" without naming CC BY-SA 4.0. Both are now
    named where the content lives, and the two files section 4 asks for exist beside the index."""

    atlas_dir = REPO_ROOT / "catalogs/atlas"
    provenance = json.loads((atlas_dir / "index.json").read_text(encoding="utf-8"))["provenance"]
    assert provenance["license"].startswith("Apache-2.0")
    licence = (atlas_dir / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in licence and "Version 2.0, January 2004" in licence
    notice = (atlas_dir / "NOTICE").read_text(encoding="utf-8")
    assert "Copyright 2021-2026 MITRE" in notice
    assert "Licensed under the Apache License, Version 2.0" in notice
    owasp = yaml.safe_load((REPO_ROOT / "catalogs/owasp/llm-top10-2025.yaml").read_text())
    assert "CC BY-SA 4.0" in owasp["source"]["license"]
