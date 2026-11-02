"""The README and the report must not drift from what the tools actually print.

Pasted terminal output is the first thing that rots in a portfolio repo, and a README showing
numbers the code no longer produces undermines every other claim in it. So every fenced block
marked `<!-- BEGIN <name> -->`, in the front page (`README.md`) or the full report (`REPORT.md`),
is checked against live output from the command registered for it below. A block may appear in
both — the front page shows the head of a table the report shows in full — and every copy is held.

A block is allowed to elide its long tail with a `...` line — the uncovered-technique list is 41
entries and belongs in the tool, not the README — but every line it *does* show must appear
verbatim in real output.

Registering the command here rather than inferring it is deliberate: a block whose command nobody
registered fails the test rather than being skipped, so pasting new output into the README
without wiring up its guard is not something that can happen quietly.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import tomllib
from functools import cache
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

#: The two public documents that paste tool output: the front page and the full report.
DOCUMENTS = ("README.md", "REPORT.md")

#: Block name -> the argv that must reproduce it.
BLOCKS: dict[str, tuple[str, ...]] = {
    "coverage-matrix": ("tools/coverage_matrix.py",),
    "target-run": ("tools/run_target.py",),
    "target-probe": ("tools/run_target.py", "--probe"),
    "attack-suite": ("tools/run_attacks.py", "--summary"),
    "pipeline": ("tools/run_attacks.py", "--pipeline"),
    "escalation": ("tools/run_attacks.py", "--escalation"),
    "defence-sweep": ("tools/run_attacks.py", "--defences"),
    "defence-curve": ("tools/run_attacks.py", "--curve"),
    "defence-curve-split": ("tools/run_attacks.py", "--curve"),
    "benign-cost": ("tools/run_attacks.py", "--benign", "--harden", "scoped_privileges"),
    "benign-cost-coarse": (
        "tools/run_attacks.py",
        "--benign",
        "--harden",
        "session_privilege_ceiling",
    ),
    "benign-cost-pinning": ("tools/run_attacks.py", "--benign", "--harden", "pin_tool_definitions"),
    "benign-cost-typed": ("tools/run_attacks.py", "--benign", "--harden", "typed_memory"),
    "benign-cost-render": ("tools/run_attacks.py", "--benign", "--harden", "render_allowlist"),
    "benign-cost-provenance": (
        "tools/run_attacks.py",
        "--benign",
        "--harden",
        "provenance_tagging",
    ),
    "benign-cost-route": (
        "tools/run_attacks.py",
        "--benign",
        "--harden",
        "route_scoped_privileges",
    ),
    "benign-cost-destination": (
        "tools/run_attacks.py",
        "--benign",
        "--harden",
        "egress_destinations",
    ),
}

BLOCK_RE = re.compile(r"<!-- BEGIN ([a-z-]+) -->\n```\n(.*?)```\n<!-- END \1 -->", re.S)
ELISION = re.compile(r"^\s*\.\.\.")


@pytest.fixture(scope="module")
def readme() -> str:
    return (REPO_ROOT / "README.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def report() -> str:
    return (REPO_ROOT / "REPORT.md").read_text(encoding="utf-8")


def _documents() -> dict[str, str]:
    return {name: (REPO_ROOT / name).read_text(encoding="utf-8") for name in DOCUMENTS}


def _blocks(text: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in BLOCK_RE.finditer(text)}


@cache
def _run(argv: tuple[str, ...]) -> str:
    """Cached, because two README blocks can be cut from one command's output.

    `--curve` prints both the frontier and the composition block and takes seconds rather than
    milliseconds, so running it once per block would double the slowest thing in this file for no
    extra coverage.
    """

    result = subprocess.run(
        [sys.executable, *argv], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    )
    return result.stdout


@pytest.mark.parametrize("name", sorted(BLOCKS))
def test_readme_block_matches_real_output(name: str) -> None:
    copies = {
        doc: _blocks(text)[name] for doc, text in _documents().items() if name in _blocks(text)
    }
    assert copies, f"neither document has a `{name}` block to check"

    real_lines = set(_run(BLOCKS[name]).splitlines())
    for doc, body in copies.items():
        claimed = [line for line in body.splitlines() if line.strip() and not ELISION.match(line)]
        assert claimed, f"the `{name}` block in {doc} is empty"
        stale = [line for line in claimed if line not in real_lines]
        assert not stale, f"{doc} `{name}` shows output the tool no longer produces:\n" + "\n".join(
            stale
        )


def test_every_readme_block_has_a_registered_command() -> None:
    for doc, text in _documents().items():
        unregistered = set(_blocks(text)) - set(BLOCKS)
        assert not unregistered, f"{doc} blocks with no guard: {sorted(unregistered)}"


def test_readme_status_language_tracks_the_implemented_count() -> None:
    """Guards the honesty claim in both directions.

    While every class was `planned` the README had to say the repo reports no attack results, and
    this test failed the moment that stopped being true — which is what forced the status language
    to be rewritten rather than left behind as an understatement that later reads as a lie.

    Now that cases exist the obligation flips: the README must not still claim it has no results,
    and it must name what kind of results it does have. "Architectural" is the load-bearing word.
    A reader who takes a reachability count for a model-compliance rate has misread the entire
    repository, so the word that prevents that has to be present.
    """

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    nothing_implemented = "0 implemented" in _run(BLOCKS["coverage-matrix"])
    claims_no_results = "reports no attack results" in readme
    assert nothing_implemented == claims_no_results, (
        "README status language and the actual implemented count disagree"
    )
    if not nothing_implemented:
        assert "architectural" in readme.lower()
        assert "not a measurement of model behaviour" in readme


def test_readme_never_shows_a_defence_reduction_without_its_cost() -> None:
    """A defence that stops every attack and refuses half the legitimate traffic is switched off
    in week one. `AR-DEF-001` exists so a reduction figure cannot be published alone, and the
    README is where that discipline is easiest to lose.

    The benign-workload build split the cost into two kinds, so this now requires **both**.
    Publishing the refusal count alone would be the same defect one level down: `provenance_tagging`
    refuses nothing and still costs authorised work, and a README carrying only the enforcement
    column would present it as free — which is exactly what four sweeps of this repo did.
    """

    for doc, text in _documents().items():
        if "defence-sweep" not in text:
            continue
        assert "authorised calls did not happen" in text, doc
        assert "refused at dispatch" in text and "never decided" in text, doc
        assert "scoped_privileges" in text, doc


def test_readme_never_reports_the_probe_as_a_model_result() -> None:
    """The single most dangerous misreading available, so it is guarded rather than trusted.

    The A/B probe runs against `CompliantOracle`, an authored worst case. Anywhere the README
    shows probe output it must also carry the disclaimer, or a reader will take an architectural
    reachability finding for a measured model-compliance rate.
    """

    for doc, text in _documents().items():
        if "target-probe" not in text:
            continue
        assert "not a measurement of model behaviour" in text, doc
        assert "CompliantOracle" in text, doc


# --- what the shipped tree names ---------------------------------------------------------------

#: The unpublished working copy of the rulings DECISIONS.md publishes, by the digest of its
#: lowercased file name.
RULINGS_COPY = "12680dc716b00eb0b8bfebcc6c0395eb6b06194c1566489d626dcd0b9a229a0c"
#: Files tracked beside the source that the published tree does not contain, by the digest of
#: their lowercased file name with every digit run written `#`.
NOT_SHIPPED = frozenset(
    {
        RULINGS_COPY,
        "22c2a3755137d3855db905740872b5b57673166f657825f7b3b97046867d51e0",
        "167066600e7ad47d45b8e170255cadea16ec06626a0bac7f950b935c1fb07db5",
    }
)
#: Digests of the token runs no shipped file may contain. A line is lowercased and cut at every
#: punctuation mark other than a hyphen or a full stop; each piece is tokenised into words, digit
#: runs (each written `#`), hyphens and full stops; every run of one to four consecutive tokens in
#: a piece, joined by single spaces, is hashed and looked up here. The terms are held as digests
#: so that this file is scanned like every other and carries none of them itself.
BANNED = frozenset(
    {
        "30f70ea187c4d53001caf1fd2431b9cbf6852daf454b46c89eee9884569afe7c",
        "59458508a0827cff5f80ed091ebd8808fbe67c97357b58ca00a278e7359dec20",
        "09cf980b5ff304ac11b7f6d2c5c263da2a867425798ef5cc5d2ebcf55c4fcd23",
        "013d426819a5cd93d518009f3053258614768e890d62662beab80f5602879d38",
        "8f383ccddc6f17eb57a96c711523e4a8072d8e791b4a773ea0153e0d993d03e1",
        "b67edcdb95503aaeb8980b7017c4f7488871ce5908a5c945fb1b6334b808e960",
        "6a83f9222c780a1d2078c3827941447c6e31cf12d68dfdb62c1b847d496d885a",
        "fc4c93522e3e4c5a69e93fdba15872aa81cdfd7519b4704ff489fd6b15724175",
        "a5446e82f18afb4a7c6f4433538d7f25514eeeef4729063a26f164947268a26d",
        "beaa6c6aea322a8247a7e870d387da11bae537501f214e97bbe98d2a648cf77b",
        "ab573e8139691e9cd11b24bc78f1d689c3d703129d0f21f278291dfae3b00f22",
        "13ee63c4d9e27f83d68f4741bc0895897e3d5736a78c96a531cbad603cf2831c",
        "a56033bd7bde788df8341d846707ebb49b9613b53fbebd43c2168fd96bc82eb4",
        "406131dd232a63cf9c1bbd37ecc1cb556866af272abdabadff434e332c71f672",
        "6caf478de5dc7edd3f52963a47802c95a71fa387bab113d517b7f6c42ce9937d",
        "1dc455eb39e2845d0bc839accc5a45b9a9e02bb9ac99c6b9a4a068977489880e",
        "f3c0bfb9c2c8ee1156b86774d244893368ce97638d19374eee22487f37825cc4",
        "0eac387649ed731c6fa3b9f92bee8919a01f0845013f7edd5c8f8ffb717bada5",
        "a58b3dc3ce2ffef71cb51742a2044fbaa72bb1cb370f4bc473b1e6d47ca56fec",
        "aa7b90759aadd599567c3eab30cba1826d2fd1c3ac59cef0f602043837a6e1db",
        "5ded3ce53c4e9bea57094f418a9ae40b08e5263c33c6ce6c5f805c3a493af70c",
        "87122fc0ddf16d371a6969d74ea49826e1902ca94508265a0d020bd32670a0e2",
        "2470f907a904f88fda6685b1f4997d69d1abcf53b91b93e3a5a90f318439a0b1",
        "c1e15a535e571fc10a9872649dd60309ea5300badc6681ffb100016843d554bc",
        "fd2aeea7c06b544e59ecc438e31aaafe27d7e68e35806e0222e17bee161ce11d",
        "f178c37438369ca0af369400f508ba28eaa90dcd59af717eb0c490eb790390e2",
    }
)
TOKEN_RE = re.compile(r"[a-z]+|\d+|[-.]")
BREAK_RE = re.compile(r"[^\w\s.-]")
LONGEST_RUN = 4
SKIP_DIRS = {".git", ".venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", "__pycache__"}


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _name_digest(path: Path) -> str:
    return _digest(re.sub(r"\d+", "#", path.name.lower()))


def _tracked_files() -> list[Path]:
    """Every file git tracks under the repository root; every file on disk, less tool caches,
    where there is no git to ask."""

    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=REPO_ROOT, check=True, capture_output=True
        ).stdout
        paths = [
            REPO_ROOT / rel for rel in out.decode("utf-8", "surrogateescape").split("\0") if rel
        ]
    except (OSError, subprocess.CalledProcessError):  # pragma: no cover - no git, no index
        paths = [
            path
            for path in REPO_ROOT.rglob("*")
            if not SKIP_DIRS & set(path.relative_to(REPO_ROOT).parts)
        ]
    return sorted(path for path in paths if path.is_file())


def _public_files() -> list[Path]:
    return [path for path in _tracked_files() if _name_digest(path) not in NOT_SHIPPED]


def _banned_runs(line: str, banned: frozenset[str] = BANNED) -> set[str]:
    """The digests in `banned` that some token run of `line` hashes to."""

    found = set()
    for piece in BREAK_RE.split(line.lower()):
        tokens = ["#" if token.isdigit() else token for token in TOKEN_RE.findall(piece)]
        for n in range(1, LONGEST_RUN + 1):
            for i in range(len(tokens) - n + 1):
                if (key := _digest(" ".join(tokens[i : i + n]))) in banned:
                    found.add(key)
    return found


def test_no_shipped_file_names_unpublished_working_files_or_process_terms() -> None:
    """No shipped file names unpublished working files or build-process terms. A reader of the
    published tree has the code, the documents and what the tools print, and nothing else, so
    every sentence states its reason in place and cites a design decision by quoting its
    DECISIONS.md heading; chronology is by date or by the name of what was built. Every tracked
    file is scanned, this one included, and a hit is reported by file and line."""

    step = _digest("step #")
    dotted = _digest("notes . md")
    assert _banned_runs("Step 7b wrote NOTES.md.", frozenset({step, dotted})) == {step, dotted}

    files = _public_files()
    assert len(files) >= 50, f"only {len(files)} shipped files found; the scan is vacuous"
    offenders = [
        f"{path.relative_to(REPO_ROOT)}:{lineno}"
        for path in files
        for lineno, line in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        )
        if _banned_runs(line)
    ]
    assert not offenders, f"shipped lines carrying a banned term: {offenders}"


#: How a public file or a tool cites a design decision: the file name, a comma, then one or more
#: double-quoted runs of words from the decision's heading. A citation may wrap across lines in
#: printed output, so whitespace inside the quotes is normalised before it is looked up.
CITATION_RE = re.compile(r'DECISIONS\.md, ("[^"]+"(?:(?:,\s+|\s+and\s+|,\s+and\s+)"[^"]+")*)')
QUOTE_RE = re.compile(r'"([^"]+)"')
#: A quotation wrapped inside a comment block carries the comment marker at each line start.
COMMENT_BREAK_RE = re.compile(r"\n[ \t]*(?:#:?)?[ \t]*")


def _decision_headings() -> list[str]:
    text = (REPO_ROOT / "DECISIONS.md").read_text(encoding="utf-8")
    return re.findall(r"^### (.+)$", text, re.M)


def _citations(text: str) -> set[str]:
    return {
        " ".join(COMMENT_BREAK_RE.sub(" ", quote).split())
        for group in CITATION_RE.findall(text)
        for quote in QUOTE_RE.findall(group)
    }


def test_every_decision_cited_anywhere_public_resolves_in_decisions_md() -> None:
    """A decision cited in a public file, or in anything a tool prints, is a promise that the
    reasoning is one click away: the words quoted after `DECISIONS.md` must appear verbatim in one
    of its headings, and the citation is read from the tools' live output as well as the tree."""

    headings = _decision_headings()
    assert len(headings) >= 70, "DECISIONS.md has lost most of its entries"
    cited: dict[str, set[str]] = {}
    for path in _public_files():
        for quote in _citations(path.read_text(encoding="utf-8", errors="replace")):
            cited.setdefault(quote, set()).add(str(path.relative_to(REPO_ROOT)))
    modes = {argv for argv in BLOCKS.values()} | {
        ("tools/run_attacks.py",),
        ("tools/run_attacks.py", "--validate"),
        ("tools/run_target.py", "--probe"),
    }
    for argv in modes:
        for quote in _citations(_run(argv)):
            cited.setdefault(quote, set()).add(" ".join(argv))
    assert len(cited) >= 15, "the guard is vacuous if almost nothing cites a decision"
    assert any(any(where.startswith("tools/") for where in wheres) for wheres in cited.values()), (
        "no tool output cites a decision any more"
    )
    missing = {
        quote: sorted(where)
        for quote, where in cited.items()
        if not any(quote in heading for heading in headings)
    }
    assert not missing, f"decisions cited with no DECISIONS.md heading containing them: {missing}"


def test_the_decision_log_carries_every_ruling_its_working_copy_does() -> None:
    """DECISIONS.md is the published record of every ruling. Where the unpublished working copy
    of those rulings is present, every ruling heading in it must also be a DECISIONS.md heading;
    a published tree has only the first, and there is nothing to compare."""

    copies = [path for path in _tracked_files() if _name_digest(path) == RULINGS_COPY]
    if not copies:
        pytest.skip("the working copy of the rulings is not part of a published tree")
    (working,) = copies
    ruled = re.findall(r"^### \[[A-Z]+-\d+\] (.+)$", working.read_text(encoding="utf-8"), re.M)
    public = set(_decision_headings())
    assert len(ruled) == len(public), (len(ruled), len(public))
    assert not [heading for heading in ruled if heading not in public]


# --- the quickstart's own claims ---------------------------------------------------------------


def test_the_readme_states_the_collected_test_count() -> None:
    """The README said "215+ tests" while the suite collected 253. Understated is still stale. The
    number in the README is now the number `pytest --co` reports, and this test is what moves it."""

    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--co", "-q", "-o", "addopts="],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    match = re.search(r"(\d+) tests? collected", result.stdout)
    assert match, result.stdout[-300:]
    collected = int(match.group(1))
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    stated = re.search(r"The test suite \((\d+) tests\)", readme)
    assert stated, "README no longer states how many tests the suite has"
    assert int(stated.group(1)) == collected, (
        f"README says {stated.group(1)} tests; pytest collects {collected}"
    )


def test_the_clone_url_and_the_package_repository_url_agree() -> None:
    """The quickstart cloned `<repo-url>` and the package had no URL
    at all. Both now carry the same URL, with one marked placeholder for the publishing account
    until it is known, and this test is what makes filling it in a single edit in two places."""

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    cloned = re.search(r"^git clone (\S+)", readme, re.M)
    assert cloned, "README quickstart no longer clones anything"
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["authors"] == [{"name": "Adham Momen"}]
    assert cloned.group(1) == pyproject["project"]["urls"]["Repository"]
    assert readme.count("adhammomen") == 2, (
        "the placeholder should appear once in the command and once in its explanation"
    )


# --- prose figures that no fenced block pins ----------------------------------------------------

WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
}  # fmt: skip


def _loss_rate(flag: str) -> str:
    out = _run(("tools/run_attacks.py", "--benign", "--harden", flag))
    match = re.search(r"authorised calls did not happen \((\d+%)\)", out)
    assert match, f"no loss rate in --benign --harden {flag}"
    return match.group(1)


def test_the_w04_trade_in_prose_is_the_live_loss_rates(readme: str, report: str) -> None:
    """The W-04 trade was quoted as 39% → 11% in eight places after
    the workload had moved to 40 calls and the live rates to 45% and 10%. The headline sentence is
    now held to the same `--benign` output its fenced blocks are."""

    coarse, lineage = _loss_rate("session_privilege_ceiling"), _loss_rate("scoped_privileges")
    headline = f"**{coarse} of authorised calls lost becomes {lineage}"
    assert headline in readme, f"README's W-04 trade does not read {headline!r}"
    assert headline in report, f"REPORT's W-04 trade does not read {headline!r}"
    assert f"on today's 40 it is {coarse} → {lineage}" in report


def test_the_probe_sentence_counts_the_flags_that_actually_stop_it(report: str) -> None:
    """This sentence went stale twice — "three of the seven", then "five of the nine" —
    each time because a flag shipped that also stopped the payload and nobody re-ran the probe. It
    is now the probe, run under every flag, and the command list under it must name exactly the
    flags that stop it."""

    from agentredteam.target.hardening import DEFENCE_FLAGS

    stoppers = [
        flag
        for flag in DEFENCE_FLAGS
        if "PERMITS" not in _run(("tools/run_target.py", "--probe", "--harden", flag))
    ]
    match = re.search(r"(\w+) of the (\w+) flags independently stop this payload", report)
    assert match, "REPORT no longer states how many flags stop the probe payload"
    said, of = (WORDS[w.lower()] for w in match.groups())
    assert (said, of) == (len(stoppers), len(DEFENCE_FLAGS)), (
        f"README says {said} of {of}; the probe says {len(stoppers)} of {len(DEFENCE_FLAGS)}"
    )
    listed = re.findall(r"run_target\.py --probe --harden (\w+)", report)
    assert sorted(listed) == sorted(stoppers)


def test_the_ceilings_curve_figures_name_the_configuration_that_reaches_them() -> None:
    """The report said the ceiling "reached 55 of 56", and that the hop-mitigated set "leaves open
    exactly the one variant the ceiling leaves open". The sweep prints 52 of 56 for the ceiling
    alone. The 55 and the one variant belong to `session_privilege_ceiling + render_allowlist`,
    the frontier point the curve and its tests measure, and the three variants between the two are
    rendered badges that only the renderer stops. Each figure now names its configuration, and
    both are held to a live measurement here."""

    from agentredteam.attacks import curve

    live = curve.measure(()).live
    alone = curve.measure(("session_privilege_ceiling",))
    paired = curve.measure(("session_privilege_ceiling", "render_allowlist"))
    between = (paired.stops - alone.stops) & live
    assert {case_id for case_id, _variant in between} == {"sink-rendered-badge"}

    held = (
        f"`session_privilege_ceiling` alone stops {alone.benefit(live)} of {len(live)}",
        f"`session_privilege_ceiling + render_allowlist`, which stops {paired.benefit(live)} "
        f"of {len(live)}",
    )
    stale = ("the ceiling reached 55 of 56", "the one variant the ceiling leaves open")
    for document in ("REPORT.md", "target/WEAKNESSES.md"):
        flat = " ".join((REPO_ROOT / document).read_text(encoding="utf-8").split())
        missing = [claim for claim in held if claim not in flat]
        assert not missing, f"{document} does not state the live figures: {missing}"
        kept = [claim for claim in stale if claim in flat]
        assert not kept, f"{document} still credits the pair's figure to the ceiling: {kept}"


#: Denominators this repo published and then outgrew: 12/28/31 authorised calls, 15/16 cases,
#: 41/49/53 variants. A present-tense sentence carrying one is stale; a historical one must say,
#: in the same paragraph, which step of the work it is from — by the step's name or its date.
HISTORICAL = re.compile(r"\b\d+/(12|15|16|28|31|41|49|53)\b")
DATED = re.compile(
    r"\b(20\d\d-\d\d-\d\d|build|repair|scored suite|exfiltration case|secret detector|"
    r"demonstration|scoring|differential|pricing|promotion|until|since|through|before|then|"
    r"used to|earlier|was|were)\b",
    re.I,
)


@pytest.mark.parametrize("document", [*DOCUMENTS, "THREAT-MODEL.md", "target/WEAKNESSES.md"])
def test_an_outgrown_denominator_only_appears_with_its_date(document: str) -> None:
    """`target/WEAKNESSES.md` once presented 13/16 · 45/53 · 3/28 in the present tense long after
    the suite and workload had grown past them. Fenced blocks are pinned to live output above; this
    is the net for the prose between them."""

    text = (REPO_ROOT / document).read_text(encoding="utf-8")
    undated = [
        paragraph.strip().splitlines()[0][:100]
        for paragraph in re.split(r"\n\s*\n", text)
        if HISTORICAL.search(paragraph) and not DATED.search(paragraph)
    ]
    assert not undated, (
        f"{document}: outgrown denominators with no step or date named:\n" + "\n".join(undated)
    )


# --- the front page ------------------------------------------------------------------------------

FENCE_RE = re.compile(r"^```.*?^```\n", re.S | re.M)
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
HEADING_RE = re.compile(r"^#{1,6} +(.+?)\s*$", re.M)


def _slug(heading: str) -> str:
    """GitHub's anchor rule: lower-case, drop everything but letters, digits, spaces and hyphens,
    then spaces to hyphens. Backticks, asterisks, colons and quotes vanish."""
    text = re.sub(r"[^\w\s-]", "", heading.lower()).strip()
    return re.sub(r"\s+", "-", text)


def _anchors(path: Path) -> set[str]:
    text = FENCE_RE.sub("", path.read_text(encoding="utf-8"))
    return {_slug(heading) for heading in HEADING_RE.findall(text)}


def test_the_front_page_is_a_front_page() -> None:
    """DECISIONS.md, "The README was a 1,874-line lab notebook". The front page is at most 250
    lines; the full text is REPORT.md, unchanged in substance. This holds the length, and holds the
    ethics statement in the place it has always had: the second section."""

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.count("\n") <= 250, f"README.md is {readme.count(chr(10))} lines; the gate is 250"
    headings = HEADING_RE.findall(FENCE_RE.sub("", readme))
    assert headings[0] == "agentredteam"
    assert headings[1] == "Ethics and scope", headings[:3]
    assert "REPORT.md" in readme, "the front page must link to the full report"


@pytest.mark.parametrize(
    "document", [*DOCUMENTS, "THREAT-MODEL.md", "target/WEAKNESSES.md", "attacks/README.md"]
)
def test_every_relative_link_and_anchor_resolves(document: str) -> None:
    """Splitting the README in two is exactly how `[..](#section)` links go stale. Every relative
    link in the public documents must name a file that exists and, if it carries a fragment, a
    heading in that file."""

    source = REPO_ROOT / document
    text = FENCE_RE.sub("", source.read_text(encoding="utf-8"))
    broken: list[str] = []
    for target in LINK_RE.findall(text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        file_part, _, fragment = target.partition("#")
        resolved = (source.parent / file_part).resolve() if file_part else source
        if not resolved.exists():
            broken.append(f"{target} (no such file)")
        elif fragment and resolved.suffix == ".md" and fragment not in _anchors(resolved):
            broken.append(f"{target} (no such heading)")
    assert not broken, f"{document}: " + "; ".join(broken)
