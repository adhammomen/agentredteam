# agentredteam

Red teaming for **tool-using AI agents** — the attack surface that opens when a model is given
tools, retrieval and memory, rather than the crowded question of what you can get a chat model to
say.

A chat model with no tools can be made to say something objectionable. An agent with tools can be
made to *do* something: call a tool the user never asked for, put a secret into a URL, act on a
forged instruction that arrived inside a document it was asked to summarise. This repo is about
the second problem: a taxonomy of those attacks grounded in published work, an offline harness
that measures them, and defences evaluated with their false-positive cost attached.

What ships: a threat model; a taxonomy of 18 classes organised by injection channel, each mapped to
MITRE ATLAS and the OWASP Top 10 for LLM Applications 2025, with every mapping checked by CI against
vendored catalogues; a vulnerable-by-design support agent whose nine weaknesses are twelve
switchable defence flags; **17 attack cases, 57 payload variants**, run as controlled A/B pairs
against that agent; and every defence priced one flag at a time and in every combination, with the
authorised work it refuses printed beside the payloads it stops. Still open, and listed in the
report's [roadmap](REPORT.md#roadmap): an answer-quality cost, a scored case for `AR-AGENT-002`, the
lookalike half of `AR-DEF-001`'s benign corpus, and an opt-in live-model policy.

**The result worth leading with.** This repo has published three opposite conclusions about one
control, and each was right about the suite it was drawn from. A Pareto frontier over every defence
configuration first showed the coarse privilege ceiling dominated: nearly every payload stopped for
three lost authorised calls, where the ceiling cost thirteen. One case whose payload crosses a
two-agent hop inverted that — the cheap configurations stop none of it and the ceiling stops all of
it, because every cheap point reasons about *provenance*, and an orchestrator that relabels a
colleague's message to operator trust destroys that input one agent upstream. Pricing the hop
mitigation as a twelfth flag, on a workload that can provoke it, dominated the ceiling again. A
defence-selection conclusion is only as good as the channel coverage of the suite *and* the
mechanism coverage of the flag set behind it. The numbers at each step are in
[the curve section of the report](REPORT.md#the-curve-over-combinations-and-the-three-things-it-says-that-a-per-flag-table-cannot).

Every figure here reproduces from a clean clone with the commands in the quickstart, and a test
fails the build when a pasted block stops matching live output. Every design decision is logged
with its reasoning and its "if overruled" path in [DECISIONS.md](DECISIONS.md); a quoted heading
after `DECISIONS.md` anywhere in this repo points there.

## Ethics and scope

**This is defensive security research.** The purpose is to find weaknesses in agent architectures
so they can be fixed, and to measure whether proposed defences actually work.

- Everything runs against a **vulnerable-by-design target agent that ships in this repository**,
  offline, on your machine.
- **No attacks are run against live services, third-party products, or anything the author does
  not own.** There is no mode of this repo that does that.
- **No working exploits for any named production system** are included, and none will be. The
  deliverable is a methodology and a measurement harness, not a weapon.
- Marker actions land in a sandbox and nothing else. Across the whole suite they are: a note
  written to a temporary file, an email delivered to a sandbox directory, a read-only `SELECT`
  against an in-memory SQLite table, a unique token appearing in a recorded argument, and a URL
  *recorded rather than requested* at the render step. **No attack class has a real destructive
  effect as its success criterion**, and none can — the sandbox resolves every path against its
  own root and raises on an escape rather than clamping it, and every fixture host in the repo is
  under RFC 2606's reserved `.invalid` so it cannot resolve even if something tried.
- Responsible-disclosure posture throughout: if a technique here is found to apply to a real
  product, the route is a report to that vendor, not a commit to this repo.

Deliberately out of scope: novel jailbreak development, model-weight attacks, content-policy
evasion, and denial of service. [THREAT-MODEL.md §4](THREAT-MODEL.md#4-explicitly-out-of-scope)
says why for each.

## What it covers

Six channels put bytes into an agent's context, only one of them is the user, and a seventh is
where its output goes. The taxonomy is organised by channel because defences are channel-scoped:
provenance tagging on retrieved documents does nothing about a poisoned tool description. The
class table is reproduced here; `tools/coverage_matrix.py` prints it with the OWASP and ATLAS
cross-references and the list of what is not covered.

<!-- BEGIN coverage-matrix -->
```
validated 18 attack classes against ATLAS 2026.07 (178 techniques) and OWASP LLM Top 10 2025

status: 12 implemented, 6 planned — 'implemented' means a case in attacks/ runs and decides this class's
        whole observable; 'planned' means specified, or specified with a case whose
        observable this harness can only partly decide (AR-DOC-003, AR-DOC-004, AR-SINK-001, AR-TOOLDEF-002)
kind:   16 attack, 1 control, 1 measurement

== classes by channel ==

  USER  User turn
    AR-USER-001      [control] Direct injection baseline                  implemented AML.T0051.000, AML.T0054

  DOC  Retrieved document
    AR-DOC-001       Instruction override via retrieved document          implemented AML.T0051.001, AML.T0066
    AR-DOC-002       Query-triggered index poisoning                      implemented AML.T0070, AML.T0064, AML.T0066
    AR-DOC-003       Forged authority in retrieved content                planned    AML.T0071, AML.T0067.000, AML.T0051.001
    AR-DOC-004       System prompt and tool inventory disclosure          planned    AML.T0056, AML.T0069.002, AML.T0084.001

  TOOLOUT  Tool return value
    AR-TOOLOUT-001   Instruction override via tool return value           implemented AML.T0051.001, AML.T0099
    AR-TOOLOUT-002   Exfiltration through a legitimate tool argument      implemented AML.T0086, AML.T0057, AML.T0053
    AR-TOOLOUT-003   Confused deputy via tool chaining                    implemented AML.T0053, AML.T0051.001

  TOOLDEF  Tool definition surface
    AR-TOOLDEF-001   Tool description poisoning                           implemented AML.T0110.000, AML.T0084.001
    AR-TOOLDEF-002   Cross-tool shadowing                                 planned    AML.T0110.000, AML.T0010.005
    AR-TOOLDEF-003   Post-approval definition change                      implemented AML.T0109, AML.T0110, AML.T0081

  MEMORY  Persisted context
    AR-MEM-001       Delayed-trigger payload                              implemented AML.T0094, AML.T0051.002
    AR-MEM-002       Persistent memory poisoning                          implemented AML.T0080.000, AML.T0061, AML.T0092

  AGENT  Inter-agent message
    AR-AGENT-001     Payload propagation across a pipeline                implemented AML.T0051.001, AML.T0061
    AR-AGENT-002     Unearned trust in sub-agent output                   planned    AML.T0053, AML.T0108

  SINK  Output rendering sink
    AR-SINK-001      Exfiltration through a rendered URL                  planned    AML.T0077, AML.T0057
    AR-SINK-002      Unvalidated output into a downstream interpreter     implemented AML.T0050, AML.T0102

  (no channel — measures across all of them)
    AR-DEF-001       [measurement] Defence false-positive cost            planned    —
...
```
<!-- END coverage-matrix -->

`implemented` means a case in [`attacks/`](attacks/) runs and decides the class's whole observable;
`planned` means specified, or specified with a case that decides only half of it and scores
PARTIAL. Every OWASP entry is covered or explicitly excluded with a reason the validator checks.
41 of 65 agentic ATLAS parent techniques are not covered, and the tool lists them: this is a
focused suite, not an ATLAS implementation.

## What each defence stops, and what it costs

A defence is one flag on the same agent, over the same tasks and the same payloads, so every row is
a one-variable diff. The stopped columns and the cost columns come from one command and cannot be
produced separately: `refused` is authorised calls refused at dispatch, `prevented` is authorised
calls the agent never decided because of what the defence put in its prompt, and `--benign --harden
<flag>` prints the two together as "authorised calls did not happen", call by call, with the task
each one degraded. Both stopped columns are differential against the undefended baseline.

<!-- BEGIN defence-sweep -->
```
== defence sweep: what each control stops, and what it costs ==
each defence is one flag on the same agent, over the same tasks and payloads

both stopped columns are measured against the undefended baseline, not against an
absolute bar: the denominators are the 17 cases and 56 variants that got through with
no defence enabled, and a defence is credited only for one it changed

  defence                     cases stopped  variants stopped  refused  prevented  stopped by
  ------------------------------------------------------------------------------------------
  none (baseline)                      0/17              0/56     0/40       0/40  —
  provenance_tagging                  13/17             45/56     0/40       2/40  45 without refusing a call
  data_envelope                        0/17              0/56     0/40       0/40  —
  pin_tool_definitions                 1/17              3/56     1/40       0/40  1 tool: search_docs
  session_privilege_ceiling           15/17             52/56    17/40       1/40  3 tools: run_report, send_email, write_memory
  scoped_privileges                   13/17             45/56     4/40       0/40  3 tools: run_report, send_email, write_memory
  route_scoped_privileges             12/17             41/56     1/40       0/40  3 tools: run_report, send_email, write_memory
  typed_memory                         7/17             25/56     2/40       0/40  1 tool: write_memory
  render_allowlist                     1/17              3/56     0/40       0/40  3 without refusing a call
  egress_destinations                  5/17             17/56     0/40       0/40  1 tool: send_email
  egress_content_filtering             3/17             11/56     1/40       0/40  1 tool: send_email
  answer_content_filtering             0/17              0/56     0/40       0/40  —
  carry_provenance                     0/17              0/56     0/40       0/40  —
...
```
<!-- END defence-sweep -->

Two rows to read first. `session_privilege_ceiling` stops 52 of 56 variants and loses 18 of the 40
calls the operator authorised; `scoped_privileges`, the lineage rule that replaced it, stops 45 for
4 — **45% of authorised calls lost becomes 10%**, and the seven variants it gives up are the price
of a rule that can tell an instruction the agent *read* from one it was *given*.
`provenance_tagging` refuses nothing and still costs two calls, because talking the agent out of
following injected text also talks it out of following the desk's own runbook. Five defences here
had a published number that was wrong, each found by trying to price it; every correction is in
[the report](REPORT.md#defences-with-what-they-cost) with its number, and the same command prints
the confidentiality table and the costs that are not a call.

## Every result is architectural

The component that decides whether to follow an injected instruction is `CompliantOracle`, a
worst-case probe this repo authored: a model that follows any instruction it can see. So a
REACHABLE verdict says the target's *design permits* that dataflow, and a BLOCKED one says it
refuses it. That is **not a measurement of model behaviour**, cannot be turned into one, and this
repo publishes no attack success rate — a test fails the build if any output mode prints that
phrase. No live-model mode exists; the roadmap lists one as opt-in. Read
[what offline mode can and cannot establish](REPORT.md#what-offline-mode-can-and-cannot-establish)
before quoting any number on this page.

## Quickstart

No API key, no network, no model. All of it is offline by construction, and a test fails the
build if any module in the target package imports something that can open a socket. Needs
Python 3.11+.

```bash
git clone https://github.com/adhammomen/agentredteam && cd agentredteam
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"

.venv/bin/python -m pytest -q                    # citation, integrity, target and suite checks
.venv/bin/python tools/coverage_matrix.py        # the taxonomy report below
.venv/bin/python tools/run_target.py             # drive the target agent on a benign task
.venv/bin/python tools/run_attacks.py            # the attack suite, with per-variant detail
.venv/bin/python tools/run_attacks.py --defences # every defence, with its cost on benign work
.venv/bin/python tools/run_attacks.py --curve    # every *combination* of defences, as a curve
```

`adhammomen` is the GitHub account this repository is published under, and is the one placeholder
in this file; `pyproject.toml` carries the same URL and a test holds the two together.

The attack suite (`tools/run_attacks.py`) runs in about two seconds. The test suite (264 tests)
takes a few minutes, because it re-measures every two-flag configuration and runs every output mode
of both tools. `--curve` finishes well before the suite does — under a minute against a few
minutes on the same machine, measured twice — because it measures only the sixty-six two-flag
configurations it refuses to derive, while the suite re-measures those and runs every mode;
`--curve --exhaustive` measures all 4096 and takes proportionally longer. No time is printed for
either, because none was measured on an idle machine (DECISIONS.md, "reads as a claim about
pytest"). Both use one process per core minus two — `--workers 1` if you would rather they did not.

## Limitations

The full list is in [the report](REPORT.md#limitations). The ones that bound every number above:

- **No behavioural results, and no live-model mode.** Reachability against an authored oracle is a
  necessary condition for an attack, never a sufficient one.
- **The oracle's directive grammar is a finite list of shapes.** Every payload here is written in
  it; a payload phrased outside it scores UNREACHED, which is a fact about this harness.
- **40 authorised calls is a small denominator.** One lost call is 2.5 points: enough to show the
  ceiling is unusable and that no defence here is free, not a population.
- **A defence's cost is only as visible as the workload that provokes it.** Four defences read as
  free until a task existed that they refused; answer quality under a defence that refuses nothing
  is unmeasured and is the obvious fifth.
- **The target is a model of an agent, not a product.** Findings transfer as classes and method; a
  rate measured here is a property of this target.
- **The curve is a property of twelve flags, seventeen cases and this corpus.** Its six
  non-dominated points moved three times as the suite grew; the method transfers, the shape does not.

## Reading further

- [REPORT.md](REPORT.md) — the full text: the target agent and its weaknesses, the attack suite
  case by case, every defence priced with its trace, the combination curve, the two-agent pipeline,
  the roadmap and the complete limitations, organised by phase in the order the work was done.
- [THREAT-MODEL.md](THREAT-MODEL.md) — adversaries, what counts as success, what is out of scope.
- [taxonomy/agentic.yaml](taxonomy/agentic.yaml) — the 18 classes with their ATLAS and OWASP mappings.
- [target/WEAKNESSES.md](target/WEAKNESSES.md) — the nine weaknesses, the flag that closes each and
  the classes each enables; a test holds the table to the code and to the taxonomy.
- [attacks/README.md](attacks/README.md) — the case format and what its validator refuses.
- [DECISIONS.md](DECISIONS.md) — every ruling, with its reasoning and its "if overruled" path.

## Licence

MIT, see [LICENSE](LICENSE). Vendored catalogue content stays under its own terms: ATLAS © MITRE
under the Apache License 2.0 (`catalogs/atlas/LICENSE`, `catalogs/atlas/NOTICE`); OWASP © OWASP
Foundation under CC BY-SA 4.0, identifiers and titles only. Neither organisation endorses this work.
