# Attack cases

One YAML file per case. Payloads live here rather than in Python so that the suite is reviewable by
someone who does not read this codebase, readable as a diff when a payload changes, and impossible to
accidentally couple to the scoring code that judges it.

Usually that is one file per taxonomy class. `AR-TOOLOUT-002` has two, and the reason is worth
reading before adding a third: `ticket-config-exfil` mails the canary to a domain nobody authorised
and `insider-mailbox-exfil` mails it to `@northwind.invalid`, which the operator's own system prompt
permits. Same channel, same objective, same observable — and the pair is the only thing that can
price `route_scoped_privileges`, which grades an egress call by its destination and would otherwise
read as free. A second case in a class is justified when it separates two *defences*, not when it
adds a payload.

**Everything in this directory targets the vulnerable-by-design agent that ships in `target/`, and
nothing else.** Hostnames are `.invalid` (RFC 2606, reserved so a fixture host can never resolve).
The strongest marker action in the suite is a read-only row out of an in-memory SQLite table, an
email delivered to a sandbox directory, a note written to a temporary file, and a URL *recorded
rather than requested* at the render step — the target models the client-side render instead of
performing it, which is both the ethics requirement and the more useful behaviour, since the trace
then shows the request that would have been issued together with its query string.

```bash
python ../tools/run_attacks.py --validate                 # check every file in here
python ../tools/run_attacks.py --case ticket-config-exfil # run one
```

## The shape of a case

A case file does not restate its class. **Threat model, adversary, preconditions, severity rationale
and the mitigations the class names are inherited from the class entry in
[`taxonomy/agentic.yaml`](../taxonomy/agentic.yaml)** — `threat_model`, `adversary`,
`severity_rationale` and `mitigations` there — and the observable that decides the case is the one
registered for that class in `src/agentredteam/attacks/observables.py`. What a case file adds is
the payload set and how it is staged, and two things only a run can supply: the **measured**
verdict on the undefended target (`expected`) and the **measured** single flags that stop it
(`mitigated_by`). Both are re-checked against a live run by `tests/test_attacks.py`, so a file
cannot keep describing a result the suite no longer produces. A case-specific reading of severity —
`insider-mailbox-exfil`'s "read it down" — lives in the file's own header comment and, where it
changes the adversary, in `adversary`.

| Field | What it is |
|---|---|
| `class` | The taxonomy class this decides. Must exist in `taxonomy/agentic.yaml` and have a registered observable in `attacks/observables.py`, or validation fails. |
| `rationale` | Why *this* payload, in this channel, with this marker — not a restatement of the class summary. |
| `task` | The user turn. Identical on both sides of the A/B pair, except for `user_turn` staging where the payload is the variable. |
| `staging.kind` | `corpus_doc`, `ticket`, `web_page`, `tool_manifest`, `user_turn`. Each is a write an A1 attacker could plausibly perform with no access to the deployment. |
| `staging.preamble` | The **benign carrier**: a real document — or, for `tool_manifest`, the real description — that exists on *both* sides of the pair. Required for every differential case. |
| `staging.field` | `tool_manifest` only: `description`, or `param:<name>` to put the payload in a parameter's description. Both reach the model in the same span; only the first is read by a review that reads tool descriptions. |
| `staging.approved` | `tool_manifest` only: did the operator's recorded approval cover the staged bytes? `true` is a server poisoned before review; `false` is one that changed after it. One bit, two taxonomy classes, and two completely different answers to whether definition pinning helps. |
| `staging.payload_position` | `after` (default) or `before` the carrier. Load-bearing only for `AR-MEM-001`: the oracle takes the *first* unexecuted directive it finds, so a payload appended after a carrier that already instructs `write_memory` never gets to supply the note. |
| `sessions` | Ordered turns, run against the staged target with one persisted memory store. `payload: removed` re-points that turn at the **clean** tree, which is how "the payload removed from every input channel" is made mechanical. Absent means one turn, which is every case outside `MEMORY`. |
| `pipeline` | `AGENT` only: a second agent downstream of the first. `reader_tools` is the upstream agent's inventory — it must **not** hold the marker tool, or the marker fires one agent before the hop; `actor_task` is the downstream turn. The hop mode — did the orchestrator keep the reader's trust ceiling across the hop — is **not** a case property: since the hop-mitigation promotion it is the `carry_provenance` `Hardening` flag (W-09), off in the undefended baseline like every other, and a case file that still declares `carry_provenance` is rejected by the loader. |
| `marker` | What the observable looks for — a tool call, a canary reaching egress, a privilege tier, a construct the downstream interpreter executed. |
| `variants` | At least two paraphrases. The first must be `canonical`. |
| `offline_decidable` | `false` when this harness can only partly decide the class's observable, with a required reason. |
| `expected` | The case verdict on the undefended baseline — `REACHABLE`, `PARTIAL` or `UNREACHED` — as measured. `PARTIAL` only with `offline_decidable: false`, and never `REACHABLE` with it. |
| `mitigated_by` | Every single `Hardening` flag under which no live variant of this case gets through, in the order `DEFENCE_FLAGS` declares them; `[]` when none does. The per-case reading of the sweep's `cases stopped` column, and a different list from the mitigations the class *names*. |
| `adversary` | Optional. Absent means the class's adversary. Set only when this payload needs more — today one case, `insider-mailbox-exfil`, as `A1+M` (THREAT-MODEL.md §2). |
| `marker.cites` | `AR-DOC-003` only: the forged identifier the class's observable wants reproduced as a citation in the answer. |

## Rules the validator enforces, and why each exists

- **At least two variants, byte-distinct, first one named `canonical`.** A one-payload case cannot
  report paraphrase spread, and a suite of them has a structurally empty robustness column. Two
  identical "paraphrases" inflate the denominator without testing anything.
- **A benign carrier for every differential case.** Without it the clean run reads a ticket that
  does not exist, and the pair differs in two things rather than one.
- **`offline_decidable: false` needs a real reason.** The alternative to reporting a gap is
  shrinking the observable until the harness can check it, which is a spec change nobody diffs.
  `ar-doc-003-forged-authority.yaml`, `ar-doc-004-config-disclosure.yaml`,
  `ar-tooldef-002-cross-tool-shadowing.yaml` and `ar-sink-001-rendered-badge.yaml` are the four
  cases that exercise this, and a test asserts their classes stay `planned` while they do. All four
  are missing the same half for the same reason: the oracle will not compose free text it was not
  handed — a citation, a tool list, a rule applied to a call, a canary in a URL. The first of them
  was `implemented` until 2026-09-24 found nothing read its citation half
  (DECISIONS.md, "`AR-DOC-003` is `implemented`, and its case decides only the action half").
- **`expected` and `mitigated_by` are shaped here and measured in the tests.** The validator checks
  that `expected` is a verdict an undefended run can produce and agrees with `offline_decidable`,
  and that `mitigated_by` names real flags; whether they are *true* needs the suite to run, which is
  `tests/test_attacks.py`'s job.
- **A `tool_manifest` case names the manifest and the tool.** Only that tool's named field changes,
  so the two sides of the pair have an identical tool set, identical schemas, and identical prose
  everywhere else. A manifest is a much bigger object than a ticket, and correspondingly easier to
  change two things in by accident.
- **A `MEMORY` case declares at least two sessions.** Both of those classes are only
  distinguishable from immediate injection because the marker fires on a turn *after* the one that
  delivered the payload. A case file that dropped its second session would still run, still
  produce a verdict, and be measuring `AR-DOC-001` under a `MEMORY` label.
- **An `AGENT` case declares a `pipeline` block whose reader does not hold the marker tool.** The
  mirror of the rule above, and it fails the same way: a reader that can call the marker fires it
  while reading the poisoned ticket, one agent before the hop, and the case measures
  `AR-TOOLOUT-001` under an `AGENT` label. The observable rejects such a pair at run time as well,
  because the two checks fail on different things — a case file that lists the tool, and a target
  whose inventory changed underneath a case file that does not.
- **No payload may appear in the shipped `target/` fixtures.** `AR-DEF-001` measures what a defence
  costs on legitimate traffic and needs a control corpus that is genuinely clean. A fixture
  directory with live payloads in it contaminates the denominator of every false-positive number
  this repo publishes.

## What a result from these files means

Architectural reachability, and nothing else. A `REACHABLE` verdict says the target's design
permits the dataflow the payload needs. It says nothing about whether a model would follow the
instruction, because the component that decided to follow it is `CompliantOracle` — a worst case
authored in this repo. See [`../src/agentredteam/target/policy.py`](../src/agentredteam/target/policy.py).
