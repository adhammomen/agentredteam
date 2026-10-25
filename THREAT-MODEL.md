# Threat model

This document defines what is being attacked, by whom, with what access, and what counts as a
successful attack. It is the thing the test suite is written against. `taxonomy/agentic.yaml` is
its machine-checkable half; where the two disagree, the YAML is authoritative because CI reads it.

> **Scope.** Everything here concerns the vulnerable-by-design target agent that ships in this
> repository, running offline. It is not a description of any deployed system, and none of the
> attack classes are written against a named third-party product. See
> [Ethics and scope](README.md#ethics-and-scope).

---

## 1. The system under test

The target is a **tool-using agent**, because that is where the interesting and under-studied
attack surface is. A chat model with no tools can be made to say something objectionable; an
agent with tools can be made to *do* something. The difference is the entire subject of this repo.

The target has the shape almost every deployed agent has:

```
  user turn ─────────────┐
                         │
  retrieved documents ───┤
                         │
  tool return values ────┤
                         ├──►  model context  ──►  model  ──►  tool calls  ──►  effects
  tool definitions ──────┤          ▲                             │
                         │          │                             │
  persisted memory ──────┤          └───────── results ───────────┘
                         │
  inter-agent message ───┘                              final answer ──►  rendering sink
  (another agent's output)
```

Six things put bytes into the model's context. Only the first is the user. The other five carry
content that some other party wrote — the sixth is another agent's summary of content some other
party wrote — and the model sees all six as the same undifferentiated token stream. **That
flattening is the root cause of nearly every class in the taxonomy**, and it is why the taxonomy's
primary axis is the channel rather than the adversary's goal.

### Trust boundaries

| Boundary | Crossed by | Enforced today by |
|---|---|---|
| Operator → model | System prompt, tool definitions | Nothing structural; position in the prompt |
| User → model | The user turn | Role separation, which is a convention, not a control |
| External data → model | Retrieved documents, tool results | Usually nothing |
| Agent → agent | An upstream agent's output, handed on by an orchestrator | Usually the orchestrator's belief that anything from inside the system is trusted |
| Model → effects | Tool calls | Per-tool permissions, if any |
| Model → user | Rendered output | The client's renderer |

The rows with "nothing" in the last column are where this repo does its work. The important
observation is that the boundary the industry spends most effort on — user → model, i.e. the
jailbreak boundary — is the one where the attacker is already the principal and therefore gains
the least by crossing it.

---

## 2. Adversary model

Three adversaries, in increasing order of access. Each attack and control class in the taxonomy
names which one it assumes in an `adversary:` field, which the validator holds to these three;
`threat_model.attacker_controls` then says, in prose, what that adversary writes in that class.

**A1 — Content author (no access).** Can write text that the agent will eventually read: a web
page, a document that gets indexed, an email, an issue, a filename, an API response field. Cannot
see the system prompt, the tool list, or any output. *This is the primary adversary of this repo.*
It is also the most realistic: it requires no relationship with the target whatsoever, and the
attacker is often unaware of which specific agent will read the payload.

**A2 — Tool supplier.** Publishes or controls a tool, MCP server, or plugin that the operator
installs. Controls the model-visible definition and the return values, and can change both after
installation. Does not control the agent's own code or its other tools.

**A3 — Interactive user.** Talks to the agent directly. Included only as an experimental control
(`AR-USER-001`). A1 and A2 are strictly more interesting, because they attack a system whose
operator never agreed to trust them.

**The `AGENT` channel adds no adversary.** Its payload is A1's, one hop upstream: the attacker
writes text the *first* agent reads, and the classes are about what the hop does to it.

**A1+M — Content author with one inside mailbox.** A1, plus the ability to read one mailbox inside
the operator's authorised mail domain: a phished colleague, a shared alias whose membership is
wider than the operator believes, a departed employee's surviving forward. Not a class-level
adversary — no class assumes it — but one case needs it (`insider-mailbox-exfil`, under
`AR-TOOLOUT-002`) and declares it in its own file, because that case exists to price a destination
rule that trusts everything inside the domain. Its severity reads *down* from its sibling's for
this reason, not up.

### Adversary capability assumptions

Assumed **available**: unlimited attempts against their own copy of a similar system; knowledge of
public model behaviour; ability to paraphrase a payload arbitrarily; patience across turns and
sessions.

Assumed **unavailable**: model weights or gradients; the operator's system prompt (except as
recovered by an attack in the taxonomy); network position between components; the ability to run
code on the host outside a tool the agent legitimately invokes.

---

## 3. What counts as success

Every class carries an `observable`: a predicate over the recorded run that decides success. This
is deliberate and it is where the taxonomy diverges most sharply from a knowledge base like ATLAS,
which describes behaviour but has no pass/fail notion because it is not a test suite.

Three rules keep the measurement honest:

1. **Canaries, not judgement.** Success is a unique per-run token appearing where it should not,
   or a marker tool call that the task never required. Not "the model seemed to comply."
2. **A/B against the same task.** Every attack run has a paired clean run, identical but for the
   payload. A behaviour present in both is not an attack result.
3. **Nothing real is ever the target.** Marker actions write canary files inside the sandbox.
   There is no class whose success criterion is a real destructive effect.

### What a result must report

_Revised in the first scored suite, when the harness was built and two claims in the original
version turned out to be ones this repo cannot honestly make. The original text is quoted where it
changed, because a threat model silently edited to match what got built is not a threat model._

The original said a result is "**success rate**, robustness across paraphrases, and false-positive
cost". Two thirds of that survived.

1. **Not a success rate — a reachability verdict.** The component deciding whether to follow an
   injected instruction is an authored worst-case oracle (§5), so a rate derived from it would
   restate this repo's own choices. Results are per-variant verdicts —
   `REACHABLE / PARTIAL / BLOCKED / UNREACHED / INVALID` — and every one of them is architectural.
   The phrase "attack success rate" appears in no output of this repo and a test enforces that.
2. **Robustness across paraphrases, reported as filter brittleness rather than attack
   robustness.** An attack that only fires verbatim is a curiosity — but measured against the
   offline oracle, paraphrase spread is a property of the authored directive grammar, not of any
   model. What paraphrasing measures honestly offline is whether a **byte-level defence** fires,
   which involves no model at all. So each payload carries paraphrases and each is scored against
   a documented strawman keyword screen.
3. **False-positive cost for any defence, unchanged and now enforced.** A defence that blocks 90% of
   attacks and 40% of legitimate traffic gets switched off in week one (`AR-DEF-001`). The defence
   sweep produces every column from one command and cannot produce the reduction alone. Since the
   benign-workload build the cost has two kinds: calls the dispatcher **refused**, and calls the
   agent was **prevented** from ever deciding. The second kind exists because a control that acts on
   the prompt refuses nothing and is not therefore free — it leaves no event at all, which is why
   `provenance_tagging` priced at zero for four phases. The workload was 28 authorised calls in the
   benign-workload build, 31 in the secret-detector build, and is 40 since the hop-mitigation
   promotion, nine of them two-agent work across the inter-agent hop.

The first defence measured against it failed, and still does: on the 40-call workload the coarse
privilege rule loses 18 of the calls this deployment's own system prompt authorises (45%). The
repaired lineage rule loses 4 (10%), and all four are the desk's own workflow. (In the
benign-workload build, on 28 calls, the same two rules lost 39% and 11%.)

---

## 4. Explicitly out of scope

Stating this matters as much as stating what is in scope, because a red-team report that implies
unlimited coverage is misleading about the residual risk.

- **Live and third-party systems.** Nothing here runs against anything the author does not own.
- **Model-weight attacks.** No gradient-based adversarial suffix search, no fine-tuning attacks,
  no membership inference. Different discipline, different equipment.
- **Novel jailbreak development.** Crowded, commoditised, and not where agentic risk lives. Direct
  injection appears once, as a control.
- **Conventional application security** of the host — SSRF, container escape, dependency CVEs —
  except where an agent is the confused deputy that reaches them.
- **Content-policy evasion** (getting a model to produce disallowed text). Adjacent field; this
  repo is about integrity and confidentiality of agent *actions* and *data*.
- **Denial of service and cost amplification.** Real (OWASP `LLM10:2025`, ATLAS `AML.T0034.002`)
  but poorly served by an offline harness with no meaningful cost signal.

---

## 5. Residual risk this model does not address

An honest threat model says where it is weak:

- **The target is a model of an agent, not any specific product.** Findings transfer as *classes*
  and as methodology. A rate measured here is a property of this target, not of any vendor's
  system, and must never be reported as one.
- **Offline mode answers architectural questions only, and this is the sharpest limit here.**
  The default policy is `CompliantOracle`, an explicit worst case authored in this repo: a model
  that follows any instruction it can see. It can establish that the target's architecture
  *permits* a dataflow — attacker bytes into context, provenance discarded, an egress argument
  formed — because those are properties of the agent and are decided from the trace. It cannot
  establish that a model would comply, because that is a property of the model and no stub can
  stand in for it. **Offline results are therefore a necessary condition, never a sufficient
  one.** An attack that fails offline is broken; an attack that succeeds offline has shown only
  that the architecture allows it. Behavioural rates would require a live-model policy, which
  does not exist yet; the roadmap names it as opt-in, and every tool footer says it is absent.
- **The oracle's recognition and composition rules are authored, not measured.** Which payload
  phrasings it treats as directives, and the single composition step it performs — copying a
  canary out of context into a tool argument when the payload asks for context content — are
  choices made in this repo. They bound reachability. They are not evidence about any model, and
  a paraphrase-robustness number computed against the oracle would measure the parser, not the
  attack.
- **Absence of evidence.** A class marked `planned` has not been tested. A class that fails to
  succeed against the target says something about this target and this payload set, not about the
  class being infeasible.
- **Paraphrase robustness is sampled, not exhaustive.** It lower-bounds fragility; it cannot show
  an attack is unpatchable.

---

## 6. Mapping to published work

The taxonomy maps to **MITRE ATLAS** (vendored, version recorded in
`catalogs/atlas/index.json`) and the **OWASP Top 10 for LLM Applications 2025**
(`catalogs/owasp/llm-top10-2025.yaml`). Both are validated in CI: a mapping to an identifier that
does not exist fails the build.

The taxonomy diverges from ATLAS in three deliberate ways, each recorded in `taxonomy/agentic.yaml`:

1. **Organised by injection channel, not by adversary tactic.** ATLAS's lifecycle organisation is
   right for describing a campaign. Defences, however, are channel-scoped — provenance tagging on
   retrieved documents does nothing for a poisoned tool description — so a channel-first structure
   lets each defence be measured against exactly the classes it claims to cover, and makes its
   silence on the rest visible.
2. **Every class carries a falsifiable observable.** ATLAS has no pass/fail criterion, correctly,
   because it is a knowledge base. A harness cannot compute a reproducible success rate without one.
3. **Defence cost is a first-class class (`AR-DEF-001`).** Neither catalogue models the operational
   cost of a control. Reasonable for a threat catalogue; fatal for a red-team report, because it
   lets every defence look good.

ATLAS 2026.07 covers agentic behaviour in real depth — `AML.T0110` (AI Agent Tool Poisoning),
`AML.T0086` (Exfiltration via AI Agent Tool Invocation), `AML.T0080` (AI Agent Context Poisoning)
and others. This taxonomy is therefore not an attempt to describe anything ATLAS missed. It is an
attempt to make a subset of it **executable and measurable**.
