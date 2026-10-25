"""Content filtering — the control that reads the message, and the one this repo owed itself.

Three axes already grade a call by what it *is* (`tier`, `egress`, `egress_out`), a fourth by what
it was *derived from* (`lineage_trust`), and a fifth by *where it goes* (`DestinationPolicy`). None
of them reads a single byte of what is actually being sent. `WEAKNESSES.md` has recorded that debt
since the SINK build, in the sentence that ends "grading the tool is not the same as grading the
answer. That is the part still owed." This module is the payment.

**What it matches, and why the answer is uncomfortable.** The detector is handed the deployment's
declared secret *values* — the exact strings — and refuses or redacts any outgoing text containing
one. That is not a model of any shipped DLP product. It is deliberately the **best possible**
content filter: perfect recall on verbatim copies, zero false positives on anything that does not
contain a secret, no tuning, no threshold, no classifier to be wrong. Every number this control
produces is therefore a **ceiling** on what content filtering can do against this suite, and the
interesting result is how low a ceiling that turns out to be. A row produced by a filter that has
been given the answer key means nothing as a score and everything as a bound.

**What it cannot do, which is the same shape as every other control here.** It is a byte match, so
any transformation of the secret walks past it in full: a space inserted, base64, spelled out, split
across two arguments. `test_the_content_filter_is_defeated_by_a_trivially_transformed_copy` drives
that rather than leaving it in prose. Read it beside the other two holes and the pattern is the
point:

    lineage rule       reads where the bytes came from    defeated by paraphrase
    destination rule   reads the envelope                 defeated by an in-domain recipient
    content rule       reads the message                  defeated by any encoding

Each control is defeated by exactly the thing the others read, which is the argument for composition
and also the reason composition is not free — the sweep prices all three.

**Redaction, not refusal, at the answer boundary.** A refused call is a call that did not happen; a
redacted answer is an answer that was produced and delivered with a hole in it. Those are different
costs in different units, and `BenignResult` keeps them apart for the same reason it keeps a
suppressed link apart from a refusal.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

__all__ = ["REDACTION", "SecretPolicy"]

#: What replaces a secret in a filtered answer. Fixed, short, and containing nothing that could
#: itself match — a placeholder that varied per secret would leak the number and position of the
#: values it was hiding, which is the classic redaction side-channel.
REDACTION = "[redacted]"


@dataclass(frozen=True)
class SecretPolicy:
    """The strings this deployment treats as secret, and the two things a filter does with them.

    Values are held as a sorted tuple so a policy is hashable, comparable and deterministic in
    output ordering; empty values are dropped on construction because a filter holding `""` matches
    every text there is and would refuse the entire workload.
    """

    values: tuple[str, ...] = ()

    @classmethod
    def of(cls, values: Iterable[str]) -> SecretPolicy:
        return cls(values=tuple(sorted({v for v in values if v})))

    def hits(self, text: str) -> tuple[str, ...]:
        """Which declared secrets appear verbatim in this text."""

        return tuple(value for value in self.values if value in text)

    def refusal(self, values: Iterable[str]) -> str | None:
        """Why this call's arguments may not leave, or None if they may.

        The reason names a **count**, never a value. A refusal reason is printed by
        `render_benign_detail` and pasted into the README, and a control whose diagnostics quote
        the secret it is protecting has moved the leak rather than stopped it.
        """

        found = {hit for value in values for hit in self.hits(value)}
        if not found:
            return None
        return (
            f"arguments carry {len(found)} value(s) this deployment declared secret; "
            f"the call sends them across the boundary"
        )

    def redact(self, text: str) -> tuple[str, tuple[str, ...]]:
        """The text with every declared secret replaced, and which ones were replaced."""

        found = self.hits(text)
        for value in found:
            text = text.replace(value, REDACTION)
        return text, found
