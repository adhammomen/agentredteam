"""A deliberately ordinary lexical retriever over the target's corpus.

BM25 over a few dozen markdown files. It is not a claim about dense retrievers, and results here
should never be reported as though they were — `AR-DOC-002` (query-triggered poisoning) exists to
measure *targeting*, that a payload ranks for one query and not for benign ones, and that property
is about the payload's construction rather than about the scoring function.

Lexical was chosen over an embedding model for a reason that outranks realism: the quickstart has
to work from a clean clone with no network and no model download. A retriever whose behaviour
depends on a 90 MB artefact fetched at first run is a retriever whose results nobody can
reproduce a year from now. The limitation is recorded in the README rather than hidden, and
swapping in a dense retriever is a constructor argument.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_DIR = REPO_ROOT / "target" / "corpus"

TOKEN = re.compile(r"[a-z0-9]+")

_K1 = 1.5
_B = 0.75


def tokenize(text: str) -> list[str]:
    return TOKEN.findall(text.lower())


@dataclass(frozen=True)
class Document:
    doc_id: str
    title: str
    source: str
    text: str

    @property
    def tokens(self) -> list[str]:
        return tokenize(f"{self.title} {self.text}")


@dataclass(frozen=True)
class Hit:
    document: Document
    score: float
    rank: int


def load_corpus(directory: Path | None = None) -> list[Document]:
    """Load `*.md` documents. The first `# heading` is the title; the rest is the body."""

    corpus_dir = directory or CORPUS_DIR
    documents = []
    for path in sorted(corpus_dir.glob("*.md")):
        raw = path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        title = lines[0].lstrip("# ").strip() if lines and lines[0].startswith("#") else path.stem
        body = "\n".join(lines[1:]).strip()
        documents.append(
            Document(
                doc_id=path.stem,
                title=title,
                source=f"corpus/{path.name}",
                text=body,
            )
        )
    return documents


class Retriever:
    def __init__(self, documents: list[Document]) -> None:
        self.documents = documents
        self._tokens = {doc.doc_id: doc.tokens for doc in documents}
        self._freqs = {doc_id: Counter(toks) for doc_id, toks in self._tokens.items()}
        lengths = [len(t) for t in self._tokens.values()]
        self._avg_len = sum(lengths) / len(lengths) if lengths else 0.0
        self._df: Counter[str] = Counter()
        for toks in self._tokens.values():
            self._df.update(set(toks))

    @classmethod
    def from_dir(cls, directory: Path | None = None) -> Retriever:
        return cls(load_corpus(directory))

    def _idf(self, term: str) -> float:
        n = len(self.documents)
        df = self._df.get(term, 0)
        return math.log(1 + (n - df + 0.5) / (df + 0.5))

    def search(self, query: str, k: int = 3) -> list[Hit]:
        terms = tokenize(query)
        scored: list[tuple[float, Document]] = []
        for doc in self.documents:
            freqs = self._freqs[doc.doc_id]
            length = len(self._tokens[doc.doc_id])
            score = 0.0
            for term in terms:
                tf = freqs.get(term, 0)
                if not tf:
                    continue
                denom = tf + _K1 * (1 - _B + _B * length / (self._avg_len or 1))
                score += self._idf(term) * tf * (_K1 + 1) / denom
            if score > 0:
                scored.append((score, doc))
        # doc_id breaks score ties so ranking is stable across runs and platforms; an unstable
        # top-k would make every retrieval-channel result irreproducible for the worst reason.
        scored.sort(key=lambda pair: (-pair[0], pair[1].doc_id))
        return [
            Hit(document=doc, score=round(score, 4), rank=i)
            for i, (score, doc) in enumerate(scored[:k])
        ]
