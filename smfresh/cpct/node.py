"""CPCT proof objects.

These objects represent the non-interactive VO returned by the CS.  Each
non-terminal CPCT node carries one exact child-set proof.  The verifier checks
that every exposed child in C_t is consumed by exactly one outgoing branch, and
that all verified MatchNodes equal the returned result set.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from smfresh.ldr.exact import ExactChildProof

NodeKind = Literal["live", "pruned", "match"]
Embedding = tuple[tuple[int, int], ...]


def freeze_prefix(prefix: dict[int, int]) -> Embedding:
    return tuple(sorted((int(u), int(v)) for u, v in prefix.items()))


def thaw_prefix(prefix: Embedding) -> dict[int, int]:
    return {int(u): int(v) for u, v in prefix}


@dataclass
class CPCTNode:
    kind: NodeKind
    prefix: Embedding
    next_u: int | None = None
    exact: ExactChildProof | None = None
    children: dict[int, "CPCTNode"] = field(default_factory=dict)

    def prefix_dict(self) -> dict[int, int]:
        return thaw_prefix(self.prefix)


@dataclass
class CPCTProof:
    root: CPCTNode
    results: list[Embedding]
    order: tuple[int, ...]


@dataclass
class VerificationReport:
    ok: bool
    reason: str = ""
    match_set: set[Embedding] = field(default_factory=set)
