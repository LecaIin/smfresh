"""Canonical query ordering for CPCT.

The paper binds CPCT to a deterministic query order.  The prototype uses the
query vertex identifiers as the canonical order, matching the paper notation
u_1, u_2, ... and avoiding prover-chosen ordering ambiguity.  More advanced
orders can be added later only if they are also bound into the session hash.
"""

from __future__ import annotations

from smfresh.graph.query import Query


def canonical_order(q: Query) -> tuple[int, ...]:
    return tuple(sorted(q.vertices()))


def prefix_vertices(order: tuple[int, ...], depth: int) -> set[int]:
    return set(order[:depth])


def check_canonical_prefix(prefix: dict[int, int], order: tuple[int, ...]) -> bool:
    depth = len(prefix)
    return set(prefix) == prefix_vertices(order, depth)
