"""Directed vertex-labeled injective non-induced subgraph matcher.

This module is used only as a semantic oracle for experiments, tests, and
attack construction. It is not part of the verifier's trusted shortcut: the RP
will later verify CPCT proofs instead of calling this matcher.
"""

from __future__ import annotations

from typing import Iterable

from smfresh.graph.model import Graph
from smfresh.graph.query import Query

Embedding = dict[int, int]


def query_out(q: Query) -> dict[int, set[int]]:
    out = {u: set() for u in q.vertices()}
    for a, b in q.edges:
        out[a].add(b)
    return out


def query_in(q: Query) -> dict[int, set[int]]:
    inn = {u: set() for u in q.vertices()}
    for a, b in q.edges:
        inn[b].add(a)
    return inn


def query_degree(q: Query, u: int) -> int:
    return sum(1 for a, b in q.edges if a == u or b == u)


def default_order(q: Query) -> list[int]:
    """Deterministic query order used by the semantic matcher.

    The CPCT layer will use its own canonical order module later. For now, this
    order reduces search cost while staying deterministic.
    """

    return sorted(q.vertices(), key=lambda u: (-query_degree(q, u), u))


def candidate_vertices(g: Graph, q: Query, u: int) -> list[int]:
    if q.lab is None:
        raise ValueError("query labels are required")
    want = q.lab[u]
    return [v for v in g.verts("biz") if g.label(v) == want]


def can_extend(g: Graph, q: Query, emb: Embedding, u: int, v: int) -> bool:
    """Check whether prefix emb can be extended by u -> v."""

    if q.lab is None:
        raise ValueError("query labels are required")
    if v in emb.values():
        return False
    if v not in g.lab or g.v_kind.get(v) != "biz":
        return False
    if g.label(v) != q.lab[u]:
        return False

    for a, b in q.edges:
        if a == u and b in emb and not g.has_e(v, emb[b]):
            return False
        if b == u and a in emb and not g.has_e(emb[a], v):
            return False
    return True


def is_embedding(g: Graph, q: Query, emb: Embedding) -> bool:
    if q.lab is None:
        raise ValueError("query labels are required")
    if set(emb) != set(q.vertices()):
        return False
    vals = list(emb.values())
    if len(set(vals)) != len(vals):
        return False
    for u, v in emb.items():
        if v not in g.lab or g.v_kind.get(v) != "biz":
            return False
        if g.label(v) != q.lab[u]:
            return False
    for a, b in q.edges:
        if not g.has_e(emb[a], emb[b]):
            return False
    return True


def enumerate_embeddings(
    g: Graph,
    q: Query,
    order: Iterable[int] | None = None,
    max_out: int | None = None,
) -> list[Embedding]:
    """Enumerate embeddings under directed, labeled, injective, non-induced semantics.

    If max_out is not None, enumeration stops after max_out embeddings. Use this
    only for debugging or workload filtering, not for complete ground truth.
    """

    ords = list(order) if order is not None else default_order(q)
    cand = {u: candidate_vertices(g, q, u) for u in ords}
    ans: list[Embedding] = []

    def dfs(pos: int, emb: Embedding) -> None:
        if max_out is not None and len(ans) >= max_out:
            return
        if pos == len(ords):
            ans.append(dict(emb))
            return
        u = ords[pos]
        for v in cand[u]:
            if can_extend(g, q, emb, u, v):
                emb[u] = v
                dfs(pos + 1, emb)
                emb.pop(u, None)

    dfs(0, {})
    return ans


def count_embeddings(g: Graph, q: Query, order: Iterable[int] | None = None, max_out: int | None = None) -> int:
    return len(enumerate_embeddings(g, q, order=order, max_out=max_out))


def fmt_embedding(emb: Embedding) -> tuple[tuple[int, int], ...]:
    """Stable tuple form for set comparison and serialization."""

    return tuple(sorted((int(u), int(v)) for u, v in emb.items()))
