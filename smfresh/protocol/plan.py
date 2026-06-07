"""Canonical expansion-plan objects for non-interactive VO binding.

The paper binds query verification to a canonical expansion order and to the
required candidate-space objects derived at each prefix.  Earlier prototype
hashes bound only the result list and order.  This module provides a fuller
PlanHash input: every CPCT node contributes its prefix, status, next query
vertex, required buckets, exposed child sets, and consumed child values.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from smfresh.cpct.node import CPCTNode, CPCTProof
from smfresh.crypto.hash import hash_to_field
from smfresh.graph.query import Query
from smfresh.protocol.semantics import default_semantics, semantics_id


@dataclass(frozen=True)
class PlanStep:
    prefix: tuple[tuple[int, int], ...]
    status: str
    next_u: int | None
    required_buckets: tuple[str, ...]
    c_set: tuple[int, ...]
    u_set: tuple[int, ...]
    child_values: tuple[int, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "prefix": [[int(u), int(v)] for u, v in self.prefix],
            "status": self.status,
            "next_u": None if self.next_u is None else int(self.next_u),
            "required_buckets": list(self.required_buckets),
            "C_t": [int(x) for x in self.c_set],
            "U_t": [int(x) for x in self.u_set],
            "children": [int(x) for x in self.child_values],
        }


@dataclass(frozen=True)
class CanonicalPlan:
    semantics: str
    query_vertices: tuple[int, ...]
    query_edges: tuple[tuple[int, int], ...]
    query_labels: tuple[tuple[int, str], ...]
    order: tuple[int, ...]
    steps: tuple[PlanStep, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "semantics": self.semantics,
            "query_vertices": [int(x) for x in self.query_vertices],
            "query_edges": [[int(a), int(b)] for a, b in self.query_edges],
            "query_labels": [[int(u), str(l)] for u, l in self.query_labels],
            "order": [int(x) for x in self.order],
            "steps": [s.to_json() for s in self.steps],
        }

    def hash(self) -> int:
        return hash_to_field("SMFresh-CanonicalPlan", self.to_json())


def _freeze_prefix(prefix: Mapping[int, int] | Iterable[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    if isinstance(prefix, Mapping):
        return tuple(sorted((int(u), int(v)) for u, v in prefix.items()))
    return tuple(sorted((int(u), int(v)) for u, v in prefix))


def _node_step(node: CPCTNode) -> PlanStep:
    exact = node.exact
    if exact is None:
        req = ()
        c_set = ()
        u_set = ()
    else:
        req = tuple(str(x) for x in getattr(exact, "required_keys", ()) or sorted(getattr(exact, "openings", {})))
        c_set = tuple(sorted(int(x) for x in getattr(exact, "c_set", ())))
        u_set = tuple(sorted(int(x) for x in getattr(exact, "u_set", ())))
    return PlanStep(
        prefix=_freeze_prefix(node.prefix),
        status=str(node.kind),
        next_u=None if node.next_u is None else int(node.next_u),
        required_buckets=req,
        c_set=c_set,
        u_set=u_set,
        child_values=tuple(sorted(int(x) for x in getattr(node, "children", {}).keys())),
    )


def _walk(node: CPCTNode, out: list[PlanStep]) -> None:
    out.append(_node_step(node))
    for v in sorted(getattr(node, "children", {})):
        _walk(node.children[v], out)


def build_canonical_plan(q: Query, cpct: CPCTProof) -> CanonicalPlan:
    default_semantics().validate_query(q)
    steps: list[PlanStep] = []
    _walk(cpct.root, steps)
    return CanonicalPlan(
        semantics=semantics_id(),
        query_vertices=tuple(int(x) for x in q.vertices()),
        query_edges=tuple(sorted((int(a), int(b)) for a, b in q.edges)),
        query_labels=tuple(sorted((int(u), str(l)) for u, l in (q.lab or {}).items())),
        order=tuple(int(x) for x in cpct.order),
        steps=tuple(steps),
    )


def canonical_plan_hash(q: Query, cpct: CPCTProof) -> int:
    return build_canonical_plan(q, cpct).hash()
