"""Export runtime QueryVO into paper-level VO containers.

This is a structural adapter only.  It does not verify the proof and it does
not participate in acceptance.  Its purpose is to make the code objects match
the paper: StateHeader + CPCT node VOs + exact child-set VOs + result binding +
session binding + HVC bucket openings.
"""

from __future__ import annotations

from smfresh.cpct.node import CPCTNode, CPCTProof
from smfresh.vo.proof_objects import (
    BucketOpeningVO,
    CPCTNodeVO,
    QueryProofVO,
    ResultBindingVO,
    SessionBindingVO,
)
from smfresh.vo.types import QueryVO


def _bucket_opening_vo(key: str, op) -> BucketOpeningVO:
    return BucketOpeningVO(
        key=str(key),
        digest_values=tuple(int(x) for x in getattr(op, "values", ())),
        hvc_indices=tuple(int(getattr(o, "index", -1)) for o in getattr(op, "openings", ())),
    )


def node_to_paper_vo(node: CPCTNode) -> CPCTNodeVO:
    exact_vo = node.exact.as_exact_child_set_vo() if node.exact is not None else None
    children = tuple(node_to_paper_vo(node.children[v]) for v in sorted(node.children))
    return CPCTNodeVO(
        status=node.kind,
        prefix=tuple(sorted((int(u), int(v)) for u, v in node.prefix)),
        next_u=None if node.next_u is None else int(node.next_u),
        exact_child_set=exact_vo,
        children=children,
    )


def match_nodes(cpct: CPCTProof) -> tuple:
    out = []

    def walk(n: CPCTNode) -> None:
        if n.kind == "match":
            out.append(tuple(sorted((int(u), int(v)) for u, v in n.prefix)))
        for v in sorted(n.children):
            walk(n.children[v])

    walk(cpct.root)
    return tuple(sorted(out))


def export_query_proof_vo(vo: QueryVO) -> QueryProofVO:
    return QueryProofVO(
        header=vo.header,
        root=node_to_paper_vo(vo.cpct.root),
        result_binding=ResultBindingVO(
            returned_results=tuple(sorted(vo.cpct.results)),
            verified_match_nodes=match_nodes(vo.cpct),
        ),
        session_binding=SessionBindingVO(
            query_hash=int(vo.query_hash),
            plan_hash=int(vo.plan_hash),
            layout_hash=int(vo.layout_hash),
            setup_hash=int(getattr(vo, "setup_hash", 0)),
            opening_hash=int(vo.opening_hash),
            semantic_hash=int(getattr(vo, "semantic_hash", 0)),
            session_hash=int(vo.session_hash),
        ),
        hvc_openings=tuple(_bucket_opening_vo(k, vo.hvc_openings[k]) for k in sorted(vo.hvc_openings)),
    )
