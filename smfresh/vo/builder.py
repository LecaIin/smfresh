"""CS-side construction of the non-interactive query VO.

This module keeps the interaction model aligned with the paper: the CS returns
all node-level proofs, all required HVC openings, and the transcript-binding
hashes as part of one VO.  It does not let the verifier query the CS during
verification.
"""

from __future__ import annotations

from smfresh.cpct.node import CPCTNode, CPCTProof
from smfresh.crypto.bls_auth import StateHeader
from smfresh.crypto.kzg_hvc import HVCState
from smfresh.graph.query import Query
from smfresh.vo.binding import compute_binding
from smfresh.vo.types import QueryVO


def _collect_bucket_keys(node: CPCTNode, out: set[str]) -> None:
    if node.exact is not None:
        out.update(node.exact.openings.keys())
    for child in node.children.values():
        _collect_bucket_keys(child, out)


def collect_bucket_keys(cpct: CPCTProof) -> set[str]:
    keys: set[str] = set()
    _collect_bucket_keys(cpct.root, keys)
    return keys


def build_query_vo(header: StateHeader, cpct: CPCTProof, hvc: HVCState, q: Query | None = None) -> QueryVO:
    """Pack the CPCT proof, required HVC openings, and binding hashes.

    Current SMFresh runners must pass ``q`` so the returned VO carries
    QueryHash, PlanHash, LayoutHash, OpeningHash, and SessionHash.  The argument
    remains optional only to make tests able to construct deliberately unbound
    negative examples; such VOs are rejected by the verifier.
    """

    keys = collect_bucket_keys(cpct)
    openings = {key: hvc.open_bucket(key) for key in sorted(keys)}
    vo = QueryVO(header=header, cpct=cpct, hvc_openings=openings)
    if q is not None:
        bind = compute_binding(q, header, cpct, hvc, openings)
        vo.query_hash = bind["query_hash"]
        vo.plan_hash = bind["plan_hash"]
        vo.layout_hash = bind["layout_hash"]
        vo.setup_hash = bind["setup_hash"]
        vo.opening_hash = bind["opening_hash"]
        vo.semantic_hash = bind.get("semantic_hash", 0)
        vo.session_hash = bind["session_hash"]
    return vo
