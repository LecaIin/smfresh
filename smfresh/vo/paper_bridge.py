"""Bridge runtime QueryVO objects to the paper-level VO schema.

The runtime verifier keeps its efficient internal dataclasses.  This bridge
creates explicit paper-facing objects for inspection, debugging, and artifact
documentation without changing the verification semantics.
"""

from __future__ import annotations

from typing import Any

from smfresh.vo.paper_schema import (
    PaperCPCTNodeVO,
    PaperHVCOpeningVO,
    PaperQueryVO,
    PaperSessionBindingVO,
    PaperStateHeaderVO,
)


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return getattr(obj, name, default)


def _header_to_paper(header: Any, setup_hash: Any) -> PaperStateHeaderVO:
    return PaperStateHeaderVO(
        timestamp=int(_get(header, "timestamp", _get(header, "t", 0))),
        hvc_commitment=str(_get(header, "commitment", _get(header, "C", ""))),
        authorization=str(_get(header, "signature", _get(header, "sigma", ""))),
        setup_hash=str(setup_hash),
    )


def _opening_to_paper(key: Any, opening: Any) -> PaperHVCOpeningVO:
    return PaperHVCOpeningVO(
        bucket_key=str(key),
        rho_index=int(_get(opening, "rho_index", _get(opening, "j", 0))),
        coordinate=int(_get(opening, "coord", _get(opening, "index", 0))),
        digest_value=int(_get(opening, "value", _get(opening, "digest_value", 0))),
        opening_proof=str(_get(opening, "proof", opening)),
    )


def _iter_openings(openings: Any):
    if isinstance(openings, dict):
        for k, v in openings.items():
            yield k, v
    elif isinstance(openings, (list, tuple)):
        for i, v in enumerate(openings):
            yield i, v


def _cpct_nodes_to_paper(cpct: Any) -> tuple[PaperCPCTNodeVO, ...]:
    nodes = _get(cpct, "nodes", None)
    if nodes is None:
        nodes = _get(cpct, "node_list", [])
    if isinstance(nodes, dict):
        iterable = nodes.items()
    else:
        iterable = enumerate(nodes)

    out = []
    for node_id, node in iterable:
        out.append(
            PaperCPCTNodeVO(
                node_id=str(node_id),
                prefix=tuple(_get(node, "prefix", ())),
                status=str(_get(node, "status", _get(node, "kind", ""))),
                exact_child_set_vo=_get(node, "exact_child_set_vo", _get(node, "proof", None)),
                children=tuple(str(x) for x in _get(node, "children", ())),
            )
        )
    return tuple(out)


def export_query_vo_to_paper(vo: Any) -> PaperQueryVO:
    setup_hash = _get(vo, "setup_hash", "")
    openings = tuple(_opening_to_paper(k, v) for k, v in _iter_openings(_get(vo, "hvc_openings", {})))

    binding = PaperSessionBindingVO(
        query_hash=str(_get(vo, "query_hash", "")),
        semantic_hash=str(_get(vo, "semantic_hash", "")),
        plan_hash=str(_get(vo, "plan_hash", "")),
        setup_hash=str(setup_hash),
        layout_hash=str(_get(vo, "layout_hash", "")),
        opening_hash=str(_get(vo, "opening_hash", "")),
        session_hash=str(_get(vo, "session_hash", "")),
    )

    return PaperQueryVO(
        state_header=_header_to_paper(_get(vo, "header", None), setup_hash),
        hvc_openings=openings,
        cpct_nodes=_cpct_nodes_to_paper(_get(vo, "cpct", None)),
        result_binding=_get(vo, "result_binding", None),
        session_binding=binding,
    )
