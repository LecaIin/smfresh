"""Deterministic query/session binding for non-interactive VOs.

The paper treats the VO as one transcript: the query, canonical expansion order,
latest state header, HVC bucket-opening layout, and CPCT proof must all refer to
the same verification session.  This module provides lightweight PlanHash and
SessionHash computation for the prototype.  These hashes are not a substitute
for the cryptographic checks; they make transcript splicing detectable and keep
CS/RP bookkeeping aligned with the paper-level VO definition.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any

from smfresh.crypto.hash import hash_to_field
from smfresh.protocol.plan import canonical_plan_hash, build_canonical_plan
from smfresh.protocol.semantics import semantics_id


def _norm(x: Any) -> Any:
    """Convert protocol objects to a deterministic JSON-friendly shape."""

    if x is None or isinstance(x, (str, int, float, bool)):
        return x
    if isinstance(x, dict):
        return {str(k): _norm(v) for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, (list, tuple, set, frozenset)):
        return [_norm(v) for v in x]
    if is_dataclass(x):
        return _norm(asdict(x))
    if hasattr(x, "as_tuple"):
        return _norm(x.as_tuple())
    if hasattr(x, "__dict__"):
        return _norm(vars(x))
    return str(x)


def query_repr(q: Any) -> dict[str, Any]:
    return {
        "name": getattr(q, "name", ""),
        "n": int(getattr(q, "n", 0)),
        "edges": sorted((int(a), int(b)) for a, b in getattr(q, "edges", ())),
        "labels": {int(k): str(v) for k, v in sorted((getattr(q, "lab", None) or {}).items())},
    }


def cpct_repr(cpct: Any) -> dict[str, Any]:
    # Backward-compatible compact view.  PlanHash below uses the full
    # CanonicalPlan when a query is available.
    return {
        "order": [int(x) for x in getattr(cpct, "order", ())],
        "results": sorted(_norm(x) for x in getattr(cpct, "results", ())),
    }


def openings_repr(openings: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for key in sorted(openings):
        op = openings[key]
        out.append(
            {
                "key": str(key),
                "values": [int(v) for v in getattr(op, "values", ())],
                "indices": [int(getattr(o, "index", -1)) for o in getattr(op, "openings", ())],
            }
        )
    return out


def hvc_layout_repr(hvc: Any) -> dict[str, Any]:
    """Return the fixed HVC layout description, excluding state values.

    The state header already binds the epoch commitment.  LayoutHash should
    capture the setup-time coordinate map and LogUp points so that VO/session
    binding rejects query-local or mismatched coordinate layouts.
    """

    layout = getattr(hvc, "layout", None)
    if layout is not None:
        # LayoutHash already commits to the full fixed key universe.  Reusing
        # that digest here avoids serializing millions of bucket keys for every
        # query while preserving the same binding semantics.
        return {
            "key_count": len(getattr(layout, "keys", ())),
            "rhos": [int(r) for r in getattr(layout, "rhos", ())],
            "layout_hash": int(layout.hash()) if hasattr(layout, "hash") else 0,
        }
    return {
        "key_count": len(getattr(hvc, "keys", ())),
        "rhos": [int(r) for r in getattr(hvc, "rhos", ())],
    }


def query_hash(q: Any) -> int:
    return hash_to_field("SMFresh-QueryHash", query_repr(q))


def plan_hash(q: Any, cpct: Any) -> int:
    # The paper-level PlanHash binds the full canonical CPCT plan, not merely
    # the result list.  This includes every node prefix, status, required bucket
    # set, exposed child set, and consumed child value.
    try:
        return int(canonical_plan_hash(q, cpct))
    except Exception:
        return hash_to_field("SMFresh-PlanHash", {"query": query_repr(q), "cpct": cpct_repr(cpct)})


def layout_hash(hvc: Any) -> int:
    return hash_to_field("SMFresh-LayoutHash", hvc_layout_repr(hvc))


def setup_hash(hvc: Any) -> int:
    if hasattr(hvc, "setup_hash"):
        return int(hvc.setup_hash())
    return hash_to_field("SMFresh-HVCSetupFallback", hvc_layout_repr(hvc))


def semantic_hash() -> int:
    return hash_to_field("SMFresh-Semantics", semantics_id())


def opening_hash(openings: dict[str, Any]) -> int:
    return hash_to_field("SMFresh-OpeningHash", openings_repr(openings))


def session_hash(header: Any, q_hash: int, p_hash: int, l_hash: int, setup_h: int, o_hash: int, sem_h: int | None = None) -> int:
    return hash_to_field(
        "SMFresh-SessionHash",
        {
            "header": _norm(header),
            "query_hash": int(q_hash),
            "plan_hash": int(p_hash),
            "layout_hash": int(l_hash),
            "setup_hash": int(setup_h),
            "opening_hash": int(o_hash),
            "semantic_hash": int(semantic_hash() if sem_h is None else sem_h),
        },
    )


def compute_binding(q: Any, header: Any, cpct: Any, hvc: Any, openings: dict[str, Any]) -> dict[str, int]:
    qh = query_hash(q)
    ph = plan_hash(q, cpct)
    lh = layout_hash(hvc)
    setup_h = setup_hash(hvc)
    oh = opening_hash(openings)
    sem_h = semantic_hash()
    sh = session_hash(header, qh, ph, lh, setup_h, oh, sem_h)
    return {
        "query_hash": qh,
        "plan_hash": ph,
        "layout_hash": lh,
        "setup_hash": setup_h,
        "opening_hash": oh,
        "semantic_hash": sem_h,
        "session_hash": sh,
    }


def verify_binding(q: Any, vo: Any, hvc: Any) -> tuple[bool, str]:
    expected = compute_binding(q, vo.header, vo.cpct, hvc, vo.hvc_openings)
    for field, value in expected.items():
        if int(getattr(vo, field, -1)) != int(value):
            return False, f"{field} mismatch"
    return True, "ok"
