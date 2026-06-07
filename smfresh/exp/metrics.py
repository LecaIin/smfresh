"""Experiment metrics for SMFresh.

The paper figures report verification-induced overhead only.  In particular,
ordinary subgraph matching / result enumeration that an unauthenticated matcher
would already perform is not charged to the CS verification overhead.  The
records below therefore expose a phase-decomposed accounting surface:

  freshness   -- state/update authorization and freshness metadata
  integrity   -- authenticated bucket openings, result binding, membership-like checks
  completeness-- CPCT coverage and LogUp exact child-set witnesses

Legacy aggregate fields (cs_time_ms, rp_time_ms, vo_bytes, ... ) are retained so
old scripts continue to work, but new plots should read the phase fields.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from time import perf_counter
from typing import Any

from smfresh.cpct.verifier import verify_cpct_proof
from smfresh.crypto.bls_auth import BulletinBoard, StateAuthority
from smfresh.crypto.kzg_hvc import HVCState
from smfresh.graph.query import Query
from smfresh.ldr.digest import DigestState
from smfresh.vo.binding import verify_binding
from smfresh.vo.types import QueryVO
from smfresh.vo.verifier import _check_node_hvc_bindings

FIELD_BYTES = 32
GROUP_BYTES = 48
INT_BYTES = 8
BOOL_BYTES = 1


@dataclass
class TierTimes:
    freshness_ms: float
    integrity_ms: float
    completeness_ms: float
    total_ms: float
    ok: bool
    reason: str


@dataclass
class ByteBreakdown:
    freshness_bytes: int = 0
    integrity_bytes: int = 0
    completeness_bytes: int = 0

    @property
    def total_bytes(self) -> int:
        return int(self.freshness_bytes + self.integrity_bytes + self.completeness_bytes)


@dataclass
class RunRecord:
    scheme: str
    dataset: str
    query: str
    epoch: int
    run: int

    # Legacy aggregate columns.
    cs_time_ms: float
    rp_time_ms: float
    integrity_ms: float
    completeness_ms: float
    freshness_ms: float
    vo_bytes: int
    matches: int
    ok: bool
    reason: str = ""

    # Verification-only CS overhead.  matcher_ms is auxiliary and is not included.
    matcher_ms: float = 0.0
    cs_freshness_ms: float = 0.0
    cs_integrity_ms: float = 0.0
    cs_completeness_ms: float = 0.0
    cs_total_verify_ms: float = 0.0

    # RP verification overhead.
    rp_freshness_ms: float = 0.0
    rp_integrity_ms: float = 0.0
    rp_completeness_ms: float = 0.0
    rp_total_verify_ms: float = 0.0

    # Communication overhead.
    vo_freshness_bytes: int = 0
    vo_integrity_bytes: int = 0
    vo_completeness_bytes: int = 0
    vo_total_bytes: int = 0

    # RP local storage for verification.
    rp_store_freshness_bytes: int = 0
    rp_store_integrity_bytes: int = 0
    rp_store_completeness_bytes: int = 0
    rp_store_total_bytes: int = 0

    # Workload metadata.
    graph_vertices: int = 0
    graph_edges: int = 0
    scale_vertices: int = 0
    update_ops: int = 0
    skipped: bool = False

    # Capability flags used by comparison plots.
    integrity_supported: bool = True
    completeness_supported: bool = True
    freshness_supported: bool = True
    baseline_type: str = "measured"

    def as_csv_row(self) -> dict[str, object]:
        return self.__dict__.copy()


def _ms(start: float, end: float) -> float:
    return (end - start) * 1000.0


def verify_tiered(auth: StateAuthority, board: BulletinBoard, hvc: HVCState, digest: DigestState, q: Query, vo: QueryVO) -> TierTimes:
    """Verify a VO while timing freshness, integrity, and completeness tiers."""

    t0 = perf_counter()
    fresh_ok = (
        int(vo.header.commitment) == int(hvc.commitment)
        and int(vo.header.timestamp) == int(hvc.epoch)
        and int(digest.epoch) == int(hvc.epoch)
        and auth.verify_fresh_header(vo.header, board)
    )
    t1 = perf_counter()
    if not fresh_ok:
        return TierTimes(_ms(t0, t1), 0.0, 0.0, _ms(t0, t1), False, "freshness check failed")

    if not all(int(getattr(vo, name, 0)) != 0 for name in ("query_hash", "plan_hash", "layout_hash", "setup_hash", "opening_hash", "session_hash")):
        t2 = perf_counter()
        return TierTimes(_ms(t0, t1), _ms(t1, t2), 0.0, _ms(t0, t2), False, "missing VO session binding")

    bind_ok, bind_reason = verify_binding(q, vo, hvc)
    if not bind_ok:
        t2 = perf_counter()
        return TierTimes(_ms(t0, t1), _ms(t1, t2), 0.0, _ms(t0, t2), False, bind_reason)

    hvc_ok, hvc_reason = _check_node_hvc_bindings(vo.cpct.root, vo, hvc)
    t2 = perf_counter()
    if not hvc_ok:
        return TierTimes(_ms(t0, t1), _ms(t1, t2), 0.0, _ms(t0, t2), False, hvc_reason)

    rep = verify_cpct_proof(digest, q, vo.cpct)
    t3 = perf_counter()
    return TierTimes(_ms(t0, t1), _ms(t1, t2), _ms(t2, t3), _ms(t0, t3), rep.ok, rep.reason)


def _embedding_size(emb: Any) -> int:
    try:
        return len(emb) * 2 * INT_BYTES
    except TypeError:
        return 0


def _poly_size(poly: Any) -> int:
    coeffs = getattr(poly, "c", ())
    return len(coeffs) * FIELD_BYTES


def _hvc_openings_bytes(vo: QueryVO) -> int:
    total = 0
    for key, op in vo.hvc_openings.items():
        total += len(str(key).encode("utf-8"))
        total += len(getattr(op, "values", ())) * FIELD_BYTES
        total += len(getattr(op, "openings", ())) * (INT_BYTES + FIELD_BYTES + FIELD_BYTES + GROUP_BYTES)
    return int(total)


def _exact_size(ex: Any) -> tuple[int, int]:
    """Return (integrity_bytes, completeness_bytes) for one exact child proof."""

    if ex is None:
        return 0, 0
    integ = 0
    comp = 0

    # Authenticated bucket values and digest consistency bind data integrity.
    openings = getattr(ex, "openings", {}) or {}
    for key, opening in openings.items():
        integ += len(str(key).encode("utf-8")) + len(getattr(opening, "values", ())) * FIELD_BYTES
    for dc in getattr(ex, "digest_checks", ()) or ():
        integ += len(str(getattr(dc, "key", "")).encode("utf-8")) + 4 * FIELD_BYTES

    # C_t/U_t split and remainder/Bézout witnesses are completeness/coverage proof material.
    comp += _embedding_size(tuple(sorted(getattr(ex, "prefix", {}).items()))) + INT_BYTES
    comp += len(getattr(ex, "c_set", ())) * INT_BYTES + len(getattr(ex, "u_set", ())) * INT_BYTES
    comp += len(getattr(ex, "required_keys", ()) or ()) * INT_BYTES
    for key, rem in (getattr(ex, "remainders", {}) or {}).items():
        comp += len(str(key).encode("utf-8")) + _poly_size(getattr(rem, "chi_t", None))
        comp += FIELD_BYTES + INT_BYTES
        comp += len(getattr(rem, "openings", ()) or ()) * (2 * FIELD_BYTES + 2 * GROUP_BYTES)
    comp += sum(_poly_size(w) + GROUP_BYTES for w in (getattr(ex, "bezout", ()) or ()))
    if getattr(ex, "bezout_vo", None) is not None:
        bz = ex.bezout_vo
        comp += len(getattr(bz, "witness_commitments", ()) or ()) * GROUP_BYTES
        if getattr(bz, "identity_proof", None) is not None:
            comp += 4 * FIELD_BYTES + GROUP_BYTES
    return int(integ), int(comp)


def _cpct_node_breakdown(node: Any) -> tuple[int, int]:
    """Return (integrity_bytes, completeness_bytes) for CPCT subtree."""

    # Node kind/prefix/child labels are coverage metadata.
    integ = 0
    comp = len(str(getattr(node, "kind", "")).encode("utf-8")) + _embedding_size(getattr(node, "prefix", ()))
    if getattr(node, "next_u", None) is not None:
        comp += INT_BYTES

    ex_i, ex_c = _exact_size(getattr(node, "exact", None))
    integ += ex_i
    comp += ex_c

    children = getattr(node, "children", {}) or {}
    for v, child in children.items():
        comp += INT_BYTES
        ci, cc = _cpct_node_breakdown(child)
        integ += ci
        comp += cc
    return int(integ), int(comp)


def vo_size_breakdown(vo: QueryVO) -> ByteBreakdown:
    """Conservative communication-size estimate split by proof purpose."""

    # Freshness: state header plus transcript hashes that bind the fresh state to the query session.
    freshness = INT_BYTES + 2 * GROUP_BYTES + 7 * FIELD_BYTES

    integrity = _hvc_openings_bytes(vo)
    ci, cc = _cpct_node_breakdown(vo.cpct.root)
    integrity += ci
    completeness = cc

    # Returned results are bound against verified MatchNodes; charge them to integrity.
    if vo.cpct.results:
        integrity += len(vo.cpct.results) * _embedding_size(vo.cpct.results[0])
    completeness += len(getattr(vo.cpct, "order", ())) * INT_BYTES
    return ByteBreakdown(int(freshness), int(integrity), int(completeness))


def vo_size_bytes(vo: QueryVO) -> int:
    return vo_size_breakdown(vo).total_bytes


def rp_storage_breakdown(vo: QueryVO | None = None) -> ByteBreakdown:
    """Estimate RP persistent/local verification state.

    RP stores only compact state/setup metadata, not the whole data graph.
    """

    freshness = INT_BYTES + 2 * GROUP_BYTES + FIELD_BYTES  # latest timestamp/header/commitment handle
    integrity = 4 * FIELD_BYTES  # semantic/setup/layout/opening binding handles
    completeness = FIELD_BYTES + (len(vo.cpct.order) * INT_BYTES if vo is not None else 0)
    return ByteBreakdown(int(freshness), int(integrity), int(completeness))


def split_cs_proof_time(cpct_ms: float, vo_build_ms: float, vo_bytes: ByteBreakdown, freshness_ms: float = 0.0) -> tuple[float, float, float]:
    """Split CS proof construction time into paper tiers.

    The CPCT construction carries both data-integrity openings and completeness
    coverage witnesses.  We apportion the CPCT portion by the corresponding VO
    byte mass and charge the final HVC/session envelope construction to integrity.
    """

    denom = max(1.0, float(vo_bytes.integrity_bytes + vo_bytes.completeness_bytes))
    integ_ratio = float(vo_bytes.integrity_bytes) / denom
    comp_ratio = float(vo_bytes.completeness_bytes) / denom
    cs_integrity = vo_build_ms + cpct_ms * integ_ratio
    cs_completeness = cpct_ms * comp_ratio
    return float(freshness_ms), float(cs_integrity), float(cs_completeness)


def tamper_missing_result(vo: QueryVO) -> QueryVO:
    bad = deepcopy(vo)
    if bad.cpct.results:
        bad.cpct.results = list(bad.cpct.results[:-1])
    return bad


def tamper_forged_result(vo: QueryVO, forged_vertex: int = 999999999) -> QueryVO:
    bad = deepcopy(vo)
    if not bad.cpct.results:
        return bad
    emb = dict(bad.cpct.results[0])
    last_u = max(emb)
    emb[last_u] = int(forged_vertex)
    forged = tuple(sorted(emb.items()))
    bad.cpct.results = list(bad.cpct.results) + [forged]
    return bad


def tamper_stale_header(vo: QueryVO, old_header) -> QueryVO:
    bad = deepcopy(vo)
    bad.header = old_header
    return bad
