"""Top-level RP verification flow: freshness, mandatory VO binding, HVC, then CPCT.

The verifier follows the paper's non-interactive VO order.  After the state
header is accepted as fresh, the RP recomputes PlanHash/SessionHash-style
bindings so the query, canonical order, state layout, and HVC openings all refer
to one transcript.  Current SMFresh VOs must carry these binding fields; an
unbound legacy VO is rejected instead of accepted in compatibility mode.
"""

from __future__ import annotations

from dataclasses import dataclass

from smfresh.cpct.node import CPCTNode, VerificationReport
from smfresh.cpct.verifier import verify_cpct_proof
from smfresh.crypto.bls_auth import BulletinBoard, StateAuthority
from smfresh.crypto.kzg_hvc import HVCState
from smfresh.graph.query import Query
from smfresh.ldr.digest import DigestState
from smfresh.vo.binding import verify_binding
from smfresh.vo.types import QueryVO


@dataclass
class FullVerificationReport:
    ok: bool
    reason: str
    freshness_ok: bool = False
    binding_ok: bool = False
    hvc_ok: bool = False
    cpct_report: VerificationReport | None = None


_BINDING_FIELDS = ("query_hash", "plan_hash", "layout_hash", "setup_hash", "opening_hash", "semantic_hash", "session_hash")


def _binding_fields_present(vo: QueryVO) -> bool:
    return all(int(getattr(vo, name, 0)) != 0 for name in _BINDING_FIELDS)


def _check_node_hvc_bindings(node: CPCTNode, vo: QueryVO, hvc: HVCState) -> tuple[bool, str]:
    """Check that all CPCT digest openings are backed by VO-carried HVC openings."""

    if node.exact is not None:
        for key, opening in node.exact.openings.items():
            hvc_opening = vo.hvc_openings.get(key)
            if hvc_opening is None:
                return False, f"missing HVC opening for bucket {key}"
            if not hvc.verify_bucket(hvc_opening):
                return False, f"invalid HVC opening for bucket {key}"
            if opening.key != key or tuple(opening.values) != tuple(hvc_opening.values):
                return False, f"CPCT digest opening is not bound to HVC opening for bucket {key}"
    for child in node.children.values():
        ok, reason = _check_node_hvc_bindings(child, vo, hvc)
        if not ok:
            return ok, reason
    return True, "ok"


def verify_query_vo(
    auth: StateAuthority,
    bulletin: BulletinBoard,
    hvc: HVCState,
    digest: DigestState,
    q: Query,
    vo: QueryVO,
) -> FullVerificationReport:
    """Verify a full query VO in the same order as the paper.

    Current SMFresh requires a bound non-interactive transcript.  The verifier
    therefore rejects VOs whose binding fields are absent or zero.  This keeps
    the implementation aligned with the paper's VO definition and prevents
    accidental acceptance of spliced early-prototype VOs.
    """

    if int(vo.header.commitment) != int(hvc.commitment):
        return FullVerificationReport(False, "header commitment does not match HVC anchor", freshness_ok=False)
    if int(vo.header.timestamp) != int(hvc.epoch) or int(digest.epoch) != int(hvc.epoch):
        return FullVerificationReport(False, "epoch mismatch between header and digest anchor", freshness_ok=False)
    if not auth.verify_fresh_header(vo.header, bulletin):
        return FullVerificationReport(False, "freshness check failed", freshness_ok=False)

    if not _binding_fields_present(vo):
        return FullVerificationReport(False, "missing VO session binding", freshness_ok=True, binding_ok=False)

    ok, reason = verify_binding(q, vo, hvc)
    if not ok:
        return FullVerificationReport(False, reason, freshness_ok=True, binding_ok=False)

    ok, reason = _check_node_hvc_bindings(vo.cpct.root, vo, hvc)
    if not ok:
        return FullVerificationReport(False, reason, freshness_ok=True, binding_ok=True, hvc_ok=False)

    rep = verify_cpct_proof(digest, q, vo.cpct)
    if not rep.ok:
        return FullVerificationReport(False, rep.reason, freshness_ok=True, binding_ok=True, hvc_ok=True, cpct_report=rep)
    return FullVerificationReport(True, "accepted", freshness_ok=True, binding_ok=True, hvc_ok=True, cpct_report=rep)
