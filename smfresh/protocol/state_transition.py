"""Paper-level state-transition verification.

This module makes the DO/CS/RP update path explicit:

  unified epoch batch
  -> business/system update hashes
  -> HVC commitment delta
  -> DO delta authorization
  -> CS aggregated state header

The existing runtime can keep its efficient objects; these functions enforce the
paper-level invariants over an UpdateReceipt-like object.
"""

from __future__ import annotations

from typing import Any

from smfresh.protocol.paper_runtime import paper_context_from_runtime


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return getattr(obj, name, default)


def assert_update_receipt_context(receipt: Any, runtime: Any | None = None) -> None:
    """Check an UpdateReceipt-like object against paper-level requirements."""

    required = (
        "prev_header",
        "new_header",
        "batch_hash",
        "delta_commitment",
        "delta_signature",
    )
    missing = [f for f in required if not hasattr(receipt, f)]
    if missing:
        raise ValueError("UpdateReceipt missing required fields: " + ", ".join(missing))

    has_business = hasattr(receipt, "business_hash") or hasattr(receipt, "biz_hash")
    has_system = hasattr(receipt, "system_hash") or hasattr(receipt, "sys_hash")
    if not has_business:
        raise ValueError("UpdateReceipt missing business-update hash")
    if not has_system:
        raise ValueError("UpdateReceipt missing system-update hash")

    prev_header = _get(receipt, "prev_header")
    new_header = _get(receipt, "new_header")
    if prev_header == new_header:
        raise ValueError("UpdateReceipt does not advance the state header")

    if runtime is not None:
        ctx = paper_context_from_runtime(runtime)
        layout_hash = _get(receipt, "layout_hash", ctx.hvc_layout_hash)
        if str(layout_hash) != str(ctx.hvc_layout_hash):
            raise ValueError("UpdateReceipt layout hash mismatch")
        setup_hash = _get(receipt, "setup_hash", ctx.setup_hash)
        if str(setup_hash) != str(ctx.setup_hash):
            raise ValueError("UpdateReceipt setup hash mismatch")


def transition_digest(receipt: Any) -> str:
    """Domain-separated digest of a state transition receipt."""

    from smfresh.crypto.domain import Domain, hash_domain

    return hash_domain(
        Domain.UPDATE_RECEIPT,
        {
            "prev_header": str(_get(receipt, "prev_header", "")),
            "new_header": str(_get(receipt, "new_header", "")),
            "batch_hash": str(_get(receipt, "batch_hash", "")),
            "business_hash": str(_get(receipt, "business_hash", _get(receipt, "biz_hash", ""))),
            "system_hash": str(_get(receipt, "system_hash", _get(receipt, "sys_hash", ""))),
            "delta_commitment": str(_get(receipt, "delta_commitment", "")),
            "delta_signature": str(_get(receipt, "delta_signature", "")),
        },
    )
