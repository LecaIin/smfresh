"""State-transition receipts for HVC-LogUpLDR freshness.

The paper's freshness layer assumes that every authorized state header is
obtained from a well-formed epoch transition: the business update batch and the
replacement of the time-associated graph structure are applied to the LDR state,
the resulting commitment delta is computed or verified by the DO, and only then
is a timestamp-bound delta signature issued.

This module records that transition as a compact receipt.  It is not a per-query
proof object: query VOs carry the latest state header.  Receipts are kept by the
prototype so experiments and tests can audit that headers were produced through
the same update path described in the scheme.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.bls_auth import DeltaSignature, StateAuthority, StateHeader
from smfresh.graph.updates import Batch, Op


def _op_obj(op: Op) -> dict[str, Any]:
    return {
        "typ": op.typ,
        "args": list(op.args),
        "kind": op.kind,
    }


def batch_obj(batch: Batch) -> dict[str, Any]:
    return {
        "epoch": int(batch.epoch),
        "ops": [_op_obj(op) for op in batch.ops],
    }


def batch_hash(batch: Batch) -> int:
    return hash_to_field("SMFresh-update-batch", batch_obj(batch))


def batch_kind_hash(batch: Batch, kind: str) -> int:
    return hash_to_field(
        "SMFresh-update-batch-kind",
        {
            "epoch": int(batch.epoch),
            "kind": kind,
            "ops": [_op_obj(op) for op in batch.ops if op.kind == kind],
        },
    )


def layout_hash(layout_keys: tuple[str, ...]) -> int:
    return hash_to_field("SMFresh-hvc-layout", list(layout_keys))


def rho_hash(rhos: tuple[int, ...]) -> int:
    return hash_to_field("SMFresh-logup-rhos", [int(x) for x in rhos])


@dataclass(frozen=True)
class UpdateReceipt:
    """Audit record for one authorized epoch transition."""

    prev_timestamp: int
    timestamp: int
    prev_commitment: int
    commitment: int
    delta_commitment: int
    sigma_delta: int
    batch_hash: int
    biz_update_hash: int
    sys_update_hash: int
    layout_hash: int
    rho_hash: int

    def as_tuple(self) -> tuple[int, ...]:
        return (
            int(self.prev_timestamp),
            int(self.timestamp),
            int(self.prev_commitment),
            int(self.commitment),
            int(self.delta_commitment),
            int(self.sigma_delta),
            int(self.batch_hash),
            int(self.biz_update_hash),
            int(self.sys_update_hash),
            int(self.layout_hash),
            int(self.rho_hash),
        )

    def digest(self) -> int:
        return hash_to_field("SMFresh-update-receipt", list(self.as_tuple()))


def make_update_receipt(
    prev_header: StateHeader,
    header: StateHeader,
    delta_sig: DeltaSignature,
    batch: Batch,
    layout_keys: tuple[str, ...],
    rhos: tuple[int, ...],
    precomputed_layout_hash: int | None = None,
    precomputed_rho_hash: int | None = None,
) -> UpdateReceipt:
    """Build the receipt that corresponds to a DO-authorized transition."""

    return UpdateReceipt(
        prev_timestamp=int(prev_header.timestamp),
        timestamp=int(header.timestamp),
        prev_commitment=int(prev_header.commitment),
        commitment=int(header.commitment),
        delta_commitment=int(delta_sig.delta_commitment),
        sigma_delta=int(delta_sig.sigma_delta),
        batch_hash=batch_hash(batch),
        biz_update_hash=batch_kind_hash(batch, "biz"),
        sys_update_hash=batch_kind_hash(batch, "sys"),
        layout_hash=int(precomputed_layout_hash) if precomputed_layout_hash is not None else layout_hash(layout_keys),
        rho_hash=int(precomputed_rho_hash) if precomputed_rho_hash is not None else rho_hash(rhos),
    )


def verify_update_receipt(
    auth: StateAuthority,
    prev_header: StateHeader,
    header: StateHeader,
    batch: Batch,
    receipt: UpdateReceipt,
    layout_keys: tuple[str, ...],
    rhos: tuple[int, ...],
) -> tuple[bool, str]:
    """Verify that a transition receipt matches the batch and headers."""

    if int(receipt.prev_timestamp) != int(prev_header.timestamp):
        return False, "receipt previous timestamp mismatch"
    if int(receipt.timestamp) != int(header.timestamp):
        return False, "receipt timestamp mismatch"
    if int(receipt.prev_commitment) != int(prev_header.commitment):
        return False, "receipt previous commitment mismatch"
    if int(receipt.commitment) != int(header.commitment):
        return False, "receipt commitment mismatch"
    if int(receipt.delta_commitment) != (int(header.commitment) - int(prev_header.commitment)) % auth.field_mod:
        return False, "receipt delta commitment mismatch"
    if int(receipt.batch_hash) != batch_hash(batch):
        return False, "receipt batch hash mismatch"
    if int(receipt.biz_update_hash) != batch_kind_hash(batch, "biz"):
        return False, "receipt business-update hash mismatch"
    if int(receipt.sys_update_hash) != batch_kind_hash(batch, "sys"):
        return False, "receipt system-update hash mismatch"
    if int(receipt.layout_hash) != layout_hash(layout_keys):
        return False, "receipt HVC layout hash mismatch"
    if int(receipt.rho_hash) != rho_hash(rhos):
        return False, "receipt LogUp point hash mismatch"

    delta = DeltaSignature(
        prev_timestamp=int(prev_header.timestamp),
        timestamp=int(header.timestamp),
        delta_commitment=int(receipt.delta_commitment),
        sigma_delta=int(receipt.sigma_delta),
    )
    if not auth.verify_delta_signature(delta):
        return False, "invalid delta authorization"

    expected = auth.aggregate_delta(prev_header, delta)
    if expected.as_tuple() != header.as_tuple():
        return False, "receipt does not aggregate to header"
    return True, "accepted"
