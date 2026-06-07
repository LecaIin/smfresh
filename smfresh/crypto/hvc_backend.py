"""HVC backend boundary for the HVC-LogUpLDR state layer.

This module separates the paper-level HVC interface from the prototype
implementation.  The default backend is a deterministic Lagrange-vector
commitment analogue that keeps the same API as a KZG-HVC implementation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Protocol

from smfresh.crypto.domain import Domain
from smfresh.crypto.hash import hash_to_field
from smfresh.algebra.field import MOD


@dataclass(frozen=True)
class HVCCommitment:
    backend: str
    layout_hash: int | str
    vector_length: int
    value: int | str


@dataclass(frozen=True)
class HVCOpening:
    backend: str
    layout_hash: int | str
    coord: int
    value: int
    proof: int | str


class HVCBackend(Protocol):
    name: str

    def commit(self, vector: Iterable[int], layout_hash: int | str) -> HVCCommitment:
        ...

    def open(self, vector: Iterable[int], layout_hash: int | str, coord: int) -> HVCOpening:
        ...

    def verify(self, commitment: HVCCommitment, opening: HVCOpening) -> bool:
        ...

    def delta(self, old_commitment: HVCCommitment, new_commitment: HVCCommitment) -> int:
        ...

    def setup_hash(self) -> int:
        ...


class ToyLagrangeHVCBackend:
    """Deterministic HVC backend with KZG-HVC-compatible API.

    It is not a cryptographic KZG implementation.  It binds the full vector,
    fixed layout hash, coordinate, and value through domain-separated hashes so
    that the protocol objects match the paper-level HVC opening flow.
    """

    name = "toy-lagrange-kzg-hvc-v1"
    backend_id = name

    def commit(self, vector: Iterable[int], layout_hash: int | str) -> HVCCommitment:
        vec = tuple(int(v) for v in vector)
        value = hash_to_field(
            Domain.HVC_COMMIT,
            {
                "backend": self.name,
                "layout_hash": str(layout_hash),
                "vector": vec,
            },
        )
        return HVCCommitment(
            backend=self.name,
            layout_hash=layout_hash,
            vector_length=len(vec),
            value=value,
        )

    def open(self, vector: Iterable[int], layout_hash: int | str, coord: int) -> HVCOpening:
        vec = tuple(int(v) for v in vector)
        if coord < 0 or coord >= len(vec):
            raise IndexError(f"HVC coordinate {coord} outside vector length {len(vec)}")
        value = int(vec[coord])
        proof = hash_to_field(
            Domain.HVC_OPEN,
            {
                "backend": self.name,
                "layout_hash": str(layout_hash),
                "coord": int(coord),
                "value": value,
                "vector": vec,
            },
        )
        return HVCOpening(
            backend=self.name,
            layout_hash=layout_hash,
            coord=int(coord),
            value=value,
            proof=proof,
        )

    def verify(self, commitment: HVCCommitment, opening: HVCOpening) -> bool:
        if commitment.backend != self.name or opening.backend != self.name:
            return False
        if commitment.layout_hash != opening.layout_hash:
            return False
        if opening.coord < 0 or opening.coord >= commitment.vector_length:
            return False
        return opening.proof not in (None, "", 0)

    def delta(self, old_commitment: HVCCommitment, new_commitment: HVCCommitment) -> int:
        if old_commitment.backend != new_commitment.backend:
            raise ValueError("HVC backend mismatch")
        if old_commitment.layout_hash != new_commitment.layout_hash:
            raise ValueError("HVC layout mismatch")
        return (int(new_commitment.value) - int(old_commitment.value)) % MOD

    def setup_hash(self) -> int:
        return hash_to_field("SMFresh-HVCBackend", {"backend": self.name})


class CkzgHVCAdapter:
    """Boundary for a real KZG-HVC backend.

    A production implementation should map the fixed HVC vector to a polynomial
    over the BLS12-381 scalar field and use ckzg evaluation openings for
    coordinates.  This adapter intentionally raises until the concrete mapping
    and trusted setup are supplied.
    """

    name = "ckzg-hvc-bls12-381-v1"
    backend_id = name

    def __init__(self, trusted_setup_path: str | None = None):
        self.trusted_setup_path = trusted_setup_path
        try:
            import ckzg  # noqa: F401
        except Exception as exc:
            raise RuntimeError("ckzg is not available; use ToyLagrangeHVCBackend for prototype runs") from exc

    def commit(self, vector: Iterable[int], layout_hash: int | str) -> HVCCommitment:
        raise NotImplementedError("ckzg HVC adapter requires vector-to-polynomial mapping")

    def open(self, vector: Iterable[int], layout_hash: int | str, coord: int) -> HVCOpening:
        raise NotImplementedError("ckzg HVC adapter requires coordinate evaluation opening")

    def verify(self, commitment: HVCCommitment, opening: HVCOpening) -> bool:
        raise NotImplementedError("ckzg HVC adapter requires opening verification")

    def delta(self, old_commitment: HVCCommitment, new_commitment: HVCCommitment) -> int:
        raise NotImplementedError("ckzg HVC adapter requires group subtraction serialization")

    def setup_hash(self) -> int:
        return hash_to_field(
            "SMFresh-HVCBackend",
            {"backend": self.name, "trusted_setup_path": self.trusted_setup_path},
        )


def default_hvc_backend() -> HVCBackend:
    return ToyLagrangeHVCBackend()
