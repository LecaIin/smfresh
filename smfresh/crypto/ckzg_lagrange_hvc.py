"""Real ckzg-backed HVC adapter using the detected ckzg-native domain."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from smfresh.crypto.bls12_fr import FIELD_ELEMENTS_PER_BLOB
from smfresh.crypto.ckzg_bindings import (
    blob_to_kzg_commitment,
    compute_kzg_proof,
    load_trusted_setup_file,
    verify_kzg_proof,
)
from smfresh.crypto.ckzg_domain import CkzgDomainMapper
from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.lagrange_kzg_mapping import values_to_ckzg_blob


@dataclass(frozen=True)
class CkzgLagrangeHVCCommitment:
    backend: str
    layout_hash: str
    vector_length: int
    commitment_hex: str


@dataclass(frozen=True)
class CkzgLagrangeHVCOpening:
    backend: str
    layout_hash: str
    coord: int
    point: int
    value: int
    proof_hex: str


class CkzgLagrangeHVCBackend:
    name = "ckzg-native-lagrange-hvc-v1"
    backend_id = name

    def __init__(self, trusted_setup_path: str | Path, precompute: int = 0):
        self.trusted_setup_path = Path(trusted_setup_path)
        self.setup = load_trusted_setup_file(self.trusted_setup_path, precompute=precompute)
        self.domain = CkzgDomainMapper(self.setup)

    def _prepare(self, vector: list[int] | tuple[int, ...]):
        if len(vector) > FIELD_ELEMENTS_PER_BLOB:
            raise ValueError("single-blob ckzg backend requires vector length <= 4096")
        return values_to_ckzg_blob(tuple(int(v) for v in vector))

    def commit(self, vector: list[int] | tuple[int, ...], layout_hash: int | str) -> CkzgLagrangeHVCCommitment:
        blob = self._prepare(vector)
        commitment = blob_to_kzg_commitment(blob, self.setup)
        return CkzgLagrangeHVCCommitment(
            backend=self.name,
            layout_hash=str(layout_hash),
            vector_length=len(vector),
            commitment_hex=commitment.hex(),
        )

    def open(self, vector: list[int] | tuple[int, ...], layout_hash: int | str, coord: int) -> CkzgLagrangeHVCOpening:
        if coord < 0 or coord >= len(vector):
            raise IndexError("coordinate outside HVC vector")

        blob = self._prepare(vector)
        expected = int(vector[coord])
        point = self.domain.point_for_coord(coord)
        proof, y = compute_kzg_proof(blob, point, self.setup)
        if y is None or int(y) != expected:
            raise ValueError("ckzg coordinate opening did not return the requested vector value")

        opening = CkzgLagrangeHVCOpening(
            backend=self.name,
            layout_hash=str(layout_hash),
            coord=int(coord),
            point=int(point),
            value=expected,
            proof_hex=proof.hex(),
        )
        if not self.verify(self.commit(vector, layout_hash), opening):
            raise ValueError("ckzg coordinate opening failed verification")
        return opening

    def verify(self, commitment: CkzgLagrangeHVCCommitment, opening: CkzgLagrangeHVCOpening) -> bool:
        if commitment.backend != self.name or opening.backend != self.name:
            return False
        if commitment.layout_hash != opening.layout_hash:
            return False
        if opening.coord < 0 or opening.coord >= commitment.vector_length:
            return False
        return verify_kzg_proof(
            bytes.fromhex(commitment.commitment_hex),
            opening.point,
            opening.value,
            bytes.fromhex(opening.proof_hex),
            self.setup,
        )

    def setup_hash(self) -> int:
        return hash_to_field(
            "SMFresh-CkzgNativeLagrangeHVCBackend",
            {"backend": self.name, "trusted_setup_path": str(self.trusted_setup_path)},
        )
