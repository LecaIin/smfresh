"""ckzg-backed polynomial commitment adapter for SMFresh LogUp witnesses.

The backend converts monomial coefficients into evaluations over the actual
ckzg-native domain discovered from the local binding, then commits to that
evaluation blob.  Arbitrary-point openings are verified through ckzg.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from smfresh.crypto.bls12_fr import FIELD_ELEMENTS_PER_BLOB, BLS12_381_FR_MODULUS as P
from smfresh.crypto.ckzg_bindings import (
    blob_to_kzg_commitment,
    compute_kzg_proof,
    load_trusted_setup_file,
    verify_kzg_proof,
)
from smfresh.crypto.ckzg_domain import CkzgDomainMapper
from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.lagrange_kzg_mapping import eval_poly, values_to_ckzg_blob


@dataclass(frozen=True)
class CkzgPolyCommitment:
    backend: str
    degree_bound: int
    commitment_hex: str
    domain_hash: int


@dataclass(frozen=True)
class CkzgPolyOpening:
    backend: str
    commitment_hex: str
    point: int
    value: int
    proof_hex: str
    kind: str


def derivative_coeffs(coeffs: Iterable[int]) -> list[int]:
    cs = [int(c) % P for c in coeffs]
    if len(cs) <= 1:
        return [0]
    return [(i * cs[i]) % P for i in range(1, len(cs))]


class CkzgEvalPolynomialBackend:
    name = "ckzg-eval-poly-v1"
    backend_id = name

    def __init__(self, trusted_setup_path: str | Path, precompute: int = 0):
        self.trusted_setup_path = Path(trusted_setup_path)
        self.setup = load_trusted_setup_file(self.trusted_setup_path, precompute=precompute)
        self.domain = CkzgDomainMapper(self.setup)
        self.domain_hash = hash_to_field(
            "SMFresh-CkzgNativeDomain",
            {"width": FIELD_ELEMENTS_PER_BLOB, "formula": str(self.domain.detect_formula())},
        )

    def _coeffs(self, coeffs: Iterable[int]) -> list[int]:
        cs = [int(c) % P for c in coeffs]
        if not cs:
            return [0]
        while len(cs) > 1 and cs[-1] == 0:
            cs.pop()
        if len(cs) > FIELD_ELEMENTS_PER_BLOB:
            raise ValueError("polynomial degree exceeds single ckzg blob capacity")
        return cs

    def _blob_from_coeffs(self, coeffs: Iterable[int]) -> bytes:
        cs = self._coeffs(coeffs)
        values = [eval_poly(cs, x) for x in self.domain.all_points]
        return values_to_ckzg_blob(values)

    def commit(self, coeffs: Iterable[int], degree_bound: int) -> CkzgPolyCommitment:
        cs = self._coeffs(coeffs)
        if len(cs) - 1 > int(degree_bound):
            raise ValueError("polynomial degree exceeds public degree bound")
        blob = self._blob_from_coeffs(cs)
        commitment = blob_to_kzg_commitment(blob, self.setup)
        return CkzgPolyCommitment(
            backend=self.name,
            degree_bound=int(degree_bound),
            commitment_hex=commitment.hex(),
            domain_hash=self.domain_hash,
        )

    def open_eval(self, coeffs: Iterable[int], commitment: CkzgPolyCommitment, point: int) -> CkzgPolyOpening:
        cs = self._coeffs(coeffs)
        value = eval_poly(cs, int(point))
        blob = self._blob_from_coeffs(cs)
        proof, y = compute_kzg_proof(blob, int(point), self.setup)
        if y is not None and int(y) != int(value):
            raise ValueError("ckzg returned evaluation does not match local polynomial evaluation")
        opening = CkzgPolyOpening(
            backend=self.name,
            commitment_hex=commitment.commitment_hex,
            point=int(point),
            value=int(value),
            proof_hex=proof.hex(),
            kind="eval",
        )
        if not self.verify_opening(commitment, opening):
            raise ValueError("ckzg polynomial opening failed verification")
        return opening

    def open_derivative(self, coeffs: Iterable[int], derivative_commitment: CkzgPolyCommitment, point: int) -> CkzgPolyOpening:
        return self.open_eval(derivative_coeffs(coeffs), derivative_commitment, point)

    def verify_opening(self, commitment: CkzgPolyCommitment, opening: CkzgPolyOpening) -> bool:
        if commitment.backend != self.name or opening.backend != self.name:
            return False
        if commitment.commitment_hex != opening.commitment_hex:
            return False
        return verify_kzg_proof(
            bytes.fromhex(commitment.commitment_hex),
            int(opening.point),
            int(opening.value),
            bytes.fromhex(opening.proof_hex),
            self.setup,
        )

    def setup_hash(self) -> int:
        return hash_to_field(
            "SMFresh-CkzgEvalPolynomialBackend",
            {"backend": self.name, "trusted_setup_path": str(self.trusted_setup_path), "domain_hash": self.domain_hash},
        )
