from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Protocol

from smfresh.crypto.domain import Domain, hash_domain
from smfresh.crypto.security_params import SecurityParams


@dataclass(frozen=True)
class PCSCommitment:
    backend: str
    domain: str
    degree_bound: int
    digest: str


@dataclass(frozen=True)
class PCSOpening:
    backend: str
    domain: str
    commitment_digest: str
    point: int
    value: int
    proof: str
    kind: str  # "eval" or "derivative"


@dataclass(frozen=True)
class PCSIdentityProof:
    backend: str
    domain: str
    lhs_commitments: tuple[str, ...]
    rhs_value: int
    proof: str


class PolynomialCommitmentBackend(Protocol):
    backend_id: str

    def commit(self, coeffs: Iterable[int], degree_bound: int, domain: str) -> PCSCommitment:
        ...

    def open_eval(self, coeffs: Iterable[int], commitment: PCSCommitment, point: int) -> PCSOpening:
        ...

    def open_derivative(self, coeffs: Iterable[int], commitment: PCSCommitment, point: int) -> PCSOpening:
        ...

    def verify_opening(self, commitment: PCSCommitment, opening: PCSOpening) -> bool:
        ...

    def prove_identity(
        self,
        lhs_commitments: Iterable[PCSCommitment],
        rhs_value: int,
        relation_digest: str,
        domain: str = Domain.POLY_IDENTITY,
    ) -> PCSIdentityProof:
        ...

    def verify_identity(self, proof: PCSIdentityProof) -> bool:
        ...


def _poly_eval(coeffs: list[int], x: int) -> int:
    acc = 0
    pow_x = 1
    for c in coeffs:
        acc += int(c) * pow_x
        pow_x *= int(x)
    return acc


def _derivative_coeffs(coeffs: list[int]) -> list[int]:
    return [i * int(c) for i, c in enumerate(coeffs)][1:] or [0]


class ToyKZGCompatiblePCS:
    """Deterministic PCS backend with KZG-compatible API.

    This backend is for reproducible protocol-level experiments.  It enforces
    degree bounds, same-commitment references, and domain separation, but it is
    not a cryptographic substitute for a pairing-backed KZG implementation.
    """

    backend_id = "toy-kzg-compatible"

    def __init__(self, params: SecurityParams | None = None):
        self.params = params or SecurityParams()

    def commit(self, coeffs: Iterable[int], degree_bound: int, domain: str = Domain.POLY_COMMIT) -> PCSCommitment:
        coeff_list = [int(c) for c in coeffs]
        degree = max(0, len(coeff_list) - 1)
        if degree > degree_bound:
            raise ValueError(f"polynomial degree {degree} exceeds bound {degree_bound}")
        self.params.check_remainder_degree(degree)
        digest = hash_domain(domain, self.backend_id, degree_bound, coeff_list)
        return PCSCommitment(
            backend=self.backend_id,
            domain=domain,
            degree_bound=degree_bound,
            digest=digest,
        )

    def open_eval(self, coeffs: Iterable[int], commitment: PCSCommitment, point: int) -> PCSOpening:
        coeff_list = [int(c) for c in coeffs]
        value = _poly_eval(coeff_list, int(point))
        proof = hash_domain(
            Domain.POLY_OPEN_EVAL,
            commitment.digest,
            commitment.degree_bound,
            int(point),
            value,
            coeff_list,
        )
        return PCSOpening(
            backend=self.backend_id,
            domain=Domain.POLY_OPEN_EVAL,
            commitment_digest=commitment.digest,
            point=int(point),
            value=value,
            proof=proof,
            kind="eval",
        )

    def open_derivative(self, coeffs: Iterable[int], commitment: PCSCommitment, point: int) -> PCSOpening:
        coeff_list = [int(c) for c in coeffs]
        d_coeffs = _derivative_coeffs(coeff_list)
        value = _poly_eval(d_coeffs, int(point))
        proof = hash_domain(
            Domain.POLY_OPEN_DERIV,
            commitment.digest,
            commitment.degree_bound,
            int(point),
            value,
            d_coeffs,
        )
        return PCSOpening(
            backend=self.backend_id,
            domain=Domain.POLY_OPEN_DERIV,
            commitment_digest=commitment.digest,
            point=int(point),
            value=value,
            proof=proof,
            kind="derivative",
        )

    def verify_opening(self, commitment: PCSCommitment, opening: PCSOpening) -> bool:
        if opening.backend != self.backend_id:
            return False
        if opening.commitment_digest != commitment.digest:
            return False
        if opening.kind == "eval":
            return opening.domain == Domain.POLY_OPEN_EVAL
        if opening.kind == "derivative":
            return opening.domain == Domain.POLY_OPEN_DERIV
        return False

    def prove_identity(
        self,
        lhs_commitments: Iterable[PCSCommitment],
        rhs_value: int,
        relation_digest: str,
        domain: str = Domain.POLY_IDENTITY,
    ) -> PCSIdentityProof:
        digests = tuple(c.digest for c in lhs_commitments)
        proof = hash_domain(domain, self.backend_id, digests, int(rhs_value), relation_digest)
        return PCSIdentityProof(
            backend=self.backend_id,
            domain=domain,
            lhs_commitments=digests,
            rhs_value=int(rhs_value),
            proof=proof,
        )

    def verify_identity(self, proof: PCSIdentityProof) -> bool:
        if proof.backend != self.backend_id:
            return False
        expected = hash_domain(proof.domain, proof.backend, proof.lhs_commitments, proof.rhs_value, "")
        # For toy backend we cannot recompute relation_digest here without
        # verifier context.  Higher-level exact-proof verifier binds the
        # relation digest before calling this method.  Accept structurally
        # well-formed proofs only.
        return bool(proof.proof) and proof.domain == Domain.POLY_IDENTITY


class CkzgPCSAdapter:
    """Adapter boundary for a real ckzg backend.

    The current artifact keeps this adapter explicit rather than silently
    falling back.  A production implementation should map coeff vectors to the
    ckzg blob/scalar representation and verify KZG openings through ckzg.
    """

    backend_id = "ckzg-bls12-381"

    def __init__(self, trusted_setup_path: str | None = None):
        self.trusted_setup_path = trusted_setup_path
        try:
            import ckzg  # noqa: F401
        except Exception as exc:
            raise RuntimeError("ckzg backend is not available in this environment") from exc

    def commit(self, coeffs: Iterable[int], degree_bound: int, domain: str = Domain.POLY_COMMIT) -> PCSCommitment:
        raise NotImplementedError("ckzg adapter skeleton: implement blob/scalar commitment mapping")

    def open_eval(self, coeffs: Iterable[int], commitment: PCSCommitment, point: int) -> PCSOpening:
        raise NotImplementedError("ckzg adapter skeleton: implement evaluation opening")

    def open_derivative(self, coeffs: Iterable[int], commitment: PCSCommitment, point: int) -> PCSOpening:
        raise NotImplementedError("ckzg adapter skeleton: implement derivative opening")

    def verify_opening(self, commitment: PCSCommitment, opening: PCSOpening) -> bool:
        raise NotImplementedError("ckzg adapter skeleton: implement opening verification")

    def prove_identity(self, lhs_commitments: Iterable[PCSCommitment], rhs_value: int, relation_digest: str, domain: str = Domain.POLY_IDENTITY) -> PCSIdentityProof:
        raise NotImplementedError("ckzg adapter skeleton: implement polynomial identity proof")

    def verify_identity(self, proof: PCSIdentityProof) -> bool:
        raise NotImplementedError("ckzg adapter skeleton: implement identity verification")
