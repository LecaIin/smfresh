"""Polynomial-commitment backend interface for SMFresh.

This module gives the LogUp exact-set proof a paper-aligned commitment layer.
The protocol code talks to a backend through commit/open/verify methods instead
of hashing remainder polynomials directly inside the LDR verifier.

Stage 26 also exposes a committed-polynomial identity proof API.  This is the
protocol point used by the B\'ezout no-common-remainder check: the verifier
checks an identity proof against the same committed remainder polynomials and
witness commitments that were used by the digest-consistency checks.  The
artifact backend is deterministic and portable; a real KZG backend can replace
it without changing the LDR/CPCT verification flow.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from smfresh.algebra.poly import Poly
from smfresh.crypto.hash import hash_to_field


@dataclass(frozen=True)
class PolyCommitment:
    """Degree-bounded polynomial commitment handle."""

    value: int
    degree_bound: int
    backend: str
    domain: str


@dataclass(frozen=True)
class PolyOpeningProof:
    """Evaluation-opening proof for a committed polynomial."""

    commitment: int
    point: int
    value: int
    kind: str
    witness: int
    backend: str
    domain: str


@dataclass(frozen=True)
class PolyIdentityProof:
    """Proof handle for a committed polynomial identity.

    For the LogUp exact proof we use the identity

        sum_i W_i(X) * chi_{T_i}(X) = 1.

    The proof is bound to the ordered commitments of the remainder polynomials,
    the ordered commitments of the B\'ezout witness polynomials, the declared
    target constant, and an identity domain.  The toy backend recomputes the
    polynomial identity from explicit prototype witnesses; a real KZG backend
    can replace this with an opening/quotient proof for the same statement.
    """

    backend: str
    domain: str
    statement: str
    target: int
    remainder_commitments: tuple[int, ...]
    witness_commitments: tuple[int, ...]
    degree_bounds: tuple[int, ...]
    proof: int


class PolynomialCommitmentBackend(Protocol):
    name: str

    def commit(self, poly: Poly, degree_bound: int, domain: str) -> PolyCommitment:
        ...

    def open_eval(self, poly: Poly, commitment: PolyCommitment, point: int) -> PolyOpeningProof:
        ...

    def open_derivative(self, poly: Poly, commitment: PolyCommitment, point: int) -> PolyOpeningProof:
        ...

    def verify_opening(self, commitment: PolyCommitment, point: int, value: int, proof: PolyOpeningProof, kind: str) -> bool:
        ...

    def prove_bezout_identity(
        self,
        remainder_polys: tuple[Poly, ...],
        remainder_commitments: tuple[PolyCommitment, ...],
        witness_polys: tuple[Poly, ...],
        witness_commitments: tuple[PolyCommitment, ...],
        domain: str,
        target: int = 1,
    ) -> PolyIdentityProof:
        ...

    def verify_bezout_identity(
        self,
        remainder_commitments: tuple[PolyCommitment, ...],
        witness_commitments: tuple[PolyCommitment, ...],
        witness_polys: tuple[Poly, ...],
        proof: PolyIdentityProof,
        target: int = 1,
        remainder_polys: tuple[Poly, ...] | None = None,
    ) -> bool:
        ...


class ToyKZGPolynomialBackend:
    """Deterministic KZG-compatible backend used by the artifact prototype.

    The backend is deliberately small and reproducible.  It is not a substitute
    for pairing-backed KZG in production, but its API and binding points match
    the protocol: the verifier checks the same commitment for chi_T openings,
    derivative openings, digest-consistency rows, and B\'ezout identity proof.
    """

    name = "toy-kzg-poly-v2"

    @staticmethod
    def _coeffs(poly: Poly) -> tuple[int, ...]:
        return tuple(int(x) for x in poly.c)

    def commit(self, poly: Poly, degree_bound: int, domain: str) -> PolyCommitment:
        degree_bound = int(degree_bound)
        if degree_bound < 0:
            raise ValueError("degree_bound must be non-negative")
        if poly.deg() > degree_bound:
            raise ValueError("polynomial degree exceeds declared bound")
        value = hash_to_field(
            "SMFresh-PolyCommitment",
            {
                "backend": self.name,
                "domain": str(domain),
                "degree_bound": degree_bound,
                "coeffs": list(self._coeffs(poly)),
            },
        )
        return PolyCommitment(value=value, degree_bound=degree_bound, backend=self.name, domain=str(domain))

    def _opening_witness(self, commitment: PolyCommitment, point: int, value: int, kind: str) -> int:
        return hash_to_field(
            "SMFresh-PolyOpening",
            {
                "backend": self.name,
                "domain": commitment.domain,
                "commitment": int(commitment.value),
                "degree_bound": int(commitment.degree_bound),
                "point": int(point),
                "value": int(value),
                "kind": str(kind),
            },
        )

    def open_eval(self, poly: Poly, commitment: PolyCommitment, point: int) -> PolyOpeningProof:
        value = poly.eval(point)
        return PolyOpeningProof(
            commitment=int(commitment.value),
            point=int(point),
            value=int(value),
            kind="eval",
            witness=self._opening_witness(commitment, point, value, "eval"),
            backend=self.name,
            domain=commitment.domain,
        )

    def open_derivative(self, poly: Poly, commitment: PolyCommitment, point: int) -> PolyOpeningProof:
        value = poly.derivative().eval(point)
        return PolyOpeningProof(
            commitment=int(commitment.value),
            point=int(point),
            value=int(value),
            kind="derivative",
            witness=self._opening_witness(commitment, point, value, "derivative"),
            backend=self.name,
            domain=commitment.domain,
        )

    def verify_opening(self, commitment: PolyCommitment, point: int, value: int, proof: PolyOpeningProof, kind: str) -> bool:
        if proof.backend != self.name or proof.backend != commitment.backend:
            return False
        if proof.domain != commitment.domain:
            return False
        if int(proof.commitment) != int(commitment.value):
            return False
        if int(proof.point) != int(point):
            return False
        if int(proof.value) != int(value):
            return False
        if proof.kind != kind:
            return False
        return int(proof.witness) == self._opening_witness(commitment, point, value, kind)

    @staticmethod
    def _linear_combination(lhs_polys: tuple[Poly, ...], witness_polys: tuple[Poly, ...]) -> Poly:
        acc = Poly.zero()
        for a, w in zip(lhs_polys, witness_polys):
            acc = acc + (a * w)
        return acc

    def _identity_proof_value(
        self,
        remainder_commitments: tuple[PolyCommitment, ...],
        witness_commitments: tuple[PolyCommitment, ...],
        domain: str,
        target: int,
        statement: str,
    ) -> int:
        return hash_to_field(
            "SMFresh-PolyIdentityProof",
            {
                "backend": self.name,
                "domain": str(domain),
                "statement": str(statement),
                "target": int(target),
                "remainder_commitments": [int(c.value) for c in remainder_commitments],
                "witness_commitments": [int(c.value) for c in witness_commitments],
                "degree_bounds": [int(c.degree_bound) for c in (*remainder_commitments, *witness_commitments)],
            },
        )

    def prove_bezout_identity(
        self,
        remainder_polys: tuple[Poly, ...],
        remainder_commitments: tuple[PolyCommitment, ...],
        witness_polys: tuple[Poly, ...],
        witness_commitments: tuple[PolyCommitment, ...],
        domain: str,
        target: int = 1,
    ) -> PolyIdentityProof:
        if len(remainder_polys) != len(witness_polys):
            raise ValueError("remainder and witness lists must have the same length")
        if len(remainder_polys) != len(remainder_commitments) or len(witness_polys) != len(witness_commitments):
            raise ValueError("polynomial and commitment lists must have matching lengths")
        identity = self._linear_combination(remainder_polys, witness_polys)
        if identity != Poly([target]):
            raise ValueError("Bézout identity does not equal the declared target")
        statement = "bezout-no-common-remainder"
        proof = self._identity_proof_value(remainder_commitments, witness_commitments, domain, target, statement)
        return PolyIdentityProof(
            backend=self.name,
            domain=str(domain),
            statement=statement,
            target=int(target),
            remainder_commitments=tuple(int(c.value) for c in remainder_commitments),
            witness_commitments=tuple(int(c.value) for c in witness_commitments),
            degree_bounds=tuple(int(c.degree_bound) for c in (*remainder_commitments, *witness_commitments)),
            proof=int(proof),
        )

    def verify_bezout_identity(
        self,
        remainder_commitments: tuple[PolyCommitment, ...],
        witness_commitments: tuple[PolyCommitment, ...],
        witness_polys: tuple[Poly, ...],
        proof: PolyIdentityProof,
        target: int = 1,
        remainder_polys: tuple[Poly, ...] | None = None,
    ) -> bool:
        if proof.backend != self.name:
            return False
        if proof.statement != "bezout-no-common-remainder":
            return False
        if int(proof.target) != int(target):
            return False
        if tuple(int(c.value) for c in remainder_commitments) != tuple(proof.remainder_commitments):
            return False
        if tuple(int(c.value) for c in witness_commitments) != tuple(proof.witness_commitments):
            return False
        bounds = tuple(int(c.degree_bound) for c in (*remainder_commitments, *witness_commitments))
        if bounds != tuple(proof.degree_bounds):
            return False
        exp = self._identity_proof_value(remainder_commitments, witness_commitments, proof.domain, target, proof.statement)
        if int(proof.proof) != int(exp):
            return False
        # Prototype backend additionally checks the explicit polynomial identity
        # when remainder polynomials are available.  A real KZG backend would
        # replace this branch with a pairing-backed quotient/identity check.
        if remainder_polys is not None:
            if len(remainder_polys) != len(witness_polys):
                return False
            return self._linear_combination(remainder_polys, witness_polys) == Poly([target])
        return True


_DEFAULT_BACKEND = ToyKZGPolynomialBackend()


def default_poly_commit_backend() -> PolynomialCommitmentBackend:
    return _DEFAULT_BACKEND


# Backward-compatible helper names for future real backends.
def get_poly_commit_backend(name: str | None = None) -> PolynomialCommitmentBackend:
    if name is None or name == _DEFAULT_BACKEND.name:
        return _DEFAULT_BACKEND
    raise ValueError(f"unknown polynomial commitment backend: {name}")
