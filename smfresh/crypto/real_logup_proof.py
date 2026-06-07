"""Real ckzg-backed LogUp polynomial proof materialization.

This module materializes the polynomial-commitment part of the LogUp exact
child-set proof with the deployed ckzg polynomial backend:

- commit chi_T(X)
- commit chi'_T(X)
- open chi_T(rho_j)
- open chi'_T(rho_j)
- commit Bezout witnesses

It does not alter the CPCT verifier.  It gives the paper-level exact proof a
real KZG representation that can be attached to VO objects or benchmarked.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable

from smfresh.crypto.bls12_fr import BLS12_381_FR_MODULUS as P
from smfresh.crypto.ckzg_poly import CkzgEvalPolynomialBackend, derivative_coeffs
from smfresh.crypto.lagrange_kzg_mapping import eval_poly, inv, poly_mul


def neg(x: int) -> int:
    return (-int(x)) % P


def characteristic_coeffs(values: Iterable[int]) -> list[int]:
    coeffs = [1]
    for v in values:
        coeffs = poly_mul(coeffs, [neg(int(v)), 1])
    return coeffs


@dataclass(frozen=True)
class RealPolyOpeningJSON:
    point: int
    value: int
    proof_hex: str
    commitment_hex: str
    kind: str

    def to_json(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class RealRemainderKZGVO:
    bucket_key: str
    remainder_values: tuple[int, ...]
    chi_commitment_hex: str
    derivative_commitment_hex: str
    eval_openings: tuple[RealPolyOpeningJSON, ...]
    derivative_openings: tuple[RealPolyOpeningJSON, ...]
    degree_bound: int
    backend: str

    def to_json(self) -> dict:
        d = asdict(self)
        d["eval_openings"] = [x.to_json() for x in self.eval_openings]
        d["derivative_openings"] = [x.to_json() for x in self.derivative_openings]
        return d


@dataclass(frozen=True)
class RealBezoutKZGVO:
    witness_commitment_hex: tuple[str, ...]
    witness_coeffs: tuple[tuple[int, ...], ...]
    backend: str

    def to_json(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class RealLogUpExactKZGVO:
    remainders: tuple[RealRemainderKZGVO, ...]
    bezout: RealBezoutKZGVO
    rho_points: tuple[int, ...]
    backend: str

    def to_json(self) -> dict:
        return {
            "backend": self.backend,
            "rho_points": list(self.rho_points),
            "remainders": [r.to_json() for r in self.remainders],
            "bezout": self.bezout.to_json(),
        }


def _opening_json(opening) -> RealPolyOpeningJSON:
    return RealPolyOpeningJSON(
        point=int(opening.point),
        value=int(opening.value),
        proof_hex=str(opening.proof_hex),
        commitment_hex=str(opening.commitment_hex),
        kind=str(opening.kind),
    )


def materialize_remainder(
    backend: CkzgEvalPolynomialBackend,
    bucket_key: str,
    remainder_values: Iterable[int],
    rho_points: Iterable[int],
    degree_bound: int | None = None,
) -> RealRemainderKZGVO:
    vals = tuple(int(v) for v in remainder_values)
    coeffs = characteristic_coeffs(vals)
    d_coeffs = derivative_coeffs(coeffs)
    if degree_bound is None:
        degree_bound = max(0, len(coeffs) - 1)

    chi_c = backend.commit(coeffs, degree_bound=degree_bound)
    d_c = backend.commit(d_coeffs, degree_bound=max(0, len(d_coeffs) - 1))

    eval_ops = []
    der_ops = []
    for rho in rho_points:
        eval_ops.append(_opening_json(backend.open_eval(coeffs, chi_c, int(rho))))
        der_ops.append(_opening_json(backend.open_eval(d_coeffs, d_c, int(rho))))

    return RealRemainderKZGVO(
        bucket_key=str(bucket_key),
        remainder_values=vals,
        chi_commitment_hex=chi_c.commitment_hex,
        derivative_commitment_hex=d_c.commitment_hex,
        eval_openings=tuple(eval_ops),
        derivative_openings=tuple(der_ops),
        degree_bound=int(degree_bound),
        backend=backend.name,
    )


def materialize_demo_bezout_for_two_singletons(
    backend: CkzgEvalPolynomialBackend,
    a: int,
    b: int,
) -> RealBezoutKZGVO:
    """Bezout witnesses for chi_a=(X-a), chi_b=(X-b).

    W1=(b-a)^-1, W2=-(b-a)^-1 satisfies
      W1*(X-a)+W2*(X-b)=1.
    """

    den_inv = inv((int(b) - int(a)) % P)
    w1 = [den_inv]
    w2 = [(-den_inv) % P]
    c1 = backend.commit(w1, degree_bound=0)
    c2 = backend.commit(w2, degree_bound=0)
    return RealBezoutKZGVO(
        witness_commitment_hex=(c1.commitment_hex, c2.commitment_hex),
        witness_coeffs=(tuple(w1), tuple(w2)),
        backend=backend.name,
    )


def materialize_demo_logup_exact_vo(
    backend: CkzgEvalPolynomialBackend,
    rho_points: Iterable[int] = (5, 7),
) -> RealLogUpExactKZGVO:
    """Small exact-proof crypto materialization for two remainders {1} and {4}."""

    rho = tuple(int(x) for x in rho_points)
    r1 = materialize_remainder(backend, "B1\\I", (1,), rho)
    r2 = materialize_remainder(backend, "B2\\I", (4,), rho)
    bezout = materialize_demo_bezout_for_two_singletons(backend, 1, 4)

    # Internal sanity: W1*(X-1)+W2*(X-4)=1 at each rho.
    w1 = bezout.witness_coeffs[0][0]
    w2 = bezout.witness_coeffs[1][0]
    for x in rho:
        lhs = (w1 * ((x - 1) % P) + w2 * ((x - 4) % P)) % P
        assert lhs == 1

    return RealLogUpExactKZGVO(
        remainders=(r1, r2),
        bezout=bezout,
        rho_points=rho,
        backend=backend.name,
    )
