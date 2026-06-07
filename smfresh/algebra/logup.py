"""LogUp set digest helpers."""

from __future__ import annotations

from .field import MOD, enc_id, inv
from .poly import Poly


def _balanced_product(polys: list[Poly]) -> Poly:
    """Multiply factors with a balanced product tree.

    The factors are still multiplied with the prototype's exact field arithmetic,
    but balancing avoids the worst sequential-growth pattern when constructing a
    large characteristic polynomial.  This changes only implementation cost, not
    the polynomial being committed.
    """

    if not polys:
        return Poly.one()
    cur = polys
    while len(cur) > 1:
        nxt: list[Poly] = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(cur[i] * cur[i + 1])
            else:
                nxt.append(cur[i])
        cur = nxt
    return cur[0]


def characteristic(vals: set[int] | list[int] | tuple[int, ...]) -> Poly:
    """Return chi_S(X)=prod_{x in S}(X-enc(x))."""

    return _balanced_product([Poly.x_minus(enc_id(x)) for x in sorted(vals)])


def logup_digest(vals: set[int] | list[int] | tuple[int, ...], rho: int) -> int:
    acc = 0
    for x in vals:
        den = (rho - enc_id(x)) % MOD
        acc = (acc + inv(den)) % MOD
    return acc


def logup_vector(vals: set[int] | list[int] | tuple[int, ...], rhos: tuple[int, ...]) -> tuple[int, ...]:
    return tuple(logup_digest(vals, rho) for rho in rhos)


def log_derivative_at(poly: Poly, rho: int) -> int:
    den = poly.eval(rho)
    if den == 0:
        raise ZeroDivisionError("LogUp point is a root of the polynomial")
    return poly.derivative().eval(rho) * inv(den) % MOD


def log_derivative_vector(poly: Poly, rhos: tuple[int, ...]) -> tuple[int, ...]:
    return tuple(log_derivative_at(poly, rho) for rho in rhos)
