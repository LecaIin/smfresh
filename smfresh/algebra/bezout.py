"""Bezout witnesses for empty common intersection of remainder sets."""

from __future__ import annotations

from .field import inv
from .poly import Poly, egcd


def bezout_witness(polys: list[Poly]) -> list[Poly]:
    """Return W_i such that sum_i W_i * polys[i] = 1.

    Raises ValueError if the polynomials have a non-constant common divisor.
    In SMFresh this is exactly the no-common-remainder check.
    """

    if not polys:
        raise ValueError("at least one polynomial is required")
    g = polys[0]
    coeffs = [Poly.one()]
    for p in polys[1:]:
        d, a, b = egcd(g, p)
        coeffs = [a * c for c in coeffs] + [b]
        g = d
    if g.deg() != 0:
        raise ValueError("remainders have a nontrivial common root")
    scale = inv(g.c[0])
    return [w.scale(scale) for w in coeffs]


def verify_bezout(polys: list[Poly], witnesses: list[Poly]) -> bool:
    if len(polys) != len(witnesses) or not polys:
        return False
    acc = Poly.zero()
    for p, w in zip(polys, witnesses):
        acc = acc + w * p
    return acc == Poly.one()
