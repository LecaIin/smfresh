"""KZG mapping helpers for SMFresh HVC vectors.

Two facts are important:

1. The generic paper view is Lagrange-form HVC:
       f(omega_s) = digest_vector[s].
   For a generic KZG backend we can interpolate these values into monomial
   coefficients.

2. Ethereum c-kzg-4844 blobs are native evaluation-form blobs.  Their domain is
   a 4096-point roots-of-unity domain.  The exact order can be wrapper/spec
   dependent, so the ckzg adapter discovers the right point for a coordinate
   instead of assuming one fixed ordering.
"""

from __future__ import annotations

from functools import lru_cache

from smfresh.crypto.bls12_fr import (
    BLS12_381_FR_MODULUS as P,
    FIELD_ELEMENTS_PER_BLOB,
    int_to_bytes32,
)


def add(a: int, b: int) -> int:
    return (int(a) + int(b)) % P


def sub(a: int, b: int) -> int:
    return (int(a) - int(b)) % P


def mul(a: int, b: int) -> int:
    return (int(a) * int(b)) % P


def inv(a: int) -> int:
    a = int(a) % P
    if a == 0:
        raise ZeroDivisionError("zero has no inverse in Fr")
    return pow(a, P - 2, P)


def default_domain(n: int) -> tuple[int, ...]:
    if n < 0:
        raise ValueError("negative domain size")
    if n > FIELD_ELEMENTS_PER_BLOB:
        raise ValueError(f"KZG blob supports at most {FIELD_ELEMENTS_PER_BLOB} field elements")
    return tuple(range(1, n + 1))


def primitive_root_of_unity(order: int = FIELD_ELEMENTS_PER_BLOB) -> int:
    """Derive a primitive order-th root of unity in BLS12-381 Fr.

    Avoid hard-coding root constants; several earlier bugs were caused by bad
    constants or off-by-one modulus values.
    """

    if (P - 1) % order != 0:
        raise ValueError("order does not divide Fr multiplicative-group order")

    exp = (P - 1) // order
    g = 2
    while True:
        root = pow(g, exp, P)
        if pow(root, order, P) == 1 and pow(root, order // 2, P) != 1:
            return root
        g += 1


def bit_reverse(x: int, bits: int = 12) -> int:
    y = 0
    for _ in range(bits):
        y = (y << 1) | (x & 1)
        x >>= 1
    return y


@lru_cache(maxsize=None)
def ckzg_root_domain(width: int = FIELD_ELEMENTS_PER_BLOB, order: str = "natural") -> tuple[int, ...]:
    if width != FIELD_ELEMENTS_PER_BLOB:
        raise ValueError("ckzg blob width must be 4096")

    omega = primitive_root_of_unity(width)
    if order in {"inverse", "inverse_bit_reversed"}:
        omega = inv(omega)

    vals = [pow(omega, i, P) for i in range(width)]
    if order in {"bit_reversed", "inverse_bit_reversed"}:
        vals = [vals[bit_reverse(i, 12)] for i in range(width)]

    if order not in {"natural", "bit_reversed", "inverse", "inverse_bit_reversed"}:
        raise ValueError(f"unknown ckzg domain order {order!r}")

    return tuple(vals)


def candidate_ckzg_points(coord: int, exhaustive: bool = False) -> tuple[int, ...]:
    coord = int(coord)
    candidates = []
    for order in ("natural", "bit_reversed", "inverse", "inverse_bit_reversed"):
        candidates.append(ckzg_root_domain(order=order)[coord])

    if exhaustive:
        # Last-resort diagnostic scan.  Expensive, but only used when the common
        # orderings do not match a local ckzg binding.
        for order in ("natural", "bit_reversed", "inverse", "inverse_bit_reversed"):
            candidates.extend(ckzg_root_domain(order=order))

    seen = set()
    out = []
    for x in candidates:
        if x not in seen:
            out.append(x)
            seen.add(x)
    return tuple(out)


def poly_add(a: list[int], b: list[int]) -> list[int]:
    n = max(len(a), len(b))
    out = [0] * n
    for i in range(n):
        out[i] = ((a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)) % P
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def poly_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            out[i + j] = (out[i + j] + (int(ai) % P) * (int(bj) % P)) % P
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def poly_scale(a: list[int], c: int) -> list[int]:
    return [(int(x) * int(c)) % P for x in a]


def eval_poly(coeffs: list[int] | tuple[int, ...], x: int) -> int:
    acc = 0
    pow_x = 1
    x = int(x) % P
    for c in coeffs:
        acc = (acc + (int(c) % P) * pow_x) % P
        pow_x = (pow_x * x) % P
    return acc


def interpolate_lagrange(xs: list[int] | tuple[int, ...], ys: list[int] | tuple[int, ...]) -> list[int]:
    if len(xs) != len(ys):
        raise ValueError("domain/value length mismatch")
    xs = tuple(int(x) % P for x in xs)
    ys = tuple(int(y) % P for y in ys)
    if len(set(xs)) != len(xs):
        raise ValueError("domain points must be distinct")

    result = [0]
    for i, xi in enumerate(xs):
        basis = [1]
        denom = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            basis = poly_mul(basis, [(-xj) % P, 1])
            denom = (denom * ((xi - xj) % P)) % P
        result = poly_add(result, poly_scale(basis, ys[i] * inv(denom) % P))
    return result


def vector_to_monomial_coeffs(
    values: list[int] | tuple[int, ...],
    domain: list[int] | tuple[int, ...] | None = None,
) -> list[int]:
    vals = [int(v) % P for v in values]
    if domain is None:
        domain = default_domain(len(vals))
    return interpolate_lagrange(tuple(int(x) % P for x in domain), vals)


def coeffs_to_blob(coeffs: list[int] | tuple[int, ...], width: int = FIELD_ELEMENTS_PER_BLOB) -> bytes:
    coeffs = [int(c) % P for c in coeffs]
    if len(coeffs) > width:
        raise ValueError(f"polynomial has {len(coeffs)} coefficients, exceeds blob width {width}")
    padded = coeffs + [0] * (width - len(coeffs))
    return b"".join(int_to_bytes32(c) for c in padded)


def values_to_ckzg_blob(values: list[int] | tuple[int, ...], width: int = FIELD_ELEMENTS_PER_BLOB) -> bytes:
    vals = [int(v) % P for v in values]
    if len(vals) > width:
        raise ValueError(f"vector length {len(vals)} exceeds blob width {width}")
    padded = vals + [0] * (width - len(vals))
    return b"".join(int_to_bytes32(v) for v in padded)
