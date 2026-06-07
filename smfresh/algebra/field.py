"""Finite-field utilities for LogUp and polynomial checks.

The implementation uses the BLS12-381 scalar field, matching the intended KZG
backend. All protocol-level set digests, characteristic polynomials, remainder
polynomials, and Bezout witnesses are evaluated in this field.
"""

from __future__ import annotations

import hashlib

# BLS12-381 scalar field modulus.
MOD = 52435875175126190479447740508185965837690552500527637822603658699938581184513


def f(x: int) -> int:
    return int(x) % MOD


def add(a: int, b: int) -> int:
    return (int(a) + int(b)) % MOD


def sub(a: int, b: int) -> int:
    return (int(a) - int(b)) % MOD


def mul(a: int, b: int) -> int:
    return (int(a) * int(b)) % MOD


def neg(a: int) -> int:
    return (-int(a)) % MOD


def inv(a: int) -> int:
    a = int(a) % MOD
    if a == 0:
        raise ZeroDivisionError("field inverse of zero")
    return pow(a, MOD - 2, MOD)


def div(a: int, b: int) -> int:
    return mul(a, inv(b))


def enc_id(x: int | str) -> int:
    """Public deterministic injective encoding for experiment identifiers.

    For small integer ids we use a reversible offset encoding that keeps
    negative system ids distinct from business ids. String ids are hashed and
    reserved for metadata; collisions are negligible in the scalar field.
    """

    if isinstance(x, int):
        # Map Z into positive field elements without colliding for our finite
        # experimental id universe. Even ids encode nonnegative ids, odd ids
        # encode negative ids.
        if x >= 0:
            return (2 * x + 2) % MOD
        return (2 * (-x) + 1) % MOD
    h = hashlib.sha256(str(x).encode("utf-8")).digest()
    return int.from_bytes(h, "big") % MOD


def hash_to_field(tag: str, ctr: int = 0) -> int:
    msg = f"{tag}:{ctr}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(msg).digest(), "big") % MOD


def sample_rhos(m: int, used_values: set[int] | None = None, tag: str = "SMFresh-rho") -> tuple[int, ...]:
    """Deterministically sample LogUp evaluation points outside enc(I)."""

    used = set(used_values or set())
    pts: list[int] = []
    ctr = 0
    while len(pts) < m:
        x = hash_to_field(tag, ctr)
        ctr += 1
        if x == 0 or x in used or x in pts:
            continue
        pts.append(x)
    return tuple(pts)
