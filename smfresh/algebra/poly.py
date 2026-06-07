"""Small polynomial library over the BLS12-381 scalar field."""

from __future__ import annotations

from dataclasses import dataclass

from .field import MOD, f, inv


def _trim(cs: list[int]) -> list[int]:
    while len(cs) > 1 and cs[-1] % MOD == 0:
        cs.pop()
    return [c % MOD for c in cs] if cs else [0]


@dataclass(frozen=True)
class Poly:
    """Polynomial with coefficients in increasing degree order."""

    c: tuple[int, ...]

    def __init__(self, coeffs):
        object.__setattr__(self, "c", tuple(_trim([f(x) for x in coeffs])))

    @staticmethod
    def zero() -> "Poly":
        return Poly([0])

    @staticmethod
    def one() -> "Poly":
        return Poly([1])

    @staticmethod
    def x_minus(root: int) -> "Poly":
        return Poly([-root, 1])

    def deg(self) -> int:
        if len(self.c) == 1 and self.c[0] == 0:
            return -1
        return len(self.c) - 1

    def lc(self) -> int:
        return self.c[-1]

    def is_zero(self) -> bool:
        return len(self.c) == 1 and self.c[0] == 0

    def is_one(self) -> bool:
        return len(self.c) == 1 and self.c[0] == 1

    def eval(self, x: int) -> int:
        acc = 0
        for coeff in reversed(self.c):
            acc = (acc * x + coeff) % MOD
        return acc

    def derivative(self) -> "Poly":
        if len(self.c) <= 1:
            return Poly.zero()
        return Poly([(i * self.c[i]) % MOD for i in range(1, len(self.c))])

    def scale(self, a: int) -> "Poly":
        return Poly([(a * x) % MOD for x in self.c])

    def monic(self) -> "Poly":
        if self.is_zero():
            return self
        return self.scale(inv(self.lc()))

    def __add__(self, other: "Poly") -> "Poly":
        n = max(len(self.c), len(other.c))
        out = []
        for i in range(n):
            a = self.c[i] if i < len(self.c) else 0
            b = other.c[i] if i < len(other.c) else 0
            out.append((a + b) % MOD)
        return Poly(out)

    def __sub__(self, other: "Poly") -> "Poly":
        n = max(len(self.c), len(other.c))
        out = []
        for i in range(n):
            a = self.c[i] if i < len(self.c) else 0
            b = other.c[i] if i < len(other.c) else 0
            out.append((a - b) % MOD)
        return Poly(out)

    def __neg__(self) -> "Poly":
        return Poly([(-x) % MOD for x in self.c])

    def __mul__(self, other: "Poly") -> "Poly":
        if self.is_zero() or other.is_zero():
            return Poly.zero()
        out = [0] * (len(self.c) + len(other.c) - 1)
        for i, a in enumerate(self.c):
            for j, b in enumerate(other.c):
                out[i + j] = (out[i + j] + a * b) % MOD
        return Poly(out)

    def divmod(self, den: "Poly") -> tuple["Poly", "Poly"]:
        if den.is_zero():
            raise ZeroDivisionError("polynomial division by zero")
        num = list(self.c)
        if self.deg() < den.deg():
            return Poly.zero(), self
        q = [0] * (self.deg() - den.deg() + 1)
        den_lc_inv = inv(den.lc())
        while len(num) - 1 >= den.deg() and not (len(num) == 1 and num[0] == 0):
            shift = len(num) - 1 - den.deg()
            coeff = num[-1] * den_lc_inv % MOD
            q[shift] = coeff
            for i in range(den.deg() + 1):
                num[shift + i] = (num[shift + i] - coeff * den.c[i]) % MOD
            _trim(num)
        return Poly(q), Poly(num)

    def __eq__(self, other) -> bool:
        if not isinstance(other, Poly):
            return False
        return self.c == other.c


def egcd(a: Poly, b: Poly) -> tuple[Poly, Poly, Poly]:
    """Extended gcd: returns g, x, y with x*a + y*b = g."""

    r0, r1 = a, b
    s0, s1 = Poly.one(), Poly.zero()
    t0, t1 = Poly.zero(), Poly.one()
    while not r1.is_zero():
        q, r2 = r0.divmod(r1)
        r0, r1 = r1, r2
        s0, s1 = s1, s0 - q * s1
        t0, t1 = t1, t0 - q * t1
    if r0.is_zero():
        return r0, s0, t0
    scale = inv(r0.lc())
    return r0.scale(scale), s0.scale(scale), t0.scale(scale)
