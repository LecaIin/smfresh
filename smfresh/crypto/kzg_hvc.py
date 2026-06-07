"""KZG-HVC coordinate-opening prototype with a fixed bucket-key layout.

The paper commits to a flattened HVC digest vector in Lagrange form.  The
coordinate map is fixed by setup: every bucket key and every LogUp point has a
stable vector position across queries and epochs.  A query VO only opens the
coordinates of required buckets; it never creates a query-local commitment.

This module implements the same protocol interface with scalar-field arithmetic:
a vector ``d`` over public points ``omega_i`` is committed as ``f(tau)``, where
``f`` is the interpolation polynomial satisfying ``f(omega_i)=d_i``.  A
coordinate opening proves ``f(omega_s)=y`` by the usual KZG quotient relation
``C-y = q(tau)(tau-omega_s)``.  The prototype exposes the same objects that the
RP would receive in the VO, without depending on a specific pairing library.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from smfresh.algebra.field import MOD, f, inv, hash_to_field
from smfresh.ldr.digest import DigestOpening, DigestState


@dataclass(frozen=True)
class HVCLayout:
    """Fixed HVC coordinate layout.

    ``keys`` is the setup-time bucket-key universe.  ``rhos`` is the fixed list
    of LogUp evaluation points.  The coordinate of ``(key, j)`` is
    ``key_index * len(rhos) + j`` and must be stable across all epochs.
    A cached key-index map keeps updates O(1) per touched coordinate rather
    than scanning the entire fixed key universe.
    """

    keys: tuple[str, ...]
    rhos: tuple[int, ...]
    _key_index: dict[str, int] = field(init=False, repr=False, compare=False)
    _hash_cache: int | None = field(init=False, default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_key_index", {str(k): i for i, k in enumerate(self.keys)})

    @classmethod
    def from_digest_state(cls, digest: DigestState, layout_keys: Iterable[str] | None = None) -> "HVCLayout":
        keys = tuple(sorted(str(k) for k in (layout_keys if layout_keys is not None else digest.values.keys())))
        return cls(keys=keys, rhos=tuple(int(r) for r in digest.rhos))

    @property
    def width(self) -> int:
        return len(self.rhos)

    @property
    def size(self) -> int:
        return max(1, len(self.keys) * len(self.rhos))

    def coord(self, key: str, j: int) -> int:
        if j < 0 or j >= len(self.rhos):
            raise IndexError(j)
        try:
            k = self._key_index[str(key)]
        except KeyError as exc:
            raise KeyError(key) from exc
        return k * len(self.rhos) + int(j)

    def hash(self) -> int:
        if self._hash_cache is None:
            object.__setattr__(
                self,
                "_hash_cache",
                hash_to_field("SMFresh-HVCLayout", {"keys": list(self.keys), "rhos": list(self.rhos)}),
            )
        return int(self._hash_cache)


@dataclass(frozen=True)
class KZGParams:
    tau: int
    domain: tuple[int, ...]
    backend: str = "toy-lagrange-kzg-hvc-v1"

    @classmethod
    def setup(cls, n: int, tag: str = "SMFresh-KZG") -> "KZGParams":
        if n <= 0:
            raise ValueError("domain length must be positive")
        tau = hash_to_field(tag, n)
        domain = tuple(range(1, n + 1))
        if tau in domain:
            tau = hash_to_field(tag, n + 1)
        return cls(tau=f(tau), domain=domain, backend="toy-lagrange-kzg-hvc-v1")


@dataclass(frozen=True)
class KZGOpening:
    index: int
    omega: int
    value: int
    proof: int


@dataclass(frozen=True)
class HVCBucketOpening:
    key: str
    values: tuple[int, ...]
    openings: tuple[KZGOpening, ...]

    def as_digest_opening(self) -> DigestOpening:
        return DigestOpening(key=self.key, values=self.values)


@dataclass
class HVCState:
    """Authenticated view of a DigestState under a KZG-HVC commitment."""

    epoch: int
    rhos: tuple[int, ...]
    keys: tuple[str, ...]
    vector: dict[int, int]
    params: KZGParams
    commitment: int
    layout: HVCLayout | None = None
    basis_weights: tuple[int, ...] | None = None

    @classmethod
    def from_digest_state(cls, digest: DigestState, layout_keys: Iterable[str] | None = None) -> "HVCState":
        layout = HVCLayout.from_digest_state(digest, layout_keys=layout_keys)
        # The logical vector still has the full fixed layout size, but empty
        # buckets are all zero and need not be physically materialized.
        sparse_vec: dict[int, int] = {}
        for key, vals in digest.values.items():
            if len(vals) != len(layout.rhos):
                raise ValueError(f"digest width mismatch for bucket {key!r}")
            for j, y in enumerate(vals):
                yy = int(y) % MOD
                if yy:
                    sparse_vec[layout.coord(str(key), j)] = yy
        # The SRS/domain length is determined by the fixed logical layout size,
        # not by the number of physically materialized coordinates.
        params = KZGParams.setup(layout.size, tag=f"SMFresh-KZG-HVC-{layout.hash()}")
        basis_weights = lagrange_weights_at(params.domain, params.tau)
        commitment = sum((y * basis_weights[idx]) % MOD for idx, y in sparse_vec.items()) % MOD
        return cls(digest.epoch, layout.rhos, layout.keys, sparse_vec, params, commitment, layout, basis_weights)

    def layout_hash(self) -> int:
        if self.layout is not None:
            return self.layout.hash()
        return HVCLayout(tuple(self.keys), tuple(self.rhos)).hash()

    def setup_hash(self) -> int:
        """Hash the fixed HVC setup used by this state.

        This binds the vector-commitment backend, public interpolation domain,
        fixed bucket-key layout, and LogUp points.  The value is included in the
        query session transcript so a VO cannot be moved across incompatible
        HVC setups.
        """

        # The public domain is the consecutive range {1,...,N}; bind its
        # descriptor rather than serializing all N points on every query.
        return hash_to_field(
            "SMFresh-HVCSetup",
            {
                "backend": getattr(self.params, "backend", "toy-lagrange-kzg-hvc-v1"),
                "domain_start": 1,
                "domain_size": len(self.params.domain),
                "tau_tagged": int(self.params.tau),
                "layout_hash": int(self.layout_hash()),
                "rhos": list(self.rhos),
            },
        )

    def coord(self, key: str, j: int) -> int:
        if self.layout is not None:
            return self.layout.coord(key, j)
        try:
            k = self.keys.index(key)
        except ValueError as exc:
            raise KeyError(key) from exc
        return k * len(self.rhos) + int(j)

    def open_bucket(self, key: str) -> HVCBucketOpening:
        vals: list[int] = []
        ops: list[KZGOpening] = []
        for j in range(len(self.rhos)):
            idx = self.coord(key, j)
            value = int(self.vector.get(idx, 0))
            vals.append(value)
            ops.append(open_value(self.params, idx, value, self.commitment))
        return HVCBucketOpening(key=key, values=tuple(vals), openings=tuple(ops))

    def verify_bucket(self, opening: HVCBucketOpening) -> bool:
        if len(opening.values) != len(self.rhos) or len(opening.openings) != len(self.rhos):
            return False
        for j, (value, op) in enumerate(zip(opening.values, opening.openings)):
            try:
                expected_idx = self.coord(opening.key, j)
            except (KeyError, IndexError):
                return False
            if op.index != expected_idx or op.value != value:
                return False
            if not verify_opening(self.commitment, self.params, op):
                return False
        return True

    def apply_sparse(self, coord_deltas: dict[tuple[str, int], int], epoch: int) -> int:
        """Update only touched HVC coordinates and return the commitment delta."""

        if self.basis_weights is None:
            self.basis_weights = lagrange_weights_at(self.params.domain, self.params.tau)

        delta_c = 0
        for (key, j), delta in coord_deltas.items():
            idx = self.coord(str(key), int(j))
            d = int(delta) % MOD
            if d == 0:
                continue
            nxt = (int(self.vector.get(idx, 0)) + d) % MOD
            if nxt:
                self.vector[idx] = nxt
            else:
                self.vector.pop(idx, None)
            delta_c = (delta_c + d * self.basis_weights[idx]) % MOD

        self.commitment = (int(self.commitment) + delta_c) % MOD
        self.epoch = int(epoch)
        return delta_c

    def delta_commitment_to(self, nxt: "HVCState") -> int:
        if self.layout_hash() != nxt.layout_hash():
            raise ValueError("HVC layout changed across epoch transition")
        return (int(nxt.commitment) - int(self.commitment)) % MOD


def lagrange_basis_at(i: int, domain: tuple[int, ...], x: int) -> int:
    """Evaluate the i-th Lagrange basis polynomial at x."""

    return lagrange_weights_at(domain, x)[i]


def _batch_inv(vals: list[int]) -> list[int]:
    """Invert many nonzero field values using one exponentiation."""

    n = len(vals)
    pref = [1] * (n + 1)
    for i, v in enumerate(vals):
        pref[i + 1] = (pref[i] * (v % MOD)) % MOD
    inv_all = inv(pref[-1])
    out = [0] * n
    for i in range(n - 1, -1, -1):
        out[i] = (inv_all * pref[i]) % MOD
        inv_all = (inv_all * (vals[i] % MOD)) % MOD
    return out


def lagrange_weights_at(domain: tuple[int, ...], x: int) -> tuple[int, ...]:
    """Compute all Lagrange weights at x.

    The setup uses the public domain Omega={1,...,N}.  For this domain we use
    the closed-form denominator and batch inversion, so commitment computation
    is O(N).
    """

    n = len(domain)
    is_consecutive = len(domain) == n and (n == 0 or (domain[0] == 1 and domain[-1] == n))
    if not is_consecutive:
        out = []
        for i, omega_i in enumerate(domain):
            num = 1
            den = 1
            for j, omega_j in enumerate(domain):
                if j == i:
                    continue
                num = (num * (int(x) - omega_j)) % MOD
                den = (den * (omega_i - omega_j)) % MOD
            out.append((num * inv(den)) % MOD)
        return tuple(out)

    diffs = [(int(x) - omega) % MOD for omega in domain]
    inv_diffs = _batch_inv(diffs)

    px = 1
    for d in diffs:
        px = (px * d) % MOD

    fac = [1] * (n + 1)
    for k in range(1, n + 1):
        fac[k] = (fac[k - 1] * k) % MOD
    inv_fac = _batch_inv(fac)

    weights = []
    for idx in range(n):
        inv_den = (inv_fac[idx] * inv_fac[n - 1 - idx]) % MOD
        if (n - 1 - idx) % 2:
            inv_den = (-inv_den) % MOD
        weights.append(px * inv_diffs[idx] % MOD * inv_den % MOD)
    return tuple(weights)


def commit_vector(vec: Iterable[int], params: KZGParams) -> int:
    vals = tuple(int(v) % MOD for v in vec)
    if len(vals) != len(params.domain):
        raise ValueError("vector length does not match KZG domain")
    weights = lagrange_weights_at(params.domain, params.tau)
    return sum((y * w) % MOD for y, w in zip(vals, weights)) % MOD


def open_coord(vec: tuple[int, ...], params: KZGParams, index: int, commitment: int | None = None) -> KZGOpening:
    if index < 0 or index >= len(vec):
        raise IndexError(index)
    if commitment is None:
        commitment = commit_vector(vec, params)
    value = int(vec[index]) % MOD
    omega = params.domain[index]
    proof = ((commitment - value) * inv(params.tau - omega)) % MOD
    return KZGOpening(index=index, omega=omega, value=value, proof=proof)


def open_value(params: KZGParams, index: int, value: int, commitment: int) -> KZGOpening:
    """Open a coordinate from a sparse vector representation.

    The toy KZG quotient relation only needs the committed value at the opened
    coordinate and the commitment, so zero coordinates need not be physically
    materialized in the vector.
    """

    if index < 0 or index >= len(params.domain):
        raise IndexError(index)
    omega = params.domain[index]
    val = int(value) % MOD
    proof = ((int(commitment) - val) * inv(params.tau - omega)) % MOD
    return KZGOpening(index=index, omega=omega, value=val, proof=proof)


def verify_opening(commitment: int, params: KZGParams, opening: KZGOpening) -> bool:
    if opening.index < 0 or opening.index >= len(params.domain):
        return False
    if params.domain[opening.index] != opening.omega:
        return False
    lhs = (int(commitment) - int(opening.value)) % MOD
    rhs = (int(opening.proof) * (params.tau - int(opening.omega))) % MOD
    return lhs == rhs
