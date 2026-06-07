"""LogUp digest-vector layer for HVC-LogUpLDR.

The RP verifies bucket digests authenticated under the latest HVC commitment,
not plaintext bucket contents.  This module computes the digest vector used by
that commitment.  It also supports a fixed bucket-key layout and sparse dynamic
updates, matching the paper where only affected bucket coordinates change.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from smfresh.algebra.field import MOD, enc_id, inv, sample_rhos
from smfresh.algebra.logup import logup_vector
from smfresh.ldr.logup_ldr import BucketElementDelta, LDRState


@dataclass
class DigestOpening:
    key: str
    values: tuple[int, ...]


@dataclass
class DigestState:
    epoch: int
    rhos: tuple[int, ...]
    values: dict[str, tuple[int, ...]]
    contribution_cache: dict[int, tuple[int, ...]] = field(default_factory=dict)

    @classmethod
    def from_ldr(
        cls,
        ldr: LDRState,
        m: int,
        rhos: tuple[int, ...] | None = None,
        layout_keys: Iterable[str] | None = None,
    ) -> "DigestState":
        """Build the multi-point LogUp digest state for an LDR state."""

        if rhos is None:
            used = {enc_id(v) for vals in ldr.buckets.values() for v in vals}
            rhos = sample_rhos(m, used_values=used)
        else:
            if len(rhos) != m:
                raise ValueError("number of LogUp points does not match m")

        # The HVC coordinate universe is fixed by ``layout_keys``, but empty
        # buckets carry the all-zero digest and need not be physically stored.
        # This keeps the implementation faithful to the paper while avoiding
        # materializing millions of zero digest vectors.
        cache: dict[int, tuple[int, ...]] = {}

        def contrib(v: int) -> tuple[int, ...]:
            iv = int(v)
            got = cache.get(iv)
            if got is None:
                got = tuple(inv((int(rho) - enc_id(iv)) % MOD) for rho in rhos)
                cache[iv] = got
            return got

        vals: dict[str, tuple[int, ...]] = {}
        for key, members in ldr.buckets.items():
            if not members:
                continue
            acc = [0] * len(rhos)
            for value in members:
                phi = contrib(int(value))
                for j, term in enumerate(phi):
                    acc[j] = (acc[j] + term) % MOD
            tup = tuple(acc)
            if any(tup):
                vals[str(key)] = tup
        return cls(epoch=ldr.epoch, rhos=tuple(rhos), values=vals, contribution_cache=cache)

    def digest(self, key: str) -> tuple[int, ...]:
        return self.values.get(key, tuple(0 for _ in self.rhos))

    def open_bucket(self, key: str) -> DigestOpening:
        return DigestOpening(key=key, values=self.digest(key))

    def digest_of_set(self, vals: Iterable[int]) -> tuple[int, ...]:
        """Compute a LogUp digest using cached per-vertex contribution vectors."""

        acc = [0] * len(self.rhos)
        for value in vals:
            iv = int(value)
            phi = self.contribution_cache.get(iv)
            if phi is None:
                phi = tuple(inv((int(rho) - enc_id(iv)) % MOD) for rho in self.rhos)
                self.contribution_cache[iv] = phi
            for j, term in enumerate(phi):
                acc[j] = (acc[j] + int(term)) % MOD
        return tuple(acc)

    def apply_sparse(
        self,
        bucket_deltas: Iterable[BucketElementDelta],
        epoch: int,
    ) -> dict[tuple[str, int], int]:
        """Apply element-level bucket deltas to only the touched digest entries.

        Returns the nonzero coordinate deltas keyed by ``(bucket_key, rho_index)``
        for the HVC layer.
        """

        coord_deltas: dict[tuple[str, int], int] = {}
        for key, value, sign in bucket_deltas:
            key_s = str(key)
            iv = int(value)
            phi = self.contribution_cache.get(iv)
            if phi is None:
                phi = tuple(inv((int(rho) - enc_id(iv)) % MOD) for rho in self.rhos)
                self.contribution_cache[iv] = phi
            cur = list(self.digest(key_s))
            for j, term in enumerate(phi):
                delta = int(term) if sign > 0 else (-int(term)) % MOD
                cur[j] = (cur[j] + delta) % MOD
                k = (key_s, int(j))
                coord_deltas[k] = (coord_deltas.get(k, 0) + delta) % MOD
            tup = tuple(cur)
            if any(tup):
                self.values[key_s] = tup
            else:
                self.values.pop(key_s, None)

        self.epoch = int(epoch)
        return {k: v for k, v in coord_deltas.items() if v % MOD != 0}
