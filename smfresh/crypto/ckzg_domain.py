"""Discover and cache the c-kzg-4844 native evaluation-domain ordering.

ckzg blobs are evaluation-form blobs over a 4096-point domain, but Python
wrappers do not expose a stable coordinate->point helper.  This module discovers
the mapping with sentinel blobs and caches the inferred formula so real-crypto
scripts do not pay the probing cost every time.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from smfresh.crypto.bls12_fr import FIELD_ELEMENTS_PER_BLOB, BLS12_381_FR_MODULUS as P
from smfresh.crypto.ckzg_bindings import compute_kzg_proof
from smfresh.crypto.lagrange_kzg_mapping import bit_reverse, primitive_root_of_unity, values_to_ckzg_blob


CACHE_PATH = Path("outputs/cache/ckzg_domain_formula.json")


@dataclass(frozen=True)
class DomainFormula:
    kind: str
    multiplier: int

    def exponent(self, coord: int) -> int:
        coord = int(coord)
        if self.kind == "linear":
            return (self.multiplier * coord) % FIELD_ELEMENTS_PER_BLOB
        if self.kind == "bit_reversed":
            return (self.multiplier * bit_reverse(coord, 12)) % FIELD_ELEMENTS_PER_BLOB
        raise ValueError(f"unknown domain formula kind {self.kind!r}")

    def to_json(self) -> dict:
        return {"kind": self.kind, "multiplier": int(self.multiplier)}

    @staticmethod
    def from_json(d: dict) -> "DomainFormula":
        return DomainFormula(kind=str(d["kind"]), multiplier=int(d["multiplier"]))


class CkzgDomainMapper:
    """Map blob coordinates to ckzg evaluation points."""

    def __init__(self, setup, cache_path: str | Path | None = CACHE_PATH):
        self.setup = setup
        self.root = primitive_root_of_unity(FIELD_ELEMENTS_PER_BLOB)
        self._exp_cache: dict[int, int] = {}
        self._formula: DomainFormula | None = None
        self.cache_path = Path(cache_path) if cache_path is not None else None

    def _sentinel_for(self, coord: int) -> int:
        return 123456789 + 1009 * int(coord)

    def _sentinel_blob(self, coord: int) -> tuple[bytes, int]:
        sentinel = self._sentinel_for(coord)
        values = [0] * FIELD_ELEMENTS_PER_BLOB
        values[int(coord)] = sentinel
        return values_to_ckzg_blob(values), sentinel

    def _y_at_exp(self, blob: bytes, exp: int) -> int | None:
        point = pow(self.root, int(exp) % FIELD_ELEMENTS_PER_BLOB, P)
        try:
            _, y = compute_kzg_proof(blob, point, self.setup)
            return None if y is None else int(y)
        except Exception:
            return None

    def _load_cached_formula(self) -> DomainFormula | None:
        if self.cache_path is None or not self.cache_path.exists():
            return None
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            formula = DomainFormula.from_json(data)
            # Validate cache with a few cheap probes.
            for c in (1, 2, 3):
                blob, sentinel = self._sentinel_blob(c)
                if self._y_at_exp(blob, formula.exponent(c)) != sentinel:
                    return None
            return formula
        except Exception:
            return None

    def _save_cached_formula(self, formula: DomainFormula) -> None:
        if self.cache_path is None:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(formula.to_json(), indent=2), encoding="utf-8")
        except Exception:
            pass

    def probe_exponent(self, coord: int) -> int:
        coord = int(coord)
        if coord in self._exp_cache:
            return self._exp_cache[coord]

        blob, sentinel = self._sentinel_blob(coord)

        if self._formula is not None:
            exp = self._formula.exponent(coord)
            if self._y_at_exp(blob, exp) == sentinel:
                self._exp_cache[coord] = exp
                return exp

        for exp in range(FIELD_ELEMENTS_PER_BLOB):
            if self._y_at_exp(blob, exp) == sentinel:
                self._exp_cache[coord] = exp
                return exp

        raise RuntimeError(f"could not discover ckzg domain exponent for coordinate {coord}")

    def detect_formula(self) -> DomainFormula:
        if self._formula is not None:
            return self._formula

        cached = self._load_cached_formula()
        if cached is not None:
            self._formula = cached
            return cached

        e1 = self.probe_exponent(1)
        linear = DomainFormula("linear", e1)
        if all(self.probe_exponent(c) == linear.exponent(c) for c in (2, 3, 5, 17)):
            self._formula = linear
            self._save_cached_formula(linear)
            return linear

        e2048 = self.probe_exponent(2048)
        bitrev = DomainFormula("bit_reversed", e2048)
        if all(self.probe_exponent(c) == bitrev.exponent(c) for c in (1, 2, 3, 5, 17)):
            self._formula = bitrev
            self._save_cached_formula(bitrev)
            return bitrev

        raise RuntimeError("could not infer a global ckzg domain-order formula")

    def exponent_for_coord(self, coord: int) -> int:
        return self.detect_formula().exponent(coord)

    def point_for_coord(self, coord: int) -> int:
        return pow(self.root, self.exponent_for_coord(coord), P)

    @cached_property
    def all_points(self) -> tuple[int, ...]:
        formula = self.detect_formula()
        return tuple(pow(self.root, formula.exponent(i), P) for i in range(FIELD_ELEMENTS_PER_BLOB))
