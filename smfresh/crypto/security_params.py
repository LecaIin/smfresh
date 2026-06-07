from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class SecurityParams:
    """Security and degree bounds fixed at setup.

    This object makes implicit prototype constants explicit.  The values are
    not proofs by themselves; they are the public parameters against which the
    verifier checks degree-bounded LogUp/KZG witnesses.
    """

    lambda_bits: int = 128
    field_name: str = "BLS12-381-Fr"
    max_hvc_coordinates: int = 1 << 16
    max_bucket_size: int = 1 << 16
    max_remainder_degree: int = 1 << 16
    max_bezout_degree: int = 1 << 16
    logup_points: int = 4
    kzg_backend_id: str = "toy-kzg-compatible"
    bls_backend_id: str = "toy-bls-linear"
    hash_backend_id: str = "sha256"

    def check_remainder_degree(self, degree: int) -> None:
        if degree < 0:
            raise ValueError("negative polynomial degree")
        if degree > self.max_remainder_degree:
            raise ValueError(
                f"remainder degree {degree} exceeds setup bound {self.max_remainder_degree}"
            )

    def check_bezout_degree(self, degree: int) -> None:
        if degree < 0:
            raise ValueError("negative polynomial degree")
        if degree > self.max_bezout_degree:
            raise ValueError(
                f"Bezout witness degree {degree} exceeds setup bound {self.max_bezout_degree}"
            )

    def check_hvc_length(self, n: int) -> None:
        if n < 0:
            raise ValueError("negative HVC vector length")
        if n > self.max_hvc_coordinates:
            raise ValueError(
                f"HVC vector length {n} exceeds setup bound {self.max_hvc_coordinates}"
            )
