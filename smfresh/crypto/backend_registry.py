"""Public backend registry for SMFresh setup binding."""

from __future__ import annotations

from dataclasses import dataclass

from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.state_auth_backend import default_state_auth_backend


def _default_poly_backend_name() -> str:
    try:
        from smfresh.crypto.poly_commit import default_poly_commit_backend

        b = default_poly_commit_backend()
        return str(getattr(b, "name", getattr(b, "backend_id", "toy-poly-commit-v1")))
    except Exception:
        try:
            from smfresh.crypto.pcs_backend import ToyKZGCompatiblePCS

            b = ToyKZGCompatiblePCS()
            return str(getattr(b, "name", getattr(b, "backend_id", "toy-kzg-compatible")))
        except Exception:
            return "toy-poly-commit-v1"


@dataclass(frozen=True)
class BackendRegistry:
    hvc_backend: str = "toy-lagrange-kzg-hvc-v1"
    poly_commit_backend: str = "toy-poly-commit-v1"
    state_auth_backend: str = "toy-bls-state-auth-v1"
    hash_backend: str = "sha256-field-hash"
    encoding_backend: str = "deterministic-int-to-field"

    @classmethod
    def default(cls, hvc_backend: str = "toy-lagrange-kzg-hvc-v1") -> "BackendRegistry":
        auth = default_state_auth_backend()
        return cls(
            hvc_backend=str(hvc_backend),
            poly_commit_backend=_default_poly_backend_name(),
            state_auth_backend=str(getattr(auth, "name", getattr(auth, "backend_id", "toy-bls-state-auth-v1"))),
        )

    @property
    def polynomial_commitment_backend(self) -> str:
        return self.poly_commit_backend

    @property
    def kzg_backend(self) -> str:
        return self.poly_commit_backend

    @property
    def bls_backend(self) -> str:
        return self.state_auth_backend

    def to_json(self) -> dict:
        return {
            "hvc_backend": self.hvc_backend,
            "poly_commit_backend": self.poly_commit_backend,
            "state_auth_backend": self.state_auth_backend,
            "hash_backend": self.hash_backend,
            "encoding_backend": self.encoding_backend,
        }

    def as_dict(self) -> dict:
        return self.to_json()

    def hash(self) -> int:
        return hash_to_field("SMFresh-BackendRegistry", self.to_json())

    def setup_hash(self) -> int:
        return self.hash()
