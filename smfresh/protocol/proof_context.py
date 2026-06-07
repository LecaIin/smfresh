"""Verifier/prover context for paper-level SMFresh proof objects.

The context collects exactly the public setup information that the paper assumes
is fixed before queries:

- declared matching semantics
- fixed HVC layout and LogUp points
- backend registry
- security/degree bounds
- state authorization backend
- polynomial commitment backend

Protocol code can pass this context instead of relying on implicit globals.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from smfresh.crypto.backend_registry import BackendRegistry
from smfresh.crypto.security_params import SecurityParams
from smfresh.crypto.domain import Domain, hash_domain


@dataclass(frozen=True)
class ProofContext:
    semantics_hash: int | str
    setup_hash: int | str
    layout_hash: int | str
    rho_hash: int | str
    backend_registry: BackendRegistry
    security_params: SecurityParams

    def session_context_hash(self) -> str:
        return hash_domain(
            Domain.SESSION,
            self.semantics_hash,
            self.setup_hash,
            self.layout_hash,
            self.rho_hash,
            self.backend_registry.as_dict(),
            self.security_params,
        )

    def assert_same_setup(self, other_setup_hash: int | str) -> None:
        if str(other_setup_hash) != str(self.setup_hash):
            raise ValueError("setup hash mismatch")

    def assert_same_layout(self, other_layout_hash: int | str) -> None:
        if str(other_layout_hash) != str(self.layout_hash):
            raise ValueError("HVC layout hash mismatch")

    def assert_degree_bound(self, degree: int, kind: str = "remainder") -> None:
        if kind == "bezout":
            self.security_params.check_bezout_degree(degree)
        else:
            self.security_params.check_remainder_degree(degree)


def context_from_runtime(rt: Any) -> ProofContext:
    """Best-effort construction of ProofContext from the current RuntimeState."""

    setup = getattr(rt, "setup", None)
    hvc = getattr(rt, "hvc", None)

    semantics_hash = getattr(setup, "semantic_hash", 0)
    setup_hash = getattr(setup, "setup_hash", 0)
    layout_hash = getattr(hvc, "layout_hash", 0)
    rho_hash = getattr(setup, "rho_hash", 0)

    reg = getattr(setup, "backend_registry", None)
    if reg is None:
        reg = BackendRegistry.default()

    params = getattr(setup, "security_params", None)
    if params is None:
        params = SecurityParams()

    return ProofContext(
        semantics_hash=semantics_hash,
        setup_hash=setup_hash,
        layout_hash=layout_hash,
        rho_hash=rho_hash,
        backend_registry=reg,
        security_params=params,
    )
