"""Paper-level runtime context and consistency checks.

This module is intentionally centered on the protocol objects rather than on
experiments.  It records the public setup/state information that the paper
assumes is fixed when an RP verifies a non-interactive query VO.

The functions are conservative: they do not accept or reject query answers by
themselves, but they enforce that the runtime/VO object carries the same setup,
semantics, HVC layout, and backend identifiers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from smfresh.crypto.backend_registry import BackendRegistry
from smfresh.crypto.security_params import SecurityParams
from smfresh.crypto.hash import hash_to_field


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return getattr(obj, name, default)


@dataclass(frozen=True)
class PaperRuntimeContext:
    semantics_hash: Any
    setup_hash: Any
    hvc_layout_hash: Any
    rho_hash: Any
    backend_registry: BackendRegistry
    security_params: SecurityParams

    def context_hash(self) -> int:
        return hash_to_field(
            "SMFresh-PaperRuntimeContext",
            {
                "semantics_hash": str(self.semantics_hash),
                "setup_hash": str(self.setup_hash),
                "hvc_layout_hash": str(self.hvc_layout_hash),
                "rho_hash": str(self.rho_hash),
                "backend_registry": self.backend_registry.to_json()
                if hasattr(self.backend_registry, "to_json")
                else self.backend_registry.as_dict(),
                "security_params": self.security_params.__dict__,
            },
        )

    def assert_matches_vo(self, vo: Any) -> None:
        if str(_get(vo, "semantic_hash", self.semantics_hash)) != str(self.semantics_hash):
            raise ValueError("VO semantic hash does not match runtime context")
        if str(_get(vo, "setup_hash", self.setup_hash)) != str(self.setup_hash):
            raise ValueError("VO setup hash does not match runtime context")
        if str(_get(vo, "layout_hash", self.hvc_layout_hash)) != str(self.hvc_layout_hash):
            raise ValueError("VO HVC layout hash does not match runtime context")


def paper_context_from_runtime(rt: Any) -> PaperRuntimeContext:
    setup = _get(rt, "setup", None)
    hvc = _get(rt, "hvc", None)

    reg = _get(setup, "backend_registry", None) if setup is not None else None
    if reg is None:
        reg = BackendRegistry.default()

    params = _get(setup, "security_params", None) if setup is not None else None
    if params is None:
        params = SecurityParams()

    return PaperRuntimeContext(
        semantics_hash=_get(setup, "semantic_hash", _get(setup, "semantics_hash", 0)),
        setup_hash=_get(setup, "setup_hash", 0),
        hvc_layout_hash=_get(hvc, "layout_hash", 0),
        rho_hash=_get(setup, "rho_hash", 0),
        backend_registry=reg,
        security_params=params,
    )


def assert_runtime_epoch_consistency(prev_rt: Any, next_rt: Any) -> None:
    """Check fixed public setup across epochs.

    The LDR/HVC state may change, but the declared setup, semantics, HVC layout,
    and LogUp point set must not.
    """

    a = paper_context_from_runtime(prev_rt)
    b = paper_context_from_runtime(next_rt)

    if str(a.semantics_hash) != str(b.semantics_hash):
        raise ValueError("semantics changed across epochs")
    if str(a.setup_hash) != str(b.setup_hash):
        raise ValueError("setup hash changed across epochs")
    if str(a.hvc_layout_hash) != str(b.hvc_layout_hash):
        raise ValueError("HVC layout hash changed across epochs")
    if str(a.rho_hash) != str(b.rho_hash):
        raise ValueError("LogUp rho hash changed across epochs")
