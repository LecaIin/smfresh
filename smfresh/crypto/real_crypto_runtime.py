"""Real-crypto runtime selection for SMFresh.

This module wires together the deployed backends without changing the default
prototype runtime:

- py_ecc pairing-backed state authorization;
- ckzg-native Lagrange HVC;
- ckzg evaluation-form polynomial commitment.

The default scripts can continue using toy backends.  A real-crypto experiment
can import this module and explicitly request the real backends.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from smfresh.crypto.ckzg_lagrange_hvc import CkzgLagrangeHVCBackend
from smfresh.crypto.ckzg_poly import CkzgEvalPolynomialBackend
from smfresh.crypto.real_bls_backend import PyEccPairingStateAuthBackend, available as py_ecc_available


@dataclass(frozen=True)
class RealCryptoBackends:
    state_auth: PyEccPairingStateAuthBackend
    hvc: CkzgLagrangeHVCBackend
    poly: CkzgEvalPolynomialBackend
    trusted_setup_path: Path


def default_trusted_setup_path() -> Path:
    return Path("data/trusted_setup/trusted_setup.txt")


def real_crypto_available(trusted_setup_path: str | Path | None = None) -> bool:
    setup = Path(trusted_setup_path) if trusted_setup_path is not None else default_trusted_setup_path()
    if not setup.exists():
        return False
    if not py_ecc_available():
        return False
    try:
        import ckzg  # noqa: F401
    except Exception:
        return False
    return True


def load_real_crypto_backends(trusted_setup_path: str | Path | None = None) -> RealCryptoBackends:
    setup = Path(trusted_setup_path) if trusted_setup_path is not None else default_trusted_setup_path()
    if not setup.exists():
        raise FileNotFoundError(
            f"trusted setup not found at {setup}; run scripts/fetch_ckzg_trusted_setup.py first"
        )
    if not py_ecc_available():
        raise RuntimeError("py_ecc is not available")

    return RealCryptoBackends(
        state_auth=PyEccPairingStateAuthBackend(),
        hvc=CkzgLagrangeHVCBackend(setup),
        poly=CkzgEvalPolynomialBackend(setup),
        trusted_setup_path=setup,
    )
