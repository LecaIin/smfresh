"""Verifier for real-crypto SMFresh query sidecars."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from smfresh.crypto.bls12_fr import BLS12_381_FR_MODULUS as P
from smfresh.crypto.ckzg_lagrange_hvc import CkzgLagrangeHVCBackend, CkzgLagrangeHVCCommitment, CkzgLagrangeHVCOpening
from smfresh.crypto.ckzg_poly import CkzgEvalPolynomialBackend, CkzgPolyCommitment, CkzgPolyOpening, derivative_coeffs
from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.lagrange_kzg_mapping import eval_poly, poly_mul
from smfresh.crypto.real_bls_backend import PyEccPairingStateAuthBackend, PyEccStatePublicKey
from smfresh.crypto.real_crypto_runtime import default_trusted_setup_path


@dataclass(frozen=True)
class RealCryptoVerificationResult:
    ok: bool
    reason: str
    hvc_openings: int = 0
    remainder_openings: int = 0
    derivative_openings: int = 0


def _as_dict(x: Any) -> dict:
    if isinstance(x, dict):
        return x
    if hasattr(x, "to_json"):
        return x.to_json()
    if hasattr(x, "__dict__"):
        return dict(vars(x))
    raise TypeError(f"unsupported sidecar type: {type(x)!r}")


def _load_sidecar(src: str | Path | dict | Any) -> dict:
    if isinstance(src, (str, Path)):
        return json.loads(Path(src).read_text(encoding="utf-8"))
    return _as_dict(src)


def _neg(x: int) -> int:
    return (-int(x)) % P


def _char_coeffs(values: Iterable[int]) -> list[int]:
    coeffs = [1]
    for v in values:
        coeffs = poly_mul(coeffs, [_neg(int(v)), 1])
    return coeffs


def _verify_state_header(sidecar: dict) -> None:
    header = sidecar["state_header"]
    setup_hash = int(sidecar["setup_hash"])
    hvc_hex = sidecar["hvc_commitment_hex"]

    commitment_digest = hash_to_field("SMFresh-RealHVCCommitmentDigest", hvc_hex)
    if int(header["commitment_digest"]) != int(commitment_digest):
        raise ValueError("state header commitment digest mismatch")
    if int(header["setup_hash"]) != setup_hash:
        raise ValueError("state header setup hash mismatch")

    backend = PyEccPairingStateAuthBackend()
    msg_commitment = hash_to_field(
        "SMFresh-RealStateHeaderCommitment",
        {"commitment_digest": int(header["commitment_digest"]), "setup_hash": int(header["setup_hash"])},
    )
    msg = backend.state_message(int(header["epoch"]), msg_commitment)
    pk = PyEccStatePublicKey(header["backend"], header["public_key_hex"])
    if not backend.verify(pk, msg, header["signature_hex"]):
        raise ValueError("real state header pairing verification failed")


def _verify_hvc(sidecar: dict, trusted_setup_path: str | Path) -> int:
    openings = sidecar.get("hvc_openings", [])
    if not openings:
        raise ValueError("sidecar contains no HVC openings")

    backend = CkzgLagrangeHVCBackend(trusted_setup_path)
    vector_length = int(sidecar.get("hvc_vector_length", max(int(o["coord"]) for o in openings) + 1))
    layout_hash = str(sidecar.get("hvc_layout_hash", openings[0].get("layout_hash", "real-query-layout")))
    commitment = CkzgLagrangeHVCCommitment(
        backend=backend.name,
        layout_hash=layout_hash,
        vector_length=vector_length,
        commitment_hex=sidecar["hvc_commitment_hex"],
    )

    for o in openings:
        opening = CkzgLagrangeHVCOpening(
            backend=str(o.get("backend", backend.name)),
            layout_hash=str(o.get("layout_hash", layout_hash)),
            coord=int(o["coord"]),
            point=int(o["point"]),
            value=int(o["value"]),
            proof_hex=str(o["proof_hex"]),
        )
        if not backend.verify(commitment, opening):
            raise ValueError(f"HVC opening failed at coord={opening.coord}")

    return len(openings)


def _poly_commitment(backend: CkzgEvalPolynomialBackend, commitment_hex: str, degree_bound: int) -> CkzgPolyCommitment:
    return CkzgPolyCommitment(backend=backend.name, degree_bound=int(degree_bound), commitment_hex=str(commitment_hex), domain_hash=backend.domain_hash)


def _poly_opening(backend: CkzgEvalPolynomialBackend, row: dict, kind: str) -> CkzgPolyOpening:
    return CkzgPolyOpening(backend=backend.name, commitment_hex=str(row["commitment_hex"]), point=int(row["point"]), value=int(row["value"]), proof_hex=str(row["proof_hex"]), kind=kind)


def _verify_logup(sidecar: dict, trusted_setup_path: str | Path) -> tuple[int, int]:
    logup = sidecar["logup_exact"]
    backend = CkzgEvalPolynomialBackend(trusted_setup_path)
    rho_points = tuple(int(x) for x in logup["rho_points"])

    eval_count = 0
    der_count = 0
    remainder_coeffs = []

    for rem in logup["remainders"]:
        vals = tuple(int(x) for x in rem["remainder_values"])
        coeffs = _char_coeffs(vals)
        d_coeffs = derivative_coeffs(coeffs)
        remainder_coeffs.append(coeffs)

        chi_commit = _poly_commitment(backend, rem["chi_commitment_hex"], rem["degree_bound"])
        der_commit = _poly_commitment(backend, rem["derivative_commitment_hex"], max(0, len(d_coeffs) - 1))

        for rho, row in zip(rho_points, rem["eval_openings"]):
            opening = _poly_opening(backend, row, "eval")
            if opening.point != rho or opening.value != eval_poly(coeffs, rho):
                raise ValueError("remainder opening value/point mismatch")
            if not backend.verify_opening(chi_commit, opening):
                raise ValueError("ckzg remainder opening verification failed")
            eval_count += 1

        for rho, row in zip(rho_points, rem["derivative_openings"]):
            opening = _poly_opening(backend, row, "derivative")
            if opening.point != rho or opening.value != eval_poly(d_coeffs, rho):
                raise ValueError("derivative opening value/point mismatch")
            if not backend.verify_opening(der_commit, opening):
                raise ValueError("ckzg derivative opening verification failed")
            der_count += 1

    _verify_bezout(logup, remainder_coeffs, rho_points)
    return eval_count, der_count


def _verify_bezout(logup: dict, remainder_coeffs: list[list[int]], rho_points: tuple[int, ...]) -> None:
    bezout = logup["bezout"]
    witnesses = [tuple(int(x) for x in w) for w in bezout["witness_coeffs"]]
    if len(witnesses) != len(remainder_coeffs):
        raise ValueError("Bézout witness count does not match remainder count")

    for rho in rho_points:
        lhs = 0
        for w, rem in zip(witnesses, remainder_coeffs):
            lhs = (lhs + eval_poly(w, rho) * eval_poly(rem, rho)) % P
        if lhs != 1:
            raise ValueError(f"Bézout identity failed at rho={rho}: got {lhs}")


def verify_real_query_sidecar(src: str | Path | dict | Any, trusted_setup_path: str | Path | None = None) -> RealCryptoVerificationResult:
    setup = Path(trusted_setup_path) if trusted_setup_path is not None else default_trusted_setup_path()
    try:
        sidecar = _load_sidecar(src)
        _verify_state_header(sidecar)
        hvc_count = _verify_hvc(sidecar, setup)
        eval_count, der_count = _verify_logup(sidecar, setup)
        return RealCryptoVerificationResult(ok=True, reason="accepted", hvc_openings=hvc_count, remainder_openings=eval_count, derivative_openings=der_count)
    except Exception as exc:
        return RealCryptoVerificationResult(ok=False, reason=str(exc))
