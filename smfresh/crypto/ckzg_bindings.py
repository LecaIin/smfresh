"""Adaptive wrapper around the ckzg Python bindings.

The ckzg Python API has changed across releases.  This module tries the common
call shapes and normalizes values to bytes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from smfresh.crypto.bls12_fr import int_to_bytes32


def import_ckzg():
    import ckzg  # type: ignore
    return ckzg


def _as_bytes(x: Any) -> bytes:
    if isinstance(x, bytes):
        return x
    if isinstance(x, bytearray):
        return bytes(x)
    if isinstance(x, str):
        return bytes.fromhex(x[2:] if x.startswith("0x") else x)
    raise TypeError(f"cannot convert {type(x)!r} to bytes")


def _try_calls(fn, arg_lists):
    last = None
    for args in arg_lists:
        try:
            return fn(*args)
        except TypeError as exc:
            last = exc
            continue
    if last is not None:
        raise last
    raise RuntimeError("no ckzg call attempted")


def load_trusted_setup_file(path: str | Path, precompute: int = 0):
    ckzg = import_ckzg()
    path = str(path)

    if hasattr(ckzg, "load_trusted_setup_file"):
        fn = ckzg.load_trusted_setup_file
        return _try_calls(fn, [(path, precompute), (path,)])

    if hasattr(ckzg, "load_trusted_setup"):
        fn = ckzg.load_trusted_setup
        text = Path(path).read_text(encoding="utf-8")
        return _try_calls(fn, [(path, precompute), (path,), (text, precompute), (text,)])

    raise RuntimeError("ckzg exposes no trusted setup loader")


def blob_to_kzg_commitment(blob: bytes, setup=None) -> bytes:
    ckzg = import_ckzg()
    fn = ckzg.blob_to_kzg_commitment
    out = _try_calls(fn, [(blob, setup), (blob,)] if setup is not None else [(blob,)])
    return _as_bytes(out)


def compute_kzg_proof(blob: bytes, z: int, setup=None) -> tuple[bytes, int | None]:
    ckzg = import_ckzg()
    fn = ckzg.compute_kzg_proof
    z_b = int_to_bytes32(int(z))
    out = _try_calls(fn, [(blob, z_b, setup), (blob, z_b)] if setup is not None else [(blob, z_b)])

    if isinstance(out, tuple):
        if len(out) != 2:
            raise RuntimeError("unexpected ckzg.compute_kzg_proof tuple result")
        a, b = out
        a_b = _as_bytes(a)
        b_b = _as_bytes(b)
        # Most bindings return (proof, y); handle the reverse if needed.
        if len(a_b) == 48 and len(b_b) == 32:
            return a_b, int.from_bytes(b_b, "big")
        if len(a_b) == 32 and len(b_b) == 48:
            return b_b, int.from_bytes(a_b, "big")
        return a_b, int.from_bytes(b_b, "big") if len(b_b) == 32 else None

    return _as_bytes(out), None


def verify_kzg_proof(commitment: bytes, z: int, y: int, proof: bytes, setup=None) -> bool:
    ckzg = import_ckzg()
    fn = ckzg.verify_kzg_proof
    z_b = int_to_bytes32(int(z))
    y_b = int_to_bytes32(int(y))
    out = _try_calls(
        fn,
        [(commitment, z_b, y_b, proof, setup), (commitment, z_b, y_b, proof)]
        if setup is not None
        else [(commitment, z_b, y_b, proof)],
    )
    return bool(out)
