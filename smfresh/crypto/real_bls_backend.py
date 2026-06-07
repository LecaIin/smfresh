"""Optional py_ecc-backed BLS-style state authorization backend.

This backend is deliberately isolated from the default runtime until explicitly
selected.  The existing prototype runtime uses integer signatures; this module
provides a real pairing-backed backend with a compatible logical interface and
hex-serialized group objects.

API exposed:
  public_key(sk)
  state_message(t, C)
  delta_message(t0, t1, dC)
  sign(sk, msg) -> hex signature
  verify(pk, msg, sig_hex) -> bool
  add_signatures(sig_a, sig_b) -> hex signature

The backend uses py_ecc.optimized_bls12_381 directly.  It is not intended to be
a standards-compliant IETF BLS signature implementation; it is a protocol-level
pairing backend for SMFresh's state-message authorization.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from smfresh.crypto.hash import hash_time, hash_to_field


@dataclass(frozen=True)
class PyEccStatePublicKey:
    backend: str
    value_hex: str


@dataclass(frozen=True)
class PyEccStateSecretKey:
    backend: str
    value: int


def _load_curve():
    from py_ecc.optimized_bls12_381 import (
        G1,
        G2,
        Z1,
        add,
        curve_order,
        multiply,
        neg,
        normalize,
        pairing,
    )
    from py_ecc.optimized_bls12_381.optimized_curve import FQ, FQ2

    return {
        "G1": G1,
        "G2": G2,
        "Z1": Z1,
        "add": add,
        "curve_order": curve_order,
        "multiply": multiply,
        "neg": neg,
        "normalize": normalize,
        "pairing": pairing,
        "FQ": FQ,
        "FQ2": FQ2,
    }


def _fq_to_int(x: Any) -> int:
    if hasattr(x, "n"):
        return int(x.n)
    return int(x)


def _g1_to_hex(p: Any) -> str:
    c = _load_curve()
    x, y = c["normalize"](p)
    return f"{_fq_to_int(x):096x}{_fq_to_int(y):096x}"


def _g2_to_hex(p: Any) -> str:
    c = _load_curve()
    x, y = c["normalize"](p)
    # FQ2 coeffs are [c0, c1]
    return (
        f"{_fq_to_int(x.coeffs[0]):096x}{_fq_to_int(x.coeffs[1]):096x}"
        f"{_fq_to_int(y.coeffs[0]):096x}{_fq_to_int(y.coeffs[1]):096x}"
    )


def _hex_to_g1(s: str) -> Any:
    c = _load_curve()
    if len(s) != 192:
        raise ValueError("invalid G1 hex length")
    x = c["FQ"](int(s[:96], 16))
    y = c["FQ"](int(s[96:], 16))
    return (x, y, c["FQ"](1))


def _hex_to_g2(s: str) -> Any:
    c = _load_curve()
    if len(s) != 384:
        raise ValueError("invalid G2 hex length")
    x0 = int(s[:96], 16)
    x1 = int(s[96:192], 16)
    y0 = int(s[192:288], 16)
    y1 = int(s[288:], 16)
    return (c["FQ2"]([x0, x1]), c["FQ2"]([y0, y1]), c["FQ2"].one())


class PyEccPairingStateAuthBackend:
    """Pairing-backed state authorization backend.

    We encode a field message m as H(m)=m*G1 and sign as sigma=sk*H(m).
    Verification checks e(pk, H(m)) == e(G2, sigma), with pk=sk*G2.
    """

    name = "py-ecc-bls12-381-state-auth-v1"
    backend_id = name

    def __init__(self, secret: int = 17):
        c = _load_curve()
        self.curve_order = c["curve_order"]
        self.default_secret = int(secret) % self.curve_order or 1

    def secret_key(self, value: Any = None) -> PyEccStateSecretKey:
        if isinstance(value, PyEccStateSecretKey):
            return value
        if value is None:
            value = self.default_secret
        return PyEccStateSecretKey(self.name, int(value) % self.curve_order or 1)

    def public_key(self, sk: PyEccStateSecretKey) -> PyEccStatePublicKey:
        c = _load_curve()
        if sk.backend != self.name:
            raise ValueError("secret key backend mismatch")
        pk = c["multiply"](c["G2"], int(sk.value))
        return PyEccStatePublicKey(self.name, _g2_to_hex(pk))

    def state_message(self, timestamp: int, commitment: int) -> int:
        return (hash_time(int(timestamp)) + int(commitment)) % self.curve_order

    def delta_message(self, prev_timestamp: int, timestamp: int, delta_commitment: int) -> int:
        return (hash_time(int(timestamp)) - hash_time(int(prev_timestamp)) + int(delta_commitment)) % self.curve_order

    def _hash_to_g1(self, msg: int) -> Any:
        c = _load_curve()
        m = int(msg) % self.curve_order
        if m == 0:
            m = hash_to_field("SMFresh-PyEccStateAuth-Zero", msg) % self.curve_order or 1
        return c["multiply"](c["G1"], m)

    def sign(self, sk: PyEccStateSecretKey, message: int) -> str:
        c = _load_curve()
        sk = self.secret_key(sk)
        h = self._hash_to_g1(int(message))
        sig = c["multiply"](h, int(sk.value))
        return _g1_to_hex(sig)

    def add_signatures(self, sig_a: str, sig_b: str) -> str:
        c = _load_curve()
        return _g1_to_hex(c["add"](_hex_to_g1(sig_a), _hex_to_g1(sig_b)))

    def aggregate(self, old_sig: str, delta_sig: str, new_message: int | None = None) -> str:
        return self.add_signatures(old_sig, delta_sig)

    def verify(self, pk: PyEccStatePublicKey, message: int, sig_hex: str) -> bool:
        c = _load_curve()
        if pk.backend != self.name:
            return False
        try:
            pk_p = _hex_to_g2(pk.value_hex)
            sig = _hex_to_g1(sig_hex)
            h = self._hash_to_g1(int(message))
            # py_ecc optimized pairing signature is pairing(Q in G2, P in G1)
            return c["pairing"](pk_p, h) == c["pairing"](c["G2"], sig)
        except Exception:
            return False

    def setup_hash(self, pk: PyEccStatePublicKey) -> int:
        return hash_to_field("SMFresh-PyEccStateAuthBackend", {"backend": self.name, "pk": pk.value_hex})


def available() -> bool:
    try:
        _load_curve()
        return True
    except Exception:
        return False
