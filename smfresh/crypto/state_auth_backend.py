"""State-authorization backend interface for SMFresh freshness.

This module is deliberately compatible with the existing ``bls_auth.py`` used by
the protocol runtime.  The paper-level abstraction is BLS-style: messages are
field/group elements, signatures are linear in the signed message, and delta
signatures telescope into the current state authorization.

The default backend is a deterministic scalar analogue for protocol-flow
reproduction.  It is not a production BLS implementation, but it preserves the
API boundary needed to replace it with a py_ecc pairing backend later.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from smfresh.algebra.field import MOD, f
from smfresh.crypto.hash import hash_time, hash_to_field


@dataclass(frozen=True)
class StateAuthPublicKey:
    backend: str
    value: int


@dataclass(frozen=True)
class StateAuthSecretKey:
    backend: str
    value: int


@dataclass(frozen=True)
class StateAuthSignature:
    """Object-form signature used by backend-level tests/adapters.

    The runtime ``bls_auth.py`` uses integer signatures.  This object form is
    kept for backend-level compatibility and does not change the protocol-visible
    StateHeader/DeltaSignature objects.
    """

    backend: str
    message_digest: int
    sigma: int


class StateAuthorizationBackend(Protocol):
    name: str

    def public_key(self, sk: StateAuthSecretKey) -> StateAuthPublicKey:
        ...

    def state_message(self, timestamp: int, commitment: int) -> int:
        ...

    def delta_message(self, prev_timestamp: int, timestamp: int, delta_commitment: int) -> int:
        ...

    def sign(self, *args: Any, **kwargs: Any) -> Any:
        ...

    def verify(self, *args: Any, **kwargs: Any) -> bool:
        ...

    def setup_hash(self, pk: StateAuthPublicKey) -> int:
        ...


# Compatibility aliases introduced by later backend-alignment stages.
StateAuthBackend = StateAuthorizationBackend
StateAuthorizationSignature = StateAuthSignature
StateAuthorizationSecretKey = StateAuthSecretKey
StateAuthorizationPublicKey = StateAuthPublicKey


class ToyBLSStateAuthBackend:
    """Portable BLS-compatible scalar backend.

    Runtime call shape expected by ``bls_auth.py``:
      public_key(sk)
      state_message(t, C)
      delta_message(t0, t1, dC)
      sign(sk, msg) -> int
      verify(pk, msg, sig_int) -> bool
      setup_hash(pk) -> int

    Backend-test call shape also supported:
      sign(message_obj) -> StateAuthSignature
      verify(message_obj, StateAuthSignature) -> bool
    """

    name = "toy-bls-state-auth-v1"
    backend_id = name

    def __init__(self, secret: int | str = 17) -> None:
        try:
            self._default_secret = f(int(secret))
        except Exception:
            self._default_secret = hash_to_field("SMFresh-StateAuthSecret", str(secret)) or 17

    @property
    def backend(self) -> str:
        return self.name

    def secret_key(self, value: Any = None) -> StateAuthSecretKey:
        if isinstance(value, StateAuthSecretKey):
            return value
        if value is None:
            value = self._default_secret
        return StateAuthSecretKey(self.name, f(int(value)))

    def keygen(self) -> tuple[StateAuthSecretKey, StateAuthPublicKey]:
        sk = self.secret_key(self._default_secret)
        return sk, self.public_key(sk)

    def public_key(self, sk: StateAuthSecretKey) -> StateAuthPublicKey:
        if sk.backend != self.name:
            raise ValueError("secret key backend mismatch")
        return StateAuthPublicKey(self.name, f(sk.value))

    def state_message(self, timestamp: int, commitment: int) -> int:
        return (hash_time(int(timestamp)) + int(commitment)) % MOD

    def delta_message(self, prev_timestamp: int, timestamp: int, delta_commitment: int) -> int:
        return (hash_time(int(timestamp)) - hash_time(int(prev_timestamp)) + int(delta_commitment)) % MOD

    def _object_message(self, obj: Any) -> int:
        return hash_to_field("SMFresh-StateAuthObjectMessage", obj)

    def _sign_int(self, sk: StateAuthSecretKey, message: int) -> int:
        if sk.backend != self.name:
            raise ValueError("secret key backend mismatch")
        return (f(sk.value) * int(message)) % MOD

    def sign(self, *args: Any, **kwargs: Any) -> Any:
        """Sign either a runtime field message or an object message.

        Supported:
          sign(sk, message_int) -> int
          sign(message_obj) -> StateAuthSignature
          sign(message=..., sk=...)
        """

        if "message" in kwargs:
            message = kwargs["message"]
            sk = kwargs.get("sk", None)
            if sk is None:
                sk = self.secret_key()
            if isinstance(message, int):
                return self._sign_int(self.secret_key(sk), message)
            md = self._object_message(message)
            return StateAuthSignature(self.name, md, self._sign_int(self.secret_key(sk), md))

        if len(args) == 2:
            sk, message = args
            return self._sign_int(self.secret_key(sk), int(message))

        if len(args) == 1:
            message = args[0]
            md = self._object_message(message)
            sk = self.secret_key()
            return StateAuthSignature(self.name, md, self._sign_int(sk, md))

        raise TypeError("sign() expects (sk, message) or (message)")

    def verify(self, *args: Any, **kwargs: Any) -> bool:
        """Verify runtime integer signatures or object-form signatures.

        Supported:
          verify(pk, message_int, sig_int) -> bool
          verify(message_obj, StateAuthSignature) -> bool
        """

        if len(args) == 3:
            pk, message, sig = args
            if not isinstance(pk, StateAuthPublicKey) or pk.backend != self.name:
                return False
            return int(sig) % MOD == (int(pk.value) * int(message)) % MOD

        if len(args) == 2:
            message, sig_obj = args
            if not isinstance(sig_obj, StateAuthSignature):
                return False
            if sig_obj.backend != self.name:
                return False
            md = self._object_message(message)
            if sig_obj.message_digest != md:
                return False
            # Object-form signatures use the default public key.
            pk = self.public_key(self.secret_key())
            return int(sig_obj.sigma) % MOD == (int(pk.value) * int(md)) % MOD

        if {"pk", "message", "signature"} <= set(kwargs):
            return self.verify(kwargs["pk"], kwargs["message"], kwargs["signature"])
        if {"message", "sig"} <= set(kwargs):
            return self.verify(kwargs["message"], kwargs["sig"])

        raise TypeError("verify() expects (pk, message, sig) or (message, sig_obj)")

    def setup_hash(self, pk: StateAuthPublicKey) -> int:
        return hash_to_field("SMFresh-StateAuthBackend", {"backend": self.name, "pk": int(pk.value)})


# Compatibility class names used by different stages.
ToyLinearStateAuthBackend = ToyBLSStateAuthBackend
ToyStateAuthBackend = ToyBLSStateAuthBackend
ToyBLSBackend = ToyBLSStateAuthBackend
ToyStateAuthorizationBackend = ToyBLSStateAuthBackend


class PyEccBLSStateAuthBackend:
    """Interface placeholder for a real py_ecc BLS12-381 backend."""

    name = "py-ecc-bls12-381-state-auth"
    backend_id = name

    def __init__(self) -> None:
        raise RuntimeError(
            "PyEccBLSStateAuthBackend is an interface placeholder in this artifact; "
            "use ToyBLSStateAuthBackend for reproducible protocol-flow tests or "
            "implement py_ecc pairing operations behind this interface."
        )


PyEccBLSAdapter = PyEccBLSStateAuthBackend


def default_state_auth_backend() -> StateAuthorizationBackend:
    return ToyBLSStateAuthBackend()


def default_state_authorization_backend() -> StateAuthorizationBackend:
    return default_state_auth_backend()


def default_bls_backend() -> StateAuthorizationBackend:
    return default_state_auth_backend()
