"""Timestamp-bound BLS-style state authorization.

This module is now backend-based.  The protocol-visible objects remain
``StateHeader`` and ``DeltaSignature``; the implementation of sign/verify is
provided by a ``StateAuthorizationBackend``.  The default backend is the same
linear scalar analogue used by the artifact prototype, while the API boundary is
ready for a real py_ecc pairing implementation.
"""

from __future__ import annotations

from dataclasses import dataclass

from smfresh.algebra.field import MOD, f
from smfresh.crypto.state_auth_backend import (
    StateAuthPublicKey,
    StateAuthSecretKey,
    StateAuthorizationBackend,
    default_state_auth_backend,
)


@dataclass(frozen=True)
class StateHeader:
    """State header included in the query VO."""

    timestamp: int
    commitment: int
    sigma: int

    def as_tuple(self) -> tuple[int, int, int]:
        return (int(self.timestamp), int(self.commitment), int(self.sigma))


@dataclass(frozen=True)
class DeltaSignature:
    prev_timestamp: int
    timestamp: int
    delta_commitment: int
    sigma_delta: int


class BulletinBoard:
    """Authenticated non-rollback latest-timestamp interface."""

    def __init__(self) -> None:
        self._latest: int | None = None

    def publish(self, timestamp: int) -> None:
        timestamp = int(timestamp)
        if self._latest is not None and timestamp < self._latest:
            raise ValueError("bulletin board is non-rollbackable")
        self._latest = timestamp

    def latest(self) -> int:
        if self._latest is None:
            raise ValueError("latest timestamp is not published")
        return self._latest


class StateAuthority:
    """DO-side signer and RP-side verifier for state headers."""

    field_mod = MOD

    def __init__(self, sk: int, backend: StateAuthorizationBackend | None = None) -> None:
        self.backend = backend or default_state_auth_backend()
        self.sk_obj = StateAuthSecretKey(self.backend.name, f(sk))
        if self.sk_obj.value == 0:
            raise ValueError("secret key must be nonzero")
        self.pk_obj: StateAuthPublicKey = self.backend.public_key(self.sk_obj)
        self.sk = self.sk_obj.value
        self.pk = self.pk_obj.value
        self.backend_name = self.backend.name

    @staticmethod
    def state_message(timestamp: int, commitment: int) -> int:
        return default_state_auth_backend().state_message(timestamp, commitment)

    @staticmethod
    def delta_message(prev_timestamp: int, timestamp: int, delta_commitment: int) -> int:
        return default_state_auth_backend().delta_message(prev_timestamp, timestamp, delta_commitment)

    def setup_hash(self) -> int:
        return self.backend.setup_hash(self.pk_obj)

    def sign_message(self, msg: int) -> int:
        return self.backend.sign(self.sk_obj, int(msg))

    def sign_initial(self, timestamp: int, commitment: int) -> StateHeader:
        msg = self.backend.state_message(timestamp, commitment)
        return StateHeader(int(timestamp), f(commitment), self.sign_message(msg))

    def sign_delta(self, prev_timestamp: int, timestamp: int, delta_commitment: int) -> DeltaSignature:
        msg = self.backend.delta_message(prev_timestamp, timestamp, delta_commitment)
        return DeltaSignature(int(prev_timestamp), int(timestamp), f(delta_commitment), self.sign_message(msg))

    def verify_delta_signature(self, delta: DeltaSignature) -> bool:
        msg = self.backend.delta_message(delta.prev_timestamp, delta.timestamp, delta.delta_commitment)
        return self.backend.verify(self.pk_obj, msg, delta.sigma_delta)

    def aggregate_delta(self, prev: StateHeader, delta: DeltaSignature) -> StateHeader:
        if int(prev.timestamp) != int(delta.prev_timestamp):
            raise ValueError("delta does not extend the previous header")
        commitment = (int(prev.commitment) + int(delta.delta_commitment)) % MOD
        sigma = (int(prev.sigma) + int(delta.sigma_delta)) % MOD
        return StateHeader(int(delta.timestamp), commitment, sigma)

    def verify_signature(self, header: StateHeader) -> bool:
        msg = self.backend.state_message(header.timestamp, header.commitment)
        return self.backend.verify(self.pk_obj, msg, header.sigma)

    def verify_fresh_header(self, header: StateHeader, bulletin: BulletinBoard) -> bool:
        return int(header.timestamp) == bulletin.latest() and self.verify_signature(header)
