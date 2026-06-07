"""Real pairing-backed state-header authorization for SMFresh.

This module deploys the freshness layer with the py_ecc backend introduced in
Stage 53-58.  It mirrors the paper's state authorization path:

  StateHeader_k = (epoch, C_k^LDR, setup_hash, sigma_k)
  DeltaSignature_k signs the transition message
  RP verifies StateHeader_k with the DO public key

The existing toy runtime remains available, but this module is the real-crypto
state-header object used by real deployment scripts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.real_bls_backend import PyEccPairingStateAuthBackend


@dataclass(frozen=True)
class RealStateHeader:
    epoch: int
    commitment_digest: int
    setup_hash: int
    public_key_hex: str
    signature_hex: str
    backend: str = "py-ecc-bls12-381-state-auth-v1"

    def to_json(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class RealDeltaAuthorization:
    prev_epoch: int
    epoch: int
    delta_commitment: int
    public_key_hex: str
    signature_hex: str
    backend: str = "py-ecc-bls12-381-state-auth-v1"

    def to_json(self) -> dict:
        return asdict(self)


class RealStateAuthority:
    """DO/RP state authorization helper over py_ecc pairings."""

    def __init__(self, secret: int = 17):
        self.backend = PyEccPairingStateAuthBackend(secret=secret)
        self.sk = self.backend.secret_key(secret)
        self.pk = self.backend.public_key(self.sk)

    def sign_header(self, epoch: int, commitment_digest: int, setup_hash: int) -> RealStateHeader:
        msg = self.backend.state_message(
            int(epoch),
            hash_to_field(
                "SMFresh-RealStateHeaderCommitment",
                {"commitment_digest": int(commitment_digest), "setup_hash": int(setup_hash)},
            ),
        )
        sig = self.backend.sign(self.sk, msg)
        return RealStateHeader(
            epoch=int(epoch),
            commitment_digest=int(commitment_digest),
            setup_hash=int(setup_hash),
            public_key_hex=self.pk.value_hex,
            signature_hex=sig,
            backend=self.backend.name,
        )

    def verify_header(self, header: RealStateHeader) -> bool:
        msg = self.backend.state_message(
            int(header.epoch),
            hash_to_field(
                "SMFresh-RealStateHeaderCommitment",
                {
                    "commitment_digest": int(header.commitment_digest),
                    "setup_hash": int(header.setup_hash),
                },
            ),
        )
        pk_type = type(self.pk)
        pk = pk_type(header.backend, header.public_key_hex)
        return self.backend.verify(pk, msg, header.signature_hex)

    def sign_delta(self, prev_epoch: int, epoch: int, delta_commitment: int) -> RealDeltaAuthorization:
        msg = self.backend.delta_message(int(prev_epoch), int(epoch), int(delta_commitment))
        sig = self.backend.sign(self.sk, msg)
        return RealDeltaAuthorization(
            prev_epoch=int(prev_epoch),
            epoch=int(epoch),
            delta_commitment=int(delta_commitment),
            public_key_hex=self.pk.value_hex,
            signature_hex=sig,
            backend=self.backend.name,
        )

    def verify_delta(self, delta: RealDeltaAuthorization) -> bool:
        msg = self.backend.delta_message(
            int(delta.prev_epoch),
            int(delta.epoch),
            int(delta.delta_commitment),
        )
        pk_type = type(self.pk)
        pk = pk_type(delta.backend, delta.public_key_hex)
        return self.backend.verify(pk, msg, delta.signature_hex)
