"""Materialize real cryptographic objects for a paper-level SMFresh query VO."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable

from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.real_crypto_runtime import RealCryptoBackends
from smfresh.crypto.real_state_header import RealStateAuthority, RealStateHeader
from smfresh.crypto.real_logup_proof import RealLogUpExactKZGVO, materialize_demo_logup_exact_vo


@dataclass(frozen=True)
class RealHVCOpeningJSON:
    coord: int
    value: int
    point: int
    proof_hex: str
    commitment_hex: str
    layout_hash: str
    backend: str

    def to_json(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class RealQueryCryptoSidecar:
    state_header: RealStateHeader
    hvc_commitment_hex: str
    hvc_vector_length: int
    hvc_layout_hash: str
    hvc_openings: tuple[RealHVCOpeningJSON, ...]
    logup_exact: RealLogUpExactKZGVO
    setup_hash: int

    def to_json(self) -> dict:
        return {
            "state_header": self.state_header.to_json(),
            "hvc_commitment_hex": self.hvc_commitment_hex,
            "hvc_vector_length": int(self.hvc_vector_length),
            "hvc_layout_hash": self.hvc_layout_hash,
            "hvc_openings": [x.to_json() for x in self.hvc_openings],
            "logup_exact": self.logup_exact.to_json(),
            "setup_hash": int(self.setup_hash),
        }


def materialize_real_query_sidecar(
    backends: RealCryptoBackends,
    hvc_vector: Iterable[int],
    opening_coords: Iterable[int],
    layout_hash: str = "real-query-layout",
    epoch: int = 0,
) -> RealQueryCryptoSidecar:
    vector = [int(x) for x in hvc_vector]
    c = backends.hvc.commit(vector, layout_hash)

    openings = []
    for coord in opening_coords:
        op = backends.hvc.open(vector, layout_hash, int(coord))
        assert backends.hvc.verify(c, op)
        openings.append(
            RealHVCOpeningJSON(
                coord=int(coord),
                value=int(op.value),
                point=int(op.point),
                proof_hex=str(op.proof_hex),
                commitment_hex=str(c.commitment_hex),
                layout_hash=str(layout_hash),
                backend=backends.hvc.name,
            )
        )

    logup = materialize_demo_logup_exact_vo(backends.poly)
    setup_hash = hash_to_field(
        "SMFresh-RealQueryCryptoSetup",
        {
            "state_auth": backends.state_auth.name,
            "hvc": backends.hvc.name,
            "poly": backends.poly.name,
            "trusted_setup": str(backends.trusted_setup_path),
        },
    )

    auth = RealStateAuthority(secret=23)
    header = auth.sign_header(
        int(epoch),
        hash_to_field("SMFresh-RealHVCCommitmentDigest", c.commitment_hex),
        setup_hash,
    )
    assert auth.verify_header(header)

    return RealQueryCryptoSidecar(
        state_header=header,
        hvc_commitment_hex=c.commitment_hex,
        hvc_vector_length=len(vector),
        hvc_layout_hash=str(layout_hash),
        hvc_openings=tuple(openings),
        logup_exact=logup,
        setup_hash=setup_hash,
    )
