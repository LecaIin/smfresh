"""Top-level VO containers for query verification.

The query VO is non-interactive: the CS returns the state header, the CPCT
structure, all HVC bucket openings needed by node-level exact proofs, and the
query/session binding hashes.  The RP verifies the header first, checks the VO
binding, authenticates bucket digest openings under that header's commitment,
and then verifies CPCT coverage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from smfresh.cpct.node import CPCTProof
from smfresh.crypto.bls_auth import StateHeader
from smfresh.crypto.kzg_hvc import HVCBucketOpening


@dataclass
class QueryVO:
    """Non-interactive query VO returned by the CS."""

    header: StateHeader
    cpct: CPCTProof
    hvc_openings: dict[str, HVCBucketOpening] = field(default_factory=dict)

    # Protocol transcript binding.  These are recomputed by the RP and reject
    # accidental or malicious mix-and-match of query/order/layout/openings.
    query_hash: int = 0
    plan_hash: int = 0
    layout_hash: int = 0
    setup_hash: int = 0
    opening_hash: int = 0
    semantic_hash: int = 0
    session_hash: int = 0
