"""Paper-aligned proof-object containers for SMFresh VOs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from smfresh.algebra.poly import Poly

Embedding = tuple[tuple[int, int], ...]
NodeStatus = Literal["live", "pruned", "match"]


@dataclass(frozen=True)
class BucketOpeningVO:
    """HVC-authenticated LogUp digest vector for one required bucket."""

    key: str
    digest_values: tuple[int, ...]
    hvc_indices: tuple[int, ...] = ()


@dataclass(frozen=True)
class PolyCommitmentVO:
    """Paper-facing polynomial commitment handle.

    ``value`` is the prototype commitment value.  A real KZG backend can replace
    this with a group element while keeping the same VO shape.
    """

    value: int
    degree_bound: int
    backend: str
    domain: str


@dataclass(frozen=True)
class PolyOpeningVO:
    """Opening proof for a committed polynomial evaluation."""

    commitment: int
    point: int
    value: int
    kind: str
    proof: int
    backend: str
    domain: str


@dataclass(frozen=True)
class RemainderVO:
    """Degree-bounded committed remainder polynomial witness."""

    key: str
    degree_bound: int
    commitment: int
    poly: Poly
    commitment_vo: PolyCommitmentVO | None = None


@dataclass(frozen=True)
class RemainderOpeningVO:
    """Openings of a committed remainder polynomial and its derivative."""

    key: str
    rho: int
    chi_value: int
    derivative_value: int
    log_derivative: int
    chi_opening: PolyOpeningVO | None = None
    derivative_opening: PolyOpeningVO | None = None


@dataclass(frozen=True)
class DigestConsistencyVO:
    """Digest-level relation D_B = D_I + D_T for one bucket component."""

    key: str
    rho: int
    bucket_digest: int
    intersection_digest: int
    remainder_digest: int
    remainder_commitment: int = 0


@dataclass(frozen=True)
class PolynomialIdentityProofVO:
    """Committed-polynomial identity proof.

    Used by the B\'ezout no-common-remainder check to bind the identity
    $\sum_i W_i(X)\chi_{T_i}(X)=1$ to the same committed remainder
    polynomials and witness commitments.
    """

    backend: str
    domain: str
    statement: str
    target: int
    remainder_commitments: tuple[int, ...]
    witness_commitments: tuple[int, ...]
    degree_bounds: tuple[int, ...]
    proof: int


@dataclass(frozen=True)
class BezoutVO:
    """Bézout witnesses proving empty common remainder intersection."""

    witness_commitments: tuple[int, ...]
    witnesses: tuple[Poly, ...]
    witness_commitment_vos: tuple[PolyCommitmentVO, ...] = ()
    identity_proof: PolynomialIdentityProofVO | None = None


@dataclass(frozen=True)
class ExactChildSetVO:
    """Node-level exact child-set proof object."""

    prefix: tuple[tuple[int, int], ...]
    next_u: int
    c_set: tuple[int, ...]
    u_set: tuple[int, ...]
    required_buckets: tuple[str, ...]
    bucket_openings: tuple[BucketOpeningVO, ...] = ()
    remainders: tuple[RemainderVO, ...] = ()
    remainder_openings: tuple[RemainderOpeningVO, ...] = ()
    digest_consistency: tuple[DigestConsistencyVO, ...] = ()
    bezout: BezoutVO | None = None


@dataclass(frozen=True)
class CPCTNodeVO:
    """Paper-facing CPCT node representation."""

    status: NodeStatus
    prefix: tuple[tuple[int, int], ...]
    next_u: int | None = None
    exact_child_set: ExactChildSetVO | None = None
    children: tuple["CPCTNodeVO", ...] = ()


@dataclass(frozen=True)
class ResultBindingVO:
    """Returned result set and verified MatchNode set binding."""

    returned_results: tuple[Embedding, ...]
    verified_match_nodes: tuple[Embedding, ...] = ()


@dataclass(frozen=True)
class SessionBindingVO:
    """Transcript hashes bound to a non-interactive query VO."""

    query_hash: int
    plan_hash: int
    layout_hash: int
    setup_hash: int
    opening_hash: int
    semantic_hash: int
    session_hash: int


@dataclass(frozen=True)
class QueryProofVO:
    """Full paper-level query proof envelope."""

    header: Any
    root: CPCTNodeVO
    result_binding: ResultBindingVO
    session_binding: SessionBindingVO
    hvc_openings: tuple[BucketOpeningVO, ...] = field(default_factory=tuple)
