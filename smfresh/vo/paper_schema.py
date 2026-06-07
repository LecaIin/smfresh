from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PaperStateHeaderVO:
    timestamp: int
    hvc_commitment: str
    authorization: str
    setup_hash: str


@dataclass(frozen=True)
class PaperHVCOpeningVO:
    bucket_key: str
    rho_index: int
    coordinate: int
    digest_value: int
    opening_proof: str


@dataclass(frozen=True)
class PaperRemainderVO:
    bucket_key: str
    commitment: str
    degree_bound: int
    eval_openings: tuple[Any, ...] = field(default_factory=tuple)
    derivative_openings: tuple[Any, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class PaperExactChildSetVO:
    prefix: tuple[int, ...]
    next_query_vertex: int
    required_bucket_keys: tuple[str, ...]
    C_t: tuple[int, ...]
    U_t: tuple[int, ...]
    I_t: tuple[int, ...]
    remainders: tuple[PaperRemainderVO, ...]
    digest_consistency_rows: tuple[Any, ...]
    bezout_witnesses: tuple[Any, ...]
    identity_proof: Any


@dataclass(frozen=True)
class PaperCPCTNodeVO:
    node_id: str
    prefix: tuple[int, ...]
    status: str
    exact_child_set_vo: PaperExactChildSetVO | None = None
    children: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class PaperSessionBindingVO:
    query_hash: str
    semantic_hash: str
    plan_hash: str
    setup_hash: str
    layout_hash: str
    opening_hash: str
    session_hash: str


@dataclass(frozen=True)
class PaperQueryVO:
    state_header: PaperStateHeaderVO
    hvc_openings: tuple[PaperHVCOpeningVO, ...]
    cpct_nodes: tuple[PaperCPCTNodeVO, ...]
    result_binding: Any
    session_binding: PaperSessionBindingVO
