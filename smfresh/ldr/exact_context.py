"""Context-aware checks for LogUp exact child-set proofs.

This module collects policy checks that the paper treats as verifier-side
preconditions: required buckets are locally derived, C_t/U_t/I_t satisfy the
injective split relation, and degree-bounded committed witnesses respect setup.
"""

from __future__ import annotations

from typing import Any, Iterable

from smfresh.ldr.proof_policy import (
    assert_degree_policy,
    assert_required_buckets_match,
    assert_split_policy,
)
from smfresh.protocol.proof_context import ProofContext


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return getattr(obj, name, default)


def assert_exact_child_context(
    proof: Any,
    local_required_buckets: Iterable[Any],
    ctx: ProofContext,
) -> None:
    """Check paper-level context before exact-proof verification."""

    claimed_required = _get(proof, "required_bucket_keys", _get(proof, "required_buckets", ()))
    assert_required_buckets_match(local_required_buckets, claimed_required)

    C_t = _get(proof, "C_t", _get(proof, "c_set", ()))
    U_t = _get(proof, "U_t", _get(proof, "u_set", ()))
    I_t = _get(proof, "I_t", _get(proof, "i_set", None))
    if I_t is None:
        I_t = list(C_t) + list(U_t)

    assert_split_policy(C_t, U_t, I_t)
    assert_degree_policy(proof, ctx.security_params)


def exact_context_digest(proof: Any, ctx: ProofContext) -> str:
    """Return the context digest used to bind exact proofs into sessions."""

    from smfresh.crypto.domain import Domain, hash_domain

    return hash_domain(
        Domain.EXACT_CHILD,
        {
            "required": tuple(str(x) for x in _get(proof, "required_bucket_keys", ())),
            "C_t": tuple(int(x) for x in _get(proof, "C_t", _get(proof, "c_set", ()))),
            "U_t": tuple(int(x) for x in _get(proof, "U_t", _get(proof, "u_set", ()))),
            "setup": str(ctx.setup_hash),
            "layout": str(ctx.layout_hash),
            "rho": str(ctx.rho_hash),
        },
    )
