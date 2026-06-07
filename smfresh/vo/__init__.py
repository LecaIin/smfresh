"""Verification-object construction and verification.

The package initializer is intentionally lazy.  Some lower-level modules
(``smfresh.ldr.exact``) import paper-level VO dataclasses, while top-level
``QueryVO`` imports CPCT objects; eager imports here would create a circular
import during CPCT/LogUp initialization.
"""

__all__ = [
    "QueryVO",
    "build_query_vo",
    "collect_bucket_keys",
    "FullVerificationReport",
    "verify_query_vo",
]


def __getattr__(name):
    if name == "QueryVO":
        from .types import QueryVO
        return QueryVO
    if name in {"build_query_vo", "collect_bucket_keys"}:
        from .builder import build_query_vo, collect_bucket_keys
        return {"build_query_vo": build_query_vo, "collect_bucket_keys": collect_bucket_keys}[name]
    if name in {"FullVerificationReport", "verify_query_vo"}:
        from .verifier import FullVerificationReport, verify_query_vo
        return {"FullVerificationReport": FullVerificationReport, "verify_query_vo": verify_query_vo}[name]
    raise AttributeError(name)
