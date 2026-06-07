"""Policy checks for LogUp exact child-set proof objects.

These checks make implicit paper assumptions explicit:
- required buckets are RP-derived and must match the node proof;
- C_t and U_t are explicit;
- I_t must be exactly C_t union U_t;
- remainder and Bezout witnesses must respect public degree bounds.
"""

from __future__ import annotations

from typing import Any, Iterable

from smfresh.crypto.security_params import SecurityParams


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return getattr(obj, name, default)


def assert_split_policy(C_t: Iterable[int], U_t: Iterable[int], I_t: Iterable[int]) -> None:
    c = set(int(x) for x in C_t)
    u = set(int(x) for x in U_t)
    i = set(int(x) for x in I_t)
    if c & u:
        raise ValueError("C_t and U_t are not disjoint")
    if c | u != i:
        raise ValueError("I_t is not exactly C_t union U_t")


def assert_required_buckets_match(local_required: Iterable[Any], claimed_required: Iterable[Any]) -> None:
    a = tuple(str(x) for x in local_required)
    b = tuple(str(x) for x in claimed_required)
    if a != b:
        raise ValueError("required bucket sequence mismatch")


def assert_degree_policy(exact_vo: Any, params: SecurityParams | None = None) -> None:
    params = params or SecurityParams()

    remainders = _get(exact_vo, "remainders", ())
    for r in remainders:
        deg = int(_get(r, "degree", _get(r, "degree_bound", 0)))
        params.check_remainder_degree(deg)

    bezout = _get(exact_vo, "bezout_vo", _get(exact_vo, "bezout", None))
    if bezout is not None:
        witnesses = _get(bezout, "witnesses", _get(bezout, "witness_commitments", ()))
        for w in witnesses:
            deg = int(_get(w, "degree", _get(w, "degree_bound", 0)))
            params.check_bezout_degree(deg)
