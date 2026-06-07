"""Canonical hashing helpers used for state and query binding.

The implementation keeps hashing deterministic across DO/CS/RP modules.  Group
hashes are represented as scalar-field values in the prototype; the paper-level
scheme interprets them as hash-to-group outputs.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from smfresh.algebra.field import MOD


def canonical_bytes(obj: Any) -> bytes:
    """Serialize Python protocol objects deterministically."""

    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_to_field(tag: str, obj: Any) -> int:
    msg = tag.encode("utf-8") + b":" + canonical_bytes(obj)
    return int.from_bytes(sha256(msg), "big") % MOD


def hash_time(t: int) -> int:
    """Prototype hash-to-G1 for timestamps, represented in the scalar field."""

    return hash_to_field("SMFresh-time", int(t))


def hash_session(q_repr: Any, header_repr: Any) -> int:
    return hash_to_field("SMFresh-session", {"q": q_repr, "hdr": header_repr})
