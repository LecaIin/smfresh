from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, is_dataclass
from typing import Any


class Domain:
    """Domain-separation labels used by the SMFresh protocol.

    The labels mirror the paper-level objects: state authorization, HVC
    openings, polynomial witnesses, exact child-set proofs, CPCT plan
    binding, and query-session binding.
    """

    STATE_INIT = "SMFresh:StateHeader:Init:v1"
    STATE_DELTA = "SMFresh:StateHeader:Delta:v1"
    UPDATE_RECEIPT = "SMFresh:UpdateReceipt:v1"

    HVC_LAYOUT = "SMFresh:HVC:Layout:v1"
    HVC_COMMIT = "SMFresh:HVC:Commit:v1"
    HVC_OPEN = "SMFresh:HVC:Open:v1"

    POLY_COMMIT = "SMFresh:PolyCommit:v1"
    POLY_OPEN_EVAL = "SMFresh:PolyOpen:Eval:v1"
    POLY_OPEN_DERIV = "SMFresh:PolyOpen:Derivative:v1"
    POLY_IDENTITY = "SMFresh:PolyIdentity:v1"

    LOGUP_DIGEST = "SMFresh:LogUp:Digest:v1"
    EXACT_CHILD = "SMFresh:ExactChildSet:v1"

    QUERY = "SMFresh:Query:v1"
    CANONICAL_PLAN = "SMFresh:CanonicalPlan:v1"
    CPCT_NODE = "SMFresh:CPCT:Node:v1"
    RESULT_BINDING = "SMFresh:ResultBinding:v1"
    SESSION = "SMFresh:QuerySession:v1"


def _normalize(obj: Any) -> Any:
    if is_dataclass(obj):
        return _normalize(asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _normalize(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (list, tuple)):
        return [_normalize(v) for v in obj]
    if isinstance(obj, set):
        return sorted(_normalize(v) for v in obj)
    if isinstance(obj, bytes):
        return obj.hex()
    if hasattr(obj, "__dict__"):
        return _normalize(vars(obj))
    return obj


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(_normalize(obj), sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_domain(domain: str, *objs: Any) -> str:
    h = hashlib.sha256()
    h.update(domain.encode("utf-8"))
    h.update(b"\x00")
    for obj in objs:
        h.update(canonical_bytes(obj))
        h.update(b"\x00")
    return h.hexdigest()
