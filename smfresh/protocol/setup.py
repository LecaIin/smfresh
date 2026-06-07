"""Protocol setup descriptor for SMFresh.

The paper's setup fixes the graph/query semantics, encoding domain, LogUp
points, HVC coordinate layout, and cryptographic backend choices.  This module
collects those public choices into a compact setup descriptor.  It is not a new
proof object; it is the code-level analogue of the setup section and helps keep
runtime, VO binding, and update receipts aligned.
"""

from __future__ import annotations

from dataclasses import dataclass

from smfresh.algebra.field import enc_id, sample_rhos
from smfresh.crypto.hash import hash_to_field
from smfresh.crypto.backend_registry import BackendRegistry
from smfresh.protocol.semantics import semantics_id
from smfresh.graph.model import Graph
from smfresh.graph.timegraph import make_time_graph
from smfresh.ldr.buckets import bucket_layout_keys


@dataclass(frozen=True)
class SMFreshSetup:
    semantics: str
    labels: tuple[str, ...]
    layout_keys: tuple[str, ...]
    rhos: tuple[int, ...]
    hvc_backend: str
    poly_backend: str
    auth_backend: str
    logup_m: int
    backend_registry_hash: int = 0

    def hash(self) -> int:
        return hash_to_field(
            "SMFresh-PublicSetup",
            {
                "semantics": self.semantics,
                "labels": list(self.labels),
                "layout_keys": list(self.layout_keys),
                "rhos": list(self.rhos),
                "hvc_backend": self.hvc_backend,
                "poly_backend": self.poly_backend,
                "auth_backend": self.auth_backend,
                "backend_registry_hash": int(self.backend_registry_hash),
                "logup_m": self.logup_m,
            },
        )


def build_setup(g: Graph, labels: list[str] | tuple[str, ...] | None, logup_m: int, time_edges: int, layout_epochs: int = 0) -> SMFreshSetup:
    labs = tuple(str(x) for x in (labels or sorted({str(v) for v in g.lab.values()})))
    h = g.copy()
    for ep in range(layout_epochs + 1):
        h.merge(make_time_graph(ep, time_edges))
    keys = bucket_layout_keys(h, labels=list(labs))
    used = {enc_id(v) for v in g.lab}
    rhos = sample_rhos(int(logup_m), used_values=used)
    reg = BackendRegistry.default()
    return SMFreshSetup(
        semantics=semantics_id(),
        backend_registry_hash=reg.hash(),
        labels=labs,
        layout_keys=tuple(keys),
        rhos=tuple(int(r) for r in rhos),
        hvc_backend=reg.hvc_backend,
        poly_backend=reg.poly_commit_backend,
        auth_backend=reg.state_auth_backend,
        logup_m=int(logup_m),
    )
