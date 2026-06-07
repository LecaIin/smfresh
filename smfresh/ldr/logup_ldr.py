"""Plain HVC-LogUpLDR state skeleton.

This stage builds and updates semantic buckets.  Dynamic updates are applied
sparsely: only buckets touched by an authorized batch are changed, and the
caller receives element-level bucket deltas for the LogUp/HVC layers.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from smfresh.graph.model import Graph
from smfresh.graph.updates import Batch, Op, apply_batch, apply_op
from smfresh.algebra.logup import characteristic
from smfresh.algebra.poly import Poly
from smfresh.ldr.buckets import (
    BucketMap,
    active_bucket,
    build_buckets,
    in_key,
    lab_key,
    out_key,
)


BucketElementDelta = tuple[str, int, int]  # (bucket_key, vertex_id, sign)


@dataclass
class LDRState:
    epoch: int
    graph: Graph
    buckets: BucketMap
    characteristic_cache: dict[str, Poly] = field(default_factory=dict)

    @classmethod
    def from_graph(cls, g: Graph, epoch: int = 0) -> "LDRState":
        h = g.copy()
        return cls(epoch=epoch, graph=h, buckets=build_buckets(h))

    def rebuild(self) -> None:
        self.buckets = build_buckets(self.graph)
        self.characteristic_cache.clear()

    def bucket_characteristic(self, key: str) -> Poly:
        """Return chi_B for one active bucket, caching it within the epoch.

        The protocol still uses the same characteristic polynomial.  The cache
        only avoids rebuilding the same large bucket polynomial for every CPCT
        prefix node that references that bucket.
        """

        key_s = str(key)
        got = self.characteristic_cache.get(key_s)
        if got is None:
            members = active_bucket(self.buckets, key_s)
            if len(members) >= 256:
                print(f"[polycache] build bucket chi key={key_s} size={len(members)}", flush=True)
            got = characteristic(members)
            self.characteristic_cache[key_s] = got
        return got

    def _add_bucket_value(self, key: str, value: int, out: list[BucketElementDelta]) -> None:
        vals = self.buckets.setdefault(key, set())
        if value not in vals:
            vals.add(value)
            self.characteristic_cache.pop(str(key), None)
            out.append((key, int(value), +1))

    def _del_bucket_value(self, key: str, value: int, out: list[BucketElementDelta]) -> None:
        vals = self.buckets.get(key)
        if vals is not None and value in vals:
            vals.remove(value)
            self.characteristic_cache.pop(str(key), None)
            out.append((key, int(value), -1))

    def _apply_sparse_op(self, op: Op, out: list[BucketElementDelta]) -> None:
        """Apply one op while emitting only the touched bucket-element deltas."""

        g = self.graph

        if op.typ == "add_v":
            v, label = op.args
            v = int(v)
            label = str(label)
            old_label = g.lab.get(v)
            if old_label is None:
                self._add_bucket_value(lab_key(label), v, out)
            elif old_label != label:
                # The current update model does not normally relabel active
                # vertices, but keep the bucket state correct if a caller does.
                self._del_bucket_value(lab_key(old_label), v, out)
                self._add_bucket_value(lab_key(label), v, out)
                for w in list(g.out.get(v, ())):
                    self._del_bucket_value(in_key(w, old_label), v, out)
                    self._add_bucket_value(in_key(w, label), v, out)
                for u in list(g.inn.get(v, ())):
                    self._del_bucket_value(out_key(u, old_label), v, out)
                    self._add_bucket_value(out_key(u, label), v, out)
            apply_op(g, op)
            return

        if op.typ == "del_v":
            (v,) = op.args
            v = int(v)
            if v not in g.lab:
                return
            label_v = g.label(v)
            # Remove all edge-induced memberships before deleting the vertex.
            for w in list(g.out.get(v, ())):
                label_w = g.label(w)
                self._del_bucket_value(out_key(v, label_w), w, out)
                self._del_bucket_value(in_key(w, label_v), v, out)
            for u in list(g.inn.get(v, ())):
                label_u = g.label(u)
                self._del_bucket_value(out_key(u, label_v), v, out)
                self._del_bucket_value(in_key(v, label_u), u, out)
            self._del_bucket_value(lab_key(label_v), v, out)
            apply_op(g, op)
            return

        if op.typ == "add_e":
            src, dst = (int(op.args[0]), int(op.args[1]))
            # Graph.add_e can implicitly create unlabeled vertices.  The paper
            # workloads use existing vertices, but keep the sparse path robust.
            if src not in g.lab:
                self._add_bucket_value(lab_key("U"), src, out)
            if dst not in g.lab:
                self._add_bucket_value(lab_key("U"), dst, out)
            if not g.has_e(src, dst):
                src_label = g.lab.get(src, "U")
                dst_label = g.lab.get(dst, "U")
                self._add_bucket_value(out_key(src, dst_label), dst, out)
                self._add_bucket_value(in_key(dst, src_label), src, out)
            apply_op(g, op)
            return

        if op.typ == "del_e":
            src, dst = (int(op.args[0]), int(op.args[1]))
            if g.has_e(src, dst):
                src_label = g.label(src)
                dst_label = g.label(dst)
                self._del_bucket_value(out_key(src, dst_label), dst, out)
                self._del_bucket_value(in_key(dst, src_label), src, out)
            apply_op(g, op)
            return

        raise ValueError(f"unknown op type: {op.typ}")

    def apply_sparse(self, batch: Batch) -> list[BucketElementDelta]:
        """Apply a batch without rebuilding the whole bucket map."""

        deltas: list[BucketElementDelta] = []
        for op in batch.ops:
            self._apply_sparse_op(op, deltas)
        self.epoch = batch.epoch
        return deltas

    def apply(self, batch: Batch) -> None:
        """Compatibility path; use sparse updates for ordinary dynamic epochs."""

        self.apply_sparse(batch)

    def bucket(self, key: str) -> set[int]:
        return active_bucket(self.buckets, key)

    def digest_coord_count(self, logup_m: int) -> int:
        return len(self.buckets) * logup_m
