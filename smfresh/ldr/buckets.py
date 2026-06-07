"""Bucket schema and semantic child-set derivation for HVC-LogUpLDR."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from smfresh.graph.model import Graph
from smfresh.graph.query import Query

BucketMap = dict[str, set[int]]
Prefix = Mapping[int, int]


def lab_key(label: str) -> str:
    return f"LAB:{label}"


def out_key(v: int, label: str) -> str:
    return f"OUT:{v}:{label}"


def in_key(v: int, label: str) -> str:
    return f"IN:{v}:{label}"


def parse_key(key: str) -> tuple[str, tuple[str, ...]]:
    parts = key.split(":")
    return parts[0], tuple(parts[1:])


def build_buckets(g: Graph) -> BucketMap:
    """Build LAB/OUT/IN buckets from the current graph state.

    Business and system records are both included. Query-time matching later
    filters through query labels and prefixes; freshness uses the unified state.
    """

    bkt: BucketMap = {}

    def add(key: str, v: int) -> None:
        bkt.setdefault(key, set()).add(v)

    for v, label in g.lab.items():
        add(lab_key(label), v)

    for src, dst in g.iter_edges():
        dst_lab = g.label(dst)
        src_lab = g.label(src)
        add(out_key(src, dst_lab), dst)
        add(in_key(dst, src_lab), src)

    return bkt


def active_bucket(bkt: BucketMap, key: str) -> set[int]:
    return set(bkt.get(key, set()))


def required_buckets(q: Query, prefix: Prefix, next_u: int) -> list[str]:
    """Derive required bucket keys locally from ``q`` and the current prefix.

    Direction buckets are already partitioned by the target label.  Hence, once
    at least one direction-sensitive edge constraint to an already matched query
    vertex exists, the label predicate is semantically implied by every required
    OUT/IN bucket and the standalone ``LAB`` bucket would be redundant.  We use
    ``LAB`` only for the seed/no-adjacent-prefix case; otherwise the exact child
    set is defined by the required direction buckets alone.  This keeps the
    candidate semantics unchanged while avoiding redundant large-label-bucket
    proofs at non-seed CPCT nodes.
    """

    if q.lab is None:
        raise ValueError("query labels are required")
    want = q.lab[next_u]
    direction_keys: list[str] = []

    for u, v in sorted(prefix.items()):
        for a, b in q.edges:
            if a == u and b == next_u:
                direction_keys.append(out_key(v, want))
            elif a == next_u and b == u:
                direction_keys.append(in_key(v, want))

    if direction_keys:
        return direction_keys
    return [lab_key(want)]


def raw_intersection(bkt: BucketMap, keys: list[str]) -> set[int]:
    if not keys:
        return set()
    # Intersections are order-independent.  Starting from the smallest bucket
    # is semantically identical but sharply reduces intermediate set sizes.
    ordered = sorted((str(k) for k in keys), key=lambda k: len(bkt.get(k, set())))
    cur = active_bucket(bkt, ordered[0])
    for key in ordered[1:]:
        cur &= active_bucket(bkt, key)
        if not cur:
            break
    return cur


def used(prefix: Prefix) -> set[int]:
    return set(prefix.values())


def child_values(bkt: BucketMap, q: Query, prefix: Prefix, next_u: int, injective: bool = True) -> set[int]:
    keys = required_buckets(q, prefix, next_u)
    vals = raw_intersection(bkt, keys)
    if injective:
        vals -= used(prefix)
    return vals


def used_intersection(bkt: BucketMap, q: Query, prefix: Prefix, next_u: int) -> set[int]:
    keys = required_buckets(q, prefix, next_u)
    return raw_intersection(bkt, keys) & used(prefix)


@dataclass
class ChildRelation:
    prefix: dict[int, int]
    next_u: int
    keys: list[str]
    c_set: set[int]
    u_set: set[int]
    i_set: set[int]


def exact_child_relation(bkt: BucketMap, q: Query, prefix: Prefix, next_u: int) -> ChildRelation:
    keys = required_buckets(q, prefix, next_u)
    inter = raw_intersection(bkt, keys)
    used_vals = used(prefix)
    c_set = inter - used_vals
    u_set = inter & used_vals
    return ChildRelation(dict(prefix), next_u, keys, c_set, u_set, set(inter))


def bucket_layout_keys(g: Graph, labels: list[str] | set[str] | tuple[str, ...] | None = None) -> tuple[str, ...]:
    """Return a deterministic bucket-key universe for a fixed HVC layout.

    The paper fixes the bucket-key universe during setup.  This helper gives the
    prototype the same shape: LAB keys are allocated for all declared labels, and
    direction-sensitive OUT/IN keys are allocated for every active vertex and
    declared label, even when the corresponding bucket is empty.
    """

    labs = set(labels or []) | set(g.lab.values())
    keys: set[str] = set()
    for lab in labs:
        keys.add(lab_key(str(lab)))
    for v in g.lab:
        for lab in labs:
            keys.add(out_key(int(v), str(lab)))
            keys.add(in_key(int(v), str(lab)))
    return tuple(sorted(keys))
