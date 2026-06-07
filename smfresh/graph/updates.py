"""Epoch update batches for business and system graph records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .model import Graph, Kind

OpType = Literal["add_v", "del_v", "add_e", "del_e"]


@dataclass(frozen=True)
class Op:
    typ: OpType
    args: tuple
    kind: Kind = "biz"


@dataclass(frozen=True)
class Batch:
    epoch: int
    ops: tuple[Op, ...]


def apply_op(g: Graph, op: Op) -> None:
    if op.typ == "add_v":
        v, label = op.args
        g.add_v(int(v), str(label), op.kind)
    elif op.typ == "del_v":
        (v,) = op.args
        g.del_v(int(v))
    elif op.typ == "add_e":
        src, dst = op.args
        g.add_e(int(src), int(dst), op.kind)
    elif op.typ == "del_e":
        src, dst = op.args
        g.del_e(int(src), int(dst))
    else:
        raise ValueError(f"unknown op type: {op.typ}")


def apply_batch(g: Graph, batch: Batch, copy: bool = False) -> Graph:
    h = g.copy() if copy else g
    for op in batch.ops:
        apply_op(h, op)
    return h


def sample_edge_updates(g: Graph, n_ops: int, rng) -> list[Op]:
    """Generate a balanced add/delete business-edge batch.

    Deletions are sampled from existing business edges; insertions use existing
    business vertices and avoid current edges where possible.
    """

    verts = g.verts("biz")
    if len(verts) < 2:
        return []

    ops: list[Op] = []
    del_n = min(n_ops // 2, g.edge_cnt("biz"))
    add_n = n_ops - del_n

    # For reproducibility and simplicity, materialize business edges once per epoch.
    biz_edges = g.edges("biz")
    if biz_edges and del_n:
        for src, dst in rng.sample(biz_edges, del_n):
            ops.append(Op("del_e", (src, dst), "biz"))

    tries = 0
    while add_n > 0 and tries < add_n * 20:
        tries += 1
        src = rng.choice(verts)
        dst = rng.choice(verts)
        if src == dst or g.has_e(src, dst):
            continue
        ops.append(Op("add_e", (src, dst), "biz"))
        g.add_e(src, dst, "biz")  # avoid duplicate additions inside this sampled batch
        add_n -= 1

    # Undo temporary insertions so the caller can apply the returned batch once.
    for op in ops:
        if op.typ == "add_e":
            src, dst = op.args
            g.del_e(src, dst)
    return ops
