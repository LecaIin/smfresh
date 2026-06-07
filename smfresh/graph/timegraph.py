"""Deterministic time-associated graph structure S_k = psi(t_k)."""

from __future__ import annotations

from .model import Graph
from .updates import Op

SYS_LABELS = ("SYS_T", "SYS_A", "SYS_B", "SYS_C")
SYS_BASE = -10_000_000
SYS_STRIDE = 10_000


def make_time_graph(epoch: int, edge_cnt: int = 20) -> Graph:
    """Build the system-labeled temporal sentinel graph for one epoch."""

    g = Graph()
    base = SYS_BASE - epoch * SYS_STRIDE
    v_cnt = edge_cnt + 1
    for i in range(v_cnt):
        g.add_v(base - i, SYS_LABELS[i % len(SYS_LABELS)], "sys")

    # A directed chain encodes the epoch order. A few deterministic chords make
    # the structure less degenerate while preserving exactly edge_cnt edges.
    for i in range(edge_cnt):
        g.add_e(base - i, base - i - 1, "sys")
    return g


def graph_insert_ops(g: Graph) -> list[Op]:
    ops: list[Op] = []
    for v, label in g.lab.items():
        ops.append(Op("add_v", (v, label), "sys"))
    for src, dst in g.iter_edges("sys"):
        ops.append(Op("add_e", (src, dst), "sys"))
    return ops


def graph_delete_ops(g: Graph) -> list[Op]:
    ops: list[Op] = []
    for src, dst in g.iter_edges("sys"):
        ops.append(Op("del_e", (src, dst), "sys"))
    for v in g.verts("sys"):
        ops.append(Op("del_v", (v,), "sys"))
    return ops


def replace_time_ops(prev: Graph | None, curr: Graph) -> list[Op]:
    ops: list[Op] = []
    if prev is not None:
        ops.extend(graph_delete_ops(prev))
    ops.extend(graph_insert_ops(curr))
    return ops
