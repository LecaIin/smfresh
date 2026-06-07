"""Build labeled data/query workloads and dynamic update streams."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from random import Random

import config
from smfresh.graph.loader import load_edge_txt
from smfresh.graph.model import Graph
from smfresh.graph.query import Query, labeled_workload
from smfresh.graph.timegraph import make_time_graph, replace_time_ops
from smfresh.graph.updates import Batch, apply_batch, sample_edge_updates


@dataclass
class Workload:
    name: str
    sigma: list[str]
    g0: Graph
    queries: dict[str, list[Query]]
    batches: list[Batch]


def sigma_for(name: str) -> list[str]:
    cnt = config.LABEL_CNT.get(name, 20)
    return [f"L{i}" for i in range(cnt)]


def raw_path(name: str) -> Path:
    fn = config.RAW_FILES[name]
    return config.RAW_DIR / fn


def build_labeled_graph(name: str, seed: int = config.SEED, max_edges: int | None = None) -> tuple[Graph, list[str]]:
    rng = Random(seed)
    g = load_edge_txt(raw_path(name), directed=True, max_edges=max_edges)
    sigma = sigma_for(name)
    g.relabel_biz(sigma, rng)
    return g, sigma


def build_queries(name: str, sigma: list[str], seed: int = config.SEED) -> dict[str, list[Query]]:
    rng = Random(seed + sum(ord(c) for c in name))
    return labeled_workload(sigma, config.QUERY_PER_TEMPLATE, rng)


def build_epoch_batches(g0: Graph, seed: int = config.SEED) -> tuple[Graph, list[Batch]]:
    """Return initial graph with S_0 and epoch batches with business + S_k ops."""

    rng = Random(seed)
    g = g0.copy()

    s_prev = make_time_graph(0, config.TIME_EDGES)
    g.merge(s_prev)

    batches: list[Batch] = []
    for epoch in range(1, config.EPOCHS + 1):
        biz_ops = sample_edge_updates(g, config.UPD_PER_EPOCH, rng)
        s_curr = make_time_graph(epoch, config.TIME_EDGES)
        sys_ops = replace_time_ops(s_prev, s_curr)
        batch = Batch(epoch, tuple(biz_ops + sys_ops))
        apply_batch(g, batch, copy=False)
        batches.append(batch)
        s_prev = s_curr
    return _initial_with_time(g0, 0), batches


def _initial_with_time(g: Graph, epoch: int) -> Graph:
    h = g.copy()
    h.merge(make_time_graph(epoch, config.TIME_EDGES))
    return h


def build_workload(name: str, seed: int = config.SEED, max_edges: int | None = None) -> Workload:
    g_biz, sigma = build_labeled_graph(name, seed, max_edges=max_edges)
    queries = build_queries(name, sigma, seed)
    g0, batches = build_epoch_batches(g_biz, seed)
    return Workload(name=name, sigma=sigma, g0=g0, queries=queries, batches=batches)


def build_all(names: list[str] | None = None, seed: int = config.SEED) -> list[Workload]:
    todo = names or list(config.RAW_FILES)
    return [build_workload(name, seed) for name in todo]
