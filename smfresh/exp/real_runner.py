"""Real-data experiment runner for SMFresh.

Paper mode follows the AMatching-style workload used in the evaluation text:
for each selected data graph and each query template, generate a fixed number
(default 100) of randomly labeled query graphs from that graph's Sigma.  No
embedding-count prefiltering is applied in paper mode; explosive proofs are
reported as skipped by the CPCT budget guard rather than accepted or truncated.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from random import Random

import config
from smfresh.exp.runner import init_runtime, advance_runtime, run_query, write_records_csv
from smfresh.graph.loader import load_edge_txt
from smfresh.graph.matcher import count_embeddings
from smfresh.graph.model import Graph
from smfresh.graph.query import Query, label_query, templates
from smfresh.graph.timegraph import make_time_graph, replace_time_ops
from smfresh.graph.updates import Batch, apply_batch, sample_edge_updates


_UNSET = object()


@dataclass
class RealRunPlan:
    dataset: str
    graph: Graph
    sigma: list[str]
    queries: list[Query]
    batches: list[Batch]
    max_matches: int = config.REAL_MAX_MATCHES
    query_names: list[str] | None = None
    max_cpct_nodes: int | None = None
    max_children_per_node: int | None = None
    scale_vertices: int = 0
    selection_mode: str = "paper"


def available_datasets() -> list[str]:
    out: list[str] = []
    for name, fn in config.RAW_FILES.items():
        if (config.RAW_DIR / fn).exists():
            out.append(name)
    return out


def sigma_for(name: str) -> list[str]:
    return [f"L{i}" for i in range(config.LABEL_CNT.get(name, 20))]


def _name_salt(name: str) -> int:
    return sum((i + 1) * ord(c) for i, c in enumerate(name))


def _load_edge_txt_vertex_cap(path: str | Path, directed: bool = True, max_vertices: int | None = None, max_edges: int | None = None) -> Graph:
    """Load an edge list while retaining the first ``max_vertices`` encountered vertices.

    This supports the Patents/PT scalability setting without requiring the full
    3.7M-vertex graph in memory for every scale.
    """

    if max_vertices is None:
        return load_edge_txt(path, directed=directed, max_edges=max_edges)

    g = Graph()
    allowed: set[int] = set()
    edge_seen = 0
    p = Path(path)
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.replace(",", " ").split()
            if len(parts) < 2:
                continue
            try:
                a, b = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            if a == b:
                continue
            # Admit new vertices until the cap is reached; after that keep only
            # induced edges among admitted vertices.
            if a not in allowed and len(allowed) < max_vertices:
                allowed.add(a)
            if b not in allowed and len(allowed) < max_vertices:
                allowed.add(b)
            if a in allowed and b in allowed:
                g.add_e(a, b, "biz")
                if not directed:
                    g.add_e(b, a, "biz")
                edge_seen += 1
                if max_edges is not None and edge_seen >= max_edges:
                    break
    return g


def load_labeled_dataset(name: str, max_edges: int | None = None, seed: int = config.SEED, max_vertices: int | None = None) -> tuple[Graph, list[str]]:
    path = config.RAW_DIR / config.RAW_FILES[name]
    g = _load_edge_txt_vertex_cap(path, directed=True, max_vertices=max_vertices, max_edges=max_edges)
    sigma = sigma_for(name)
    g.relabel_biz(sigma, Random(seed + _name_salt(name)))
    g.merge(make_time_graph(0, config.TIME_EDGES))
    return g, sigma


def build_limited_batches(g0: Graph, epochs: int, upd_per_epoch: int, seed: int = config.SEED) -> list[Batch]:
    rng = Random(seed)
    work = g0.copy()
    prev_s = make_time_graph(0, config.TIME_EDGES)
    batches: list[Batch] = []
    for ep in range(1, epochs + 1):
        biz_ops = sample_edge_updates(work, upd_per_epoch, rng)
        curr_s = make_time_graph(ep, config.TIME_EDGES)
        sys_ops = replace_time_ops(prev_s, curr_s)
        batch = Batch(ep, tuple(biz_ops + sys_ops))
        apply_batch(work, batch, copy=False)
        batches.append(batch)
        prev_s = curr_s
    return batches


def _template_items(query_names: list[str] | None = None):
    keep = set(query_names) if query_names is not None else None
    for name, tmpl in templates().items():
        if keep is None or name in keep:
            yield name, tmpl


def generate_paper_queries(sigma: list[str], per_template: int, seed: int = config.SEED, query_names: list[str] | None = None) -> list[Query]:
    """Generate exactly ``per_template`` labeled instances for each template."""

    rng = Random(seed)
    out: list[Query] = []
    for name, tmpl in _template_items(query_names):
        for i in range(int(per_template)):
            q0 = label_query(tmpl, sigma, rng)
            out.append(Query(f"{name}-{i}", q0.n, q0.edges, q0.lab))
    return out


def select_queries(
    g: Graph,
    sigma: list[str],
    per_template: int,
    seed: int = config.SEED,
    max_matches: int = config.REAL_MAX_MATCHES,
    attempts: int = config.REAL_QUERY_ATTEMPTS,
    query_names: list[str] | None = None,
) -> list[Query]:
    """Quick-mode bounded query selection.  Paper mode does not call this."""

    rng = Random(seed)
    selected: list[Query] = []
    for name, tmpl in _template_items(query_names):
        kept = 0
        tried = 0
        while kept < per_template and tried < attempts:
            tried += 1
            q0 = label_query(tmpl, sigma, rng)
            q = Query(f"{name}-{kept}", q0.n, q0.edges, q0.lab)
            cnt = count_embeddings(g, q, max_out=max_matches + 1)
            if cnt <= max_matches:
                selected.append(q)
                kept += 1
    return selected


def build_real_plan(
    name: str,
    max_edges: int | None = config.REAL_MAX_EDGES,
    epochs: int = config.REAL_EPOCHS,
    upd_per_epoch: int = config.REAL_UPD_PER_EPOCH,
    query_per_template: int = config.REAL_QUERY_PER_TEMPLATE,
    seed: int = config.SEED,
    query_names: list[str] | None = None,
    max_matches: int = config.REAL_MAX_MATCHES,
    attempts: int = config.REAL_QUERY_ATTEMPTS,
    max_cpct_nodes: int | None = None,
    max_children_per_node: int | None = None,
    max_vertices: int | None = None,
    selection_mode: str = "paper",
) -> RealRunPlan:
    g, sigma = load_labeled_dataset(name, max_edges=max_edges, seed=seed, max_vertices=max_vertices)
    if str(selection_mode).lower() == "quick":
        queries = select_queries(
            g,
            sigma,
            query_per_template,
            seed=seed + _name_salt(name),
            max_matches=max_matches,
            attempts=attempts,
            query_names=query_names,
        )
    else:
        queries = generate_paper_queries(
            sigma,
            query_per_template,
            seed=seed + _name_salt(name),
            query_names=query_names,
        )
    batches = build_limited_batches(g, epochs, upd_per_epoch, seed=seed + 17)
    return RealRunPlan(
        name,
        g,
        sigma,
        queries,
        batches,
        max_matches=max_matches,
        query_names=query_names,
        max_cpct_nodes=max_cpct_nodes,
        max_children_per_node=max_children_per_node,
        scale_vertices=max_vertices or len(g.verts("biz")),
        selection_mode=str(selection_mode),
    )


def _run_one(rt, q: Query, plan: RealRunPlan, run_id: int, cs_freshness_ms: float = 0.0):
    return run_query(
        rt,
        q,
        dataset=plan.dataset,
        run=run_id,
        max_cpct_nodes=plan.max_cpct_nodes,
        max_matches=plan.max_matches,
        max_children_per_node=plan.max_children_per_node,
        cs_freshness_ms=cs_freshness_ms,
        graph_vertices=len(plan.graph.verts("biz")),
        graph_edges=plan.graph.edge_cnt("biz"),
        scale_vertices=plan.scale_vertices,
    )


def run_plan(plan: RealRunPlan, verify_gap: int = 1, max_queries: int | None = None, verbose: bool = True, measure_init: bool | None = None):
    """Run 5-update/every-round verification style experiments.

    Initial setup is performed but not measured by default.  Each update epoch is
    followed by query verification.  The epoch update cost is charged to the
    freshness tier and amortized over the queries issued in that epoch.
    """

    if measure_init is None:
        measure_init = bool(getattr(config, "PAPER_MEASURE_INIT", False))
    rt = init_runtime(plan.graph, labels=plan.sigma, layout_epochs=len(plan.batches))
    records = []
    queries = plan.queries[:max_queries] if max_queries is not None else plan.queries

    if verbose:
        print(
            f"[plan] dataset={plan.dataset} |V|={len(plan.graph.verts('biz'))} "
            f"|E|={plan.graph.edge_cnt('biz')} queries={len(queries)} epochs={len(plan.batches)} mode={plan.selection_mode}",
            flush=True,
        )

    run_id = 0
    if measure_init:
        for q in queries:
            rec = _run_one(rt, q, plan, run_id, cs_freshness_ms=0.0)
            records.append(rec)
            run_id += 1

    for batch in plan.batches:
        if verbose:
            print(f"[epoch] applying batch={batch.epoch} ops={len(batch.ops)}", flush=True)
        advance_runtime(rt, batch)
        if batch.epoch % verify_gap != 0:
            continue
        freshness_share = rt.last_update_ms / max(1, len(queries))
        for q in queries:
            if verbose:
                print(f"[query] {plan.dataset} epoch={rt.ldr.epoch} q={q.name}", flush=True)
            rec = _run_one(rt, q, plan, run_id, cs_freshness_ms=freshness_share)
            records.append(rec)
            if verbose:
                print(f"[result] ok={rec.ok} matches={rec.matches} reason={rec.reason}", flush=True)
            run_id += 1
    return records


def run_real_smoke(
    names: list[str] | None = None,
    max_edges=_UNSET,
    epochs: int | None = None,
    upd_per_epoch: int | None = None,
    query_per_template: int | None = None,
    query_names: list[str] | None = None,
    max_matches: int | None = None,
    attempts: int | None = None,
    max_cpct_nodes: int | None = None,
    max_children_per_node: int | None = None,
    max_vertices=_UNSET,
    selection_mode: str | None = None,
    verify_gap: int | None = None,
    verbose: bool = True,
    out_name: str = "summary_real_smoke.csv",
) -> list:
    avail = set(available_datasets())
    if names is None:
        names = [n for n in config.REAL_DATASETS if n in avail]
    else:
        names = [n for n in names if n in avail]

    mode = selection_mode or getattr(config, "MATRIX_MODE", "paper")
    records = []
    for name in names:
        plan = build_real_plan(
            name,
            max_edges=(config.REAL_MAX_EDGES if max_edges is _UNSET else max_edges),
            epochs=getattr(config, "PAPER_EPOCHS", config.REAL_EPOCHS) if epochs is None else epochs,
            upd_per_epoch=getattr(config, "PAPER_UPD_PER_EPOCH", config.REAL_UPD_PER_EPOCH) if upd_per_epoch is None else upd_per_epoch,
            query_per_template=getattr(config, "PAPER_QUERY_PER_TEMPLATE", config.REAL_QUERY_PER_TEMPLATE) if query_per_template is None else query_per_template,
            query_names=query_names,
            max_matches=config.REAL_MAX_MATCHES if max_matches is None else max_matches,
            attempts=config.REAL_QUERY_ATTEMPTS if attempts is None else attempts,
            max_cpct_nodes=max_cpct_nodes,
            max_children_per_node=max_children_per_node,
            max_vertices=max_vertices,
            selection_mode=mode,
        )
        if verbose and not plan.queries:
            print(f"[warn] no queries selected for dataset={name}", flush=True)
        records.extend(run_plan(plan, verify_gap=1 if verify_gap is None else verify_gap, verbose=verbose))

    out = config.OUT_DIR / "tables" / out_name
    if records:
        write_records_csv(records, out)
    return records
