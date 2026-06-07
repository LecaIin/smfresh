"""End-to-end SMFresh experiment runner.

The protocol order stays aligned with the paper: DO maintains a fresh state
header, CS returns a non-interactive QueryVO, and RP verifies freshness, HVC
openings, exact CPCT coverage, and result binding.

The experiment accounting in this file follows the paper figures: CS overhead is
verification-induced overhead and excludes ordinary subgraph-matching time.  The
initial setup/build time is not recorded by the real-data runner; update costs
are charged to the freshness tier.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter

import config
from smfresh.cpct.prover import CPCTBudgetExceeded, build_cpct_proof
from smfresh.crypto.bls_auth import BulletinBoard, StateAuthority, StateHeader
from smfresh.crypto.kzg_hvc import HVCState
from smfresh.graph.model import Graph
from smfresh.graph.query import Query
from smfresh.graph.timegraph import make_time_graph
from smfresh.graph.updates import Batch
from smfresh.ldr.buckets import bucket_layout_keys
from smfresh.ldr.digest import DigestState
from smfresh.ldr.logup_ldr import LDRState
from smfresh.vo.builder import build_query_vo
from smfresh.vo.update import UpdateReceipt, make_update_receipt, layout_hash as update_layout_hash, rho_hash as update_rho_hash
from smfresh.protocol.setup import SMFreshSetup, build_setup
from smfresh.exp.metrics import (
    RunRecord,
    verify_tiered,
    vo_size_breakdown,
    rp_storage_breakdown,
    split_cs_proof_time,
)


@dataclass
class RuntimeState:
    auth: StateAuthority
    board: BulletinBoard
    ldr: LDRState
    digest: DigestState
    hvc: HVCState
    header: StateHeader
    rhos: tuple[int, ...]
    layout_keys: tuple[str, ...]
    receipts: list[UpdateReceipt] = field(default_factory=list)
    setup: SMFreshSetup | None = None
    update_layout_hash: int = 0
    update_rho_hash: int = 0
    last_update_ms: float = 0.0
    last_update_ops: int = 0


def make_layout_keys(g: Graph, labels: list[str] | None = None, epochs: int = 0) -> tuple[str, ...]:
    h = g.copy()
    for ep in range(epochs + 1):
        h.merge(make_time_graph(ep, getattr(config, "TIME_EDGES", 4)))
    return bucket_layout_keys(h, labels=labels)


def init_runtime(g: Graph, labels: list[str] | None = None, epoch: int = 0, sk: int = 424242, layout_epochs: int = 0) -> RuntimeState:
    print("[init] build setup/layout...", flush=True)
    setup = build_setup(g, labels, config.LOGUP_M, config.TIME_EDGES, layout_epochs=layout_epochs)
    layout = setup.layout_keys
    rhos = setup.rhos
    print(f"[init] layout ready buckets={len(layout)} coords={len(layout) * len(rhos)}", flush=True)
    print("[init] build LDR buckets...", flush=True)
    ldr = LDRState.from_graph(g, epoch=epoch)
    print(f"[init] LDR ready materialized_buckets={len(ldr.buckets)}", flush=True)
    print("[init] build sparse LogUp digests...", flush=True)
    digest = DigestState.from_ldr(ldr, config.LOGUP_M, rhos=rhos, layout_keys=layout)
    print(f"[init] digest ready nonzero_buckets={len(digest.values)}", flush=True)
    print("[init] build sparse HVC state...", flush=True)
    hvc = HVCState.from_digest_state(digest, layout_keys=layout)
    print(f"[init] HVC ready nonzero_coords={len(hvc.vector)}", flush=True)
    auth = StateAuthority(sk)
    board = BulletinBoard()
    board.publish(epoch)
    header = auth.sign_initial(epoch, hvc.commitment)
    print("[init] initial state ready", flush=True)
    return RuntimeState(
        auth, board, ldr, digest, hvc, header, rhos, layout,
        setup=setup,
        update_layout_hash=update_layout_hash(layout),
        update_rho_hash=update_rho_hash(rhos),
    )


def advance_runtime(rt: RuntimeState, batch: Batch) -> RuntimeState:
    """Apply one epoch sparse update and authorize the resulting HVC-LDR state."""

    t0 = perf_counter()
    prev_header = rt.header

    # Sparse path aligned with the paper:
    #   authorized graph batch -> touched LDR bucket elements
    #   -> touched LogUp digest coordinates -> HVC commitment delta.
    print("[update] sparse LDR...", flush=True)
    bucket_deltas = rt.ldr.apply_sparse(batch)
    print(f"[update] touched_bucket_elements={len(bucket_deltas)}", flush=True)
    print("[update] sparse LogUp digest...", flush=True)
    coord_deltas = rt.digest.apply_sparse(bucket_deltas, epoch=batch.epoch)
    print(f"[update] touched_digest_coords={len(coord_deltas)}", flush=True)
    print("[update] sparse HVC commitment...", flush=True)
    delta_c = rt.hvc.apply_sparse(coord_deltas, epoch=batch.epoch)

    delta_sig = rt.auth.sign_delta(prev_header.timestamp, batch.epoch, delta_c)
    rt.header = rt.auth.aggregate_delta(prev_header, delta_sig)
    rt.board.publish(batch.epoch)
    print("[update] build receipt...", flush=True)
    rt.receipts.append(
        make_update_receipt(
            prev_header,
            rt.header,
            delta_sig,
            batch,
            rt.layout_keys,
            rt.rhos,
            precomputed_layout_hash=rt.update_layout_hash,
            precomputed_rho_hash=rt.update_rho_hash,
        )
    )
    t1 = perf_counter()
    rt.last_update_ms = (t1 - t0) * 1000.0
    rt.last_update_ops = len(batch.ops)
    return rt


def _empty_skipped_record(
    dataset: str,
    q: Query,
    epoch: int,
    run: int,
    reason: str,
    cs_freshness_ms: float = 0.0,
    graph_vertices: int = 0,
    graph_edges: int = 0,
    scale_vertices: int = 0,
    update_ops: int = 0,
) -> RunRecord:
    return RunRecord(
        scheme="SMFresh",
        dataset=dataset,
        query=q.name,
        epoch=epoch,
        run=run,
        cs_time_ms=cs_freshness_ms,
        rp_time_ms=0.0,
        integrity_ms=0.0,
        completeness_ms=0.0,
        freshness_ms=0.0,
        vo_bytes=0,
        matches=0,
        ok=False,
        reason=reason,
        matcher_ms=0.0,
        cs_freshness_ms=cs_freshness_ms,
        cs_integrity_ms=0.0,
        cs_completeness_ms=0.0,
        cs_total_verify_ms=cs_freshness_ms,
        rp_freshness_ms=0.0,
        rp_integrity_ms=0.0,
        rp_completeness_ms=0.0,
        rp_total_verify_ms=0.0,
        graph_vertices=graph_vertices,
        graph_edges=graph_edges,
        scale_vertices=scale_vertices,
        update_ops=update_ops,
        skipped=True,
    )


def run_query(
    rt: RuntimeState,
    q: Query,
    dataset: str = "demo",
    run: int = 0,
    max_cpct_nodes: int | None = None,
    max_matches: int | None = None,
    max_children_per_node: int | None = None,
    cs_freshness_ms: float = 0.0,
    graph_vertices: int = 0,
    graph_edges: int = 0,
    scale_vertices: int = 0,
) -> RunRecord:
    """Generate and verify one non-interactive query VO.

    The CS time reported here is verification-induced overhead.  It charges the
    update/freshness cost supplied by the caller plus proof/VO construction.  It
    does not run or charge a separate unauthenticated semantic matcher.
    """

    t0 = perf_counter()
    try:
        cpct = build_cpct_proof(
            rt.ldr,
            rt.digest,
            q,
            max_nodes=max_cpct_nodes,
            max_matches=max_matches,
            max_children_per_node=max_children_per_node,
        )
    except CPCTBudgetExceeded as exc:
        t1 = perf_counter()
        # A skipped proof is not accepted and is not used in accepted-cost means.
        return _empty_skipped_record(
            dataset,
            q,
            rt.ldr.epoch,
            run,
            f"skipped: {exc}",
            cs_freshness_ms=cs_freshness_ms + (t1 - t0) * 1000.0,
            graph_vertices=graph_vertices,
            graph_edges=graph_edges,
            scale_vertices=scale_vertices,
            update_ops=rt.last_update_ops,
        )
    t1 = perf_counter()

    vo = build_query_vo(rt.header, cpct, rt.hvc, q)
    t2 = perf_counter()

    tiers = verify_tiered(rt.auth, rt.board, rt.hvc, rt.digest, q, vo)
    bytes_by_tier = vo_size_breakdown(vo)
    store_by_tier = rp_storage_breakdown(vo)
    cs_fresh, cs_integ, cs_comp = split_cs_proof_time(
        cpct_ms=(t1 - t0) * 1000.0,
        vo_build_ms=(t2 - t1) * 1000.0,
        vo_bytes=bytes_by_tier,
        freshness_ms=cs_freshness_ms,
    )
    cs_total = cs_fresh + cs_integ + cs_comp

    return RunRecord(
        scheme="SMFresh",
        dataset=dataset,
        query=q.name,
        epoch=rt.ldr.epoch,
        run=run,
        cs_time_ms=cs_total,
        rp_time_ms=tiers.total_ms,
        integrity_ms=tiers.integrity_ms,
        completeness_ms=tiers.completeness_ms,
        freshness_ms=tiers.freshness_ms,
        vo_bytes=bytes_by_tier.total_bytes,
        matches=len(cpct.results),
        ok=tiers.ok,
        reason=tiers.reason,
        matcher_ms=0.0,
        cs_freshness_ms=cs_fresh,
        cs_integrity_ms=cs_integ,
        cs_completeness_ms=cs_comp,
        cs_total_verify_ms=cs_total,
        rp_freshness_ms=tiers.freshness_ms,
        rp_integrity_ms=tiers.integrity_ms,
        rp_completeness_ms=tiers.completeness_ms,
        rp_total_verify_ms=tiers.total_ms,
        vo_freshness_bytes=bytes_by_tier.freshness_bytes,
        vo_integrity_bytes=bytes_by_tier.integrity_bytes,
        vo_completeness_bytes=bytes_by_tier.completeness_bytes,
        vo_total_bytes=bytes_by_tier.total_bytes,
        rp_store_freshness_bytes=store_by_tier.freshness_bytes,
        rp_store_integrity_bytes=store_by_tier.integrity_bytes,
        rp_store_completeness_bytes=store_by_tier.completeness_bytes,
        rp_store_total_bytes=store_by_tier.total_bytes,
        graph_vertices=graph_vertices,
        graph_edges=graph_edges,
        scale_vertices=scale_vertices,
        update_ops=rt.last_update_ops,
        skipped=not tiers.ok,
    )


def write_records_csv(records: list[RunRecord], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if records:
        fields = list(records[0].as_csv_row())
    else:
        fields = list(RunRecord.__dataclass_fields__.keys())
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for rec in records:
            w.writerow(rec.as_csv_row())


def tiny_demo_graph() -> tuple[Graph, Query, list[str]]:
    g = Graph()
    for v, lab in [(1, "A"), (2, "B"), (3, "C"), (4, "C"), (5, "D"), (6, "D")]:
        g.add_v(v, lab, "biz")
    for src, dst in [(1, 3), (1, 4), (2, 3), (2, 4), (2, 5), (5, 3), (2, 6), (6, 4)]:
        g.add_e(src, dst, "biz")
    q = Query("DemoQ", 4, ((1, 3), (2, 3), (2, 4), (4, 3)), {1: "A", 2: "B", 3: "C", 4: "D"})
    return g, q, ["A", "B", "C", "D"]


def run_demo() -> list[RunRecord]:
    g, q, labels = tiny_demo_graph()
    rt = init_runtime(g, labels=labels, layout_epochs=2)
    recs = [run_query(rt, q, "tiny", 0, graph_vertices=len(g.verts("biz")), graph_edges=g.edge_cnt("biz"))]
    batch = Batch(1, tuple())
    advance_runtime(rt, batch)
    recs.append(run_query(rt, q, "tiny", 1, cs_freshness_ms=rt.last_update_ms, graph_vertices=len(g.verts("biz")), graph_edges=g.edge_cnt("biz")))
    return recs


def run_all() -> list[RunRecord]:
    recs = run_demo()
    out = config.OUT_DIR / "tables" / "summary.csv"
    write_records_csv(recs, out)
    return recs
