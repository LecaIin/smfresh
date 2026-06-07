#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Run a one-shot SMFresh measurement for Wiki-Talk / Q1 and print verification-time fields.

Place this file under:
    SMFresh/scripts/run_wt_q1_verify_time.py

Run from the SMFresh project root:
    python scripts/run_wt_q1_verify_time.py

The experiment writes the usual matrix CSV to:
    outputs/tables/summary_real_matrix.csv

It also prints a compact summary for wiki_temporal / Q1 records, including
rp_time_ms and, when available, integrity/completeness/freshness breakdowns.
"""

from __future__ import annotations

from _bootstrap import add_project_root

add_project_root()

import time
import config
from smfresh.exp.experiment_matrix import MatrixJob, run_matrix
from smfresh.exp.real_runner import available_datasets


DATASET = "wiki_temporal"
QUERY_NAMES = ("Q1",)


def _fmt(v):
    if v is None:
        return "N/A"
    try:
        return f"{float(v):.6f}"
    except Exception:
        return str(v)


def main() -> None:
    have = set(available_datasets())
    if DATASET not in have:
        raise RuntimeError(
            f"dataset '{DATASET}' is not available. "
            f"available={sorted(have)}"
        )

    job = MatrixJob(
        name="one_shot_wiki_temporal_q1_verify_time",
        datasets=(DATASET,),
        query_names=QUERY_NAMES,
        max_edges=None,
        epochs=1,
        upd_per_epoch=config.PAPER_UPD_PER_EPOCH,
        query_per_template=1,
        max_matches=config.PAPER_MAX_MATCHES,
        max_cpct_nodes=config.PAPER_CPCT_MAX_NODES,
        max_children_per_node=config.PAPER_CPCT_MAX_CHILDREN_PER_NODE,
        selection_mode="paper",
        experiment="one_shot_wt_q1_verify_time",
    )

    print("=" * 72, flush=True)
    print("[start] WT/Q1 verification-time measurement", flush=True)
    print(f"[dataset] {DATASET}", flush=True)
    print(f"[queries] {', '.join(QUERY_NAMES)}", flush=True)
    print("[setting] per_template=1, epochs=1, selection_mode=paper", flush=True)
    print("=" * 72, flush=True)

    t0 = time.perf_counter()
    rows = run_matrix([job])
    dt = time.perf_counter() - t0

    print("=" * 72, flush=True)
    print(f"[done] total wall time = {dt:.2f}s", flush=True)
    print("=" * 72, flush=True)

    picked = []
    for r in rows:
        ds = str(r.get("dataset", ""))
        q = str(r.get("query", ""))
        if ds == DATASET and q.startswith("Q1"):
            picked.append(r)

    if not picked:
        print("[summary] no wiki_temporal/Q1 record was produced.")
        return

    print("[summary] wiki_temporal / Q1 verification-time records")
    for i, r in enumerate(picked, start=1):
        print(
            {
                "idx": i,
                "dataset": r.get("dataset"),
                "query": r.get("query"),
                "ok": r.get("ok"),
                "reason": r.get("reason"),
                "matches": r.get("matches"),
                "rp_time_ms": _fmt(r.get("rp_time_ms")),
                "integrity_ms": _fmt(r.get("integrity_ms")),
                "freshness_ms": _fmt(r.get("freshness_ms")),
                "completeness_ms": _fmt(r.get("completeness_ms")),
                "vo_total_bytes": r.get("vo_total_bytes", r.get("vo_bytes")),
            }
        )

    rp_vals = []
    for r in picked:
        v = r.get("rp_time_ms")
        if v is not None:
            try:
                rp_vals.append(float(v))
            except Exception:
                pass

    if rp_vals:
        avg_rp = sum(rp_vals) / len(rp_vals)
        print(f"[summary] avg rp_time_ms = {avg_rp:.6f}")


if __name__ == "__main__":
    main()
