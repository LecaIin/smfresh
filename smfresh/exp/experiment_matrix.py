from __future__ import annotations

import csv
import inspect
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

import config
from smfresh.exp.real_runner import available_datasets, run_real_smoke

ALL_QUERY_NAMES = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7", "Q8")
DEFAULT_PAPER_DATASETS = ("email", "dblp", "youtube", "wiki_temporal", "synthetic_1m")
DEFAULT_PT_SCALES = (20000, 40000, 80000, 160000, 320000, 640000, 1280000, 2560000)


@dataclass(frozen=True)
class MatrixJob:
    name: str
    datasets: tuple[str, ...]
    query_names: tuple[str, ...]
    max_edges: int | None
    epochs: int
    upd_per_epoch: int
    query_per_template: int
    max_matches: int
    max_cpct_nodes: int | None = None
    max_children_per_node: int | None = None
    max_vertices: int | None = None
    selection_mode: str = "paper"
    experiment: str = "template"


def _as_row(x: Any) -> dict:
    if isinstance(x, dict):
        return dict(x)
    if hasattr(x, "__dataclass_fields__"):
        return asdict(x)
    if hasattr(x, "__dict__"):
        return dict(vars(x))
    raise TypeError(f"unsupported record type: {type(x)!r}")


def _available(names: Iterable[str]) -> tuple[str, ...]:
    have = set(available_datasets())
    return tuple(n for n in names if n in have)


def _cfg(name: str, default):
    return getattr(config, name, default)


def paper_full_matrix() -> list[MatrixJob]:
    """AMatching-style paper workload: Q1-Q8 and 100 labeled queries/template."""

    datasets = tuple(_cfg("PAPER_TEMPLATE_DATASETS", DEFAULT_PAPER_DATASETS))
    query_names = tuple(_cfg("PAPER_QUERY_NAMES", ALL_QUERY_NAMES))
    per_t = int(_cfg("PAPER_QUERY_PER_TEMPLATE", 100))
    epochs = int(_cfg("PAPER_EPOCHS", 5))
    upd = int(_cfg("PAPER_UPD_PER_EPOCH", _cfg("REAL_UPD_PER_EPOCH", 100)))

    jobs: list[MatrixJob] = [
        MatrixJob(
            name="paper_template_q1_q8_100",
            datasets=_available(datasets),
            query_names=query_names,
            max_edges=_cfg("PAPER_MAX_EDGES", None),
            epochs=epochs,
            upd_per_epoch=upd,
            query_per_template=per_t,
            max_matches=int(_cfg("PAPER_MAX_MATCHES", _cfg("REAL_MAX_MATCHES", 100))),
            max_cpct_nodes=_cfg("PAPER_CPCT_MAX_NODES", None),
            max_children_per_node=_cfg("PAPER_CPCT_MAX_CHILDREN_PER_NODE", None),
            selection_mode="paper",
            experiment="template",
        )
    ]

    if "patents" in available_datasets():
        pt_queries = tuple(_cfg("PAPER_PT_QUERY_NAMES", ("Q5", "Q8")))
        pt_scales = tuple(int(x) for x in _cfg("PAPER_PT_SCALES", DEFAULT_PT_SCALES))
        pt_epochs = int(_cfg("PAPER_PT_EPOCHS", epochs))
        pt_upd = int(_cfg("PAPER_PT_UPD_PER_EPOCH", upd))
        pt_per_t = int(_cfg("PAPER_PT_QUERY_PER_TEMPLATE", per_t))
        for scale in pt_scales:
            jobs.append(
                MatrixJob(
                    name=f"paper_pt_scale_{scale}",
                    datasets=("patents",),
                    query_names=pt_queries,
                    max_edges=_cfg("PAPER_PT_MAX_EDGES", None),
                    epochs=pt_epochs,
                    upd_per_epoch=pt_upd,
                    query_per_template=pt_per_t,
                    max_matches=int(_cfg("PAPER_PT_MAX_MATCHES", _cfg("PAPER_MAX_MATCHES", _cfg("REAL_MAX_MATCHES", 100)))),
                    max_cpct_nodes=_cfg("PAPER_PT_MAX_CPCT_NODES", _cfg("PAPER_CPCT_MAX_NODES", None)),
                    max_children_per_node=_cfg("PAPER_PT_MAX_CHILDREN_PER_NODE", _cfg("PAPER_CPCT_MAX_CHILDREN_PER_NODE", None)),
                    max_vertices=scale,
                    selection_mode="paper",
                    experiment="pt_scale",
                )
            )
    return jobs


def quick_matrix() -> list[MatrixJob]:
    core = ("email", "dblp", "youtube", "patents")
    return [
        MatrixJob(
            name="quick_q1_q3",
            datasets=_available(core),
            query_names=("Q1", "Q2", "Q3"),
            max_edges=_cfg("MATRIX_QUICK_MAX_EDGES", 2000),
            epochs=_cfg("MATRIX_QUICK_EPOCHS", 1),
            upd_per_epoch=_cfg("MATRIX_QUICK_UPD_PER_EPOCH", 50),
            query_per_template=_cfg("MATRIX_QUICK_QUERY_PER_TEMPLATE", 1),
            max_matches=_cfg("MATRIX_QUICK_MAX_MATCHES", 50),
            max_cpct_nodes=_cfg("MATRIX_QUICK_MAX_CPCT_NODES", 1000),
            max_children_per_node=_cfg("MATRIX_QUICK_MAX_CHILDREN", 250),
            selection_mode="quick",
            experiment="quick",
        )
    ]


def default_matrix() -> list[MatrixJob]:
    mode = os.environ.get("SMFRESH_MATRIX_MODE", str(_cfg("MATRIX_MODE", "paper"))).lower()
    if mode == "quick":
        return quick_matrix()
    return paper_full_matrix()


def _call_run_real(job: MatrixJob) -> list[dict]:
    kwargs = {
        "names": list(job.datasets),
        "max_edges": job.max_edges,
        "epochs": job.epochs,
        "upd_per_epoch": job.upd_per_epoch,
        "query_per_template": job.query_per_template,
        "query_names": list(job.query_names),
        "max_matches": job.max_matches,
        "max_cpct_nodes": job.max_cpct_nodes,
        "max_children_per_node": job.max_children_per_node,
        "max_vertices": job.max_vertices,
        "selection_mode": job.selection_mode,
        "verify_gap": 1,
        "out_name": f"summary_{job.name}.csv",
    }
    sig = inspect.signature(run_real_smoke)
    accepted = {k: v for k, v in kwargs.items() if k in sig.parameters}
    recs = run_real_smoke(**accepted)
    rows = [_as_row(r) for r in recs]
    for r in rows:
        r["job"] = job.name
        r["experiment"] = job.experiment
        if job.max_vertices is not None:
            r["scale_vertices"] = job.max_vertices
    return rows


def write_rows(rows: list[dict], out_path: str | Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        out_path.write_text("", encoding="utf-8")
        return
    keys = list(rows[0].keys())
    for r in rows[1:]:
        for k in r.keys():
            if k not in keys:
                keys.append(k)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def run_matrix(jobs: list[MatrixJob] | None = None) -> list[dict]:
    jobs = jobs or default_matrix()
    all_rows: list[dict] = []
    out_path = Path(getattr(config, "OUT_DIR", Path("outputs"))) / "tables" / "summary_real_matrix.csv"

    for job in jobs:
        if not job.datasets:
            print(f"[skip] {job.name}: no configured datasets available")
            continue
        print(
            "[job] {name}: datasets={datasets} queries={queries} max_edges={edges} "
            "max_vertices={verts} epochs={epochs} per_template={per}".format(
                name=job.name,
                datasets=",".join(job.datasets),
                queries=",".join(job.query_names),
                edges=job.max_edges,
                verts=job.max_vertices,
                epochs=job.epochs,
                per=job.query_per_template,
            ),
            flush=True,
        )
        rows = _call_run_real(job)
        all_rows.extend(rows)
        print(f"[job-ok] {job.name}: records={len(rows)}", flush=True)

    write_rows(all_rows, out_path)
    print(f"[ok] wrote {len(all_rows)} records to {out_path}")
    return all_rows


if __name__ == "__main__":
    run_matrix()
