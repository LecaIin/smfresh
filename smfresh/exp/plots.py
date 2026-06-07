"""Paper plotting and aggregation helpers.

Figures are grouped stacked bars: x=Q1--Q8, bars=schemes, stacks=
integrity/completeness/freshness.  The same shape is used for CS overhead,
RP overhead, VO communication, and RP local storage.
"""

from __future__ import annotations

import csv
from dataclasses import asdict, is_dataclass
from pathlib import Path
from statistics import mean
from typing import Any

import config

SCHEMES = ("SMFresh", "AMatching*", "ACC")
PHASES = ("integrity", "completeness", "freshness")
QUERIES = tuple(f"Q{i}" for i in range(1, 9))


def _to_row(x: Any) -> dict:
    if isinstance(x, dict):
        return dict(x)
    if is_dataclass(x):
        return asdict(x)
    if hasattr(x, "__dict__"):
        return dict(vars(x))
    raise TypeError(f"Unsupported row type: {type(x)!r}")


def _read_rows(src: Any) -> list[dict]:
    if isinstance(src, (str, Path)):
        path = Path(src)
        if not path.exists():
            return []
        with path.open(newline="", encoding="utf-8") as f:
            return [dict(r) for r in csv.DictReader(f)]
    if isinstance(src, list):
        return [_to_row(r) for r in src]
    raise TypeError(f"Unsupported row source type: {type(src)!r}")


def _num(x: Any, default: float = 0.0) -> float:
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def _bool(x: Any) -> bool:
    if isinstance(x, bool):
        return x
    return str(x).strip().lower() in {"1", "true", "yes", "ok", "accepted"}


def _qgroup(q: str) -> str:
    return str(q).split("-")[0]


def _accepted(rows: list[dict]) -> list[dict]:
    return [r for r in rows if _bool(r.get("ok", True))]


def aggregate_by_query(src: Any, include_skipped: bool = False) -> list[dict]:
    rows = _read_rows(src)
    if not include_skipped:
        rows = _accepted(rows)
    groups: dict[tuple[str, str, str, str], list[dict]] = {}
    for r in rows:
        key = (str(r.get("scheme", "SMFresh")), str(r.get("dataset", "")), _qgroup(str(r.get("query", ""))), str(r.get("experiment", "template")))
        groups.setdefault(key, []).append(r)

    out = []
    metrics = [
        "cs_freshness_ms", "cs_integrity_ms", "cs_completeness_ms", "cs_total_verify_ms",
        "rp_freshness_ms", "rp_integrity_ms", "rp_completeness_ms", "rp_total_verify_ms",
        "vo_freshness_bytes", "vo_integrity_bytes", "vo_completeness_bytes", "vo_total_bytes",
        "rp_store_freshness_bytes", "rp_store_integrity_bytes", "rp_store_completeness_bytes", "rp_store_total_bytes",
        "cs_time_ms", "rp_time_ms", "integrity_ms", "completeness_ms", "freshness_ms", "vo_bytes", "matches",
        "graph_vertices", "graph_edges", "scale_vertices",
    ]
    for (scheme, dataset, query, experiment), rs in sorted(groups.items()):
        item = {"scheme": scheme, "dataset": dataset, "query": query, "experiment": experiment, "runs": len(rs)}
        for m in metrics:
            item[m] = mean(_num(r.get(m)) for r in rs)
        item["ok_rate"] = mean(1.0 if _bool(r.get("ok")) else 0.0 for r in rs)
        for flag in ("integrity_supported", "completeness_supported", "freshness_supported", "baseline_type"):
            vals = [r.get(flag) for r in rs if flag in r]
            if vals:
                item[flag] = vals[0]
        out.append(item)
    return out


def write_aggregate_csv(src: Any, out_path: str | Path) -> list[dict]:
    rows = aggregate_by_query(src)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        out_path.write_text("", encoding="utf-8")
        return rows
    fields = list(rows[0].keys())
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    return rows


def _dataset_list(rows: list[dict]) -> list[str]:
    return sorted({str(r.get("dataset", "")) for r in rows if str(r.get("experiment", "template")) == "template" and r.get("dataset", "")})


def _metric_fields(kind: str) -> tuple[str, str, str, str, float, str]:
    if kind == "cs":
        return ("cs_integrity_ms", "cs_completeness_ms", "cs_freshness_ms", "cs_total_verify_ms", 1.0, "CS verification overhead (ms)")
    if kind == "rp":
        return ("rp_integrity_ms", "rp_completeness_ms", "rp_freshness_ms", "rp_total_verify_ms", 1.0, "RP verification overhead (ms)")
    if kind == "vo":
        return ("vo_integrity_bytes", "vo_completeness_bytes", "vo_freshness_bytes", "vo_total_bytes", 1024.0, "VO size (KB)")
    if kind == "storage":
        return ("rp_store_integrity_bytes", "rp_store_completeness_bytes", "rp_store_freshness_bytes", "rp_store_total_bytes", 1024.0, "RP local storage (KB)")
    raise ValueError(kind)


def plot_grouped_stacked_qbars(rows: list[dict], dataset: str, kind: str, out_path: str | Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    i_f, c_f, f_f, _, denom, ylabel = _metric_fields(kind)
    rs = [r for r in rows if str(r.get("dataset")) == dataset and str(r.get("experiment", "template")) == "template"]
    if not rs:
        return
    lookup = {(r["scheme"], r["query"]): r for r in rs}
    x_base = list(range(len(QUERIES)))
    width = 0.24
    offsets = {"SMFresh": -width, "AMatching*": 0.0, "ACC": width}

    fig = plt.figure(figsize=(9.2, 3.6))
    ax = fig.add_subplot(111)
    for scheme in SCHEMES:
        xs = [x + offsets[scheme] for x in x_base]
        integ = [_num(lookup.get((scheme, q), {}).get(i_f)) / denom for q in QUERIES]
        comp = [_num(lookup.get((scheme, q), {}).get(c_f)) / denom for q in QUERIES]
        fresh = [_num(lookup.get((scheme, q), {}).get(f_f)) / denom for q in QUERIES]
        b1 = ax.bar(xs, integ, width, label=f"{scheme}-Integrity")
        ax.bar(xs, comp, width, bottom=integ, label=f"{scheme}-Completeness")
        top = [a + b for a, b in zip(integ, comp)]
        ax.bar(xs, fresh, width, bottom=top, label=f"{scheme}-Freshness")
    ax.set_ylabel(ylabel)
    ax.set_xticks(x_base)
    ax.set_xticklabels(QUERIES)
    ax.set_xlabel("Query template")
    ax.set_title(dataset)
    ax.legend(frameon=False, fontsize=7, ncol=3)
    fig.tight_layout()
    out_path = Path(out_path); out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)


def plot_pt_scale(rows: list[dict], kind: str, out_path: str | Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    _, _, _, total_f, denom, ylabel = _metric_fields(kind)
    rs = [r for r in rows if str(r.get("experiment")) == "pt_scale"]
    if not rs:
        return
    groups: dict[tuple[str, int], list[dict]] = {}
    for r in rs:
        groups.setdefault((str(r.get("scheme")), int(_num(r.get("scale_vertices")))), []).append(r)
    scales = sorted({s for _, s in groups})
    if not scales:
        return
    fig = plt.figure(figsize=(7.6, 3.4))
    ax = fig.add_subplot(111)
    for scheme in SCHEMES:
        vals = []
        for s in scales:
            xs = groups.get((scheme, s), [])
            vals.append(mean(_num(x.get(total_f)) for x in xs) / denom if xs else 0.0)
        ax.plot(scales, vals, marker="o", label=scheme)
    ax.set_xscale("log", base=2)
    ax.set_xlabel("Patents vertex cap")
    ax.set_ylabel(ylabel)
    ax.legend(frameon=False)
    fig.tight_layout()
    out_path = Path(out_path); out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)


def make_paper_plots(comparison_csv: str | Path, out_dir: str | Path | None = None) -> None:
    rows = aggregate_by_query(comparison_csv)
    out = Path(out_dir) if out_dir is not None else config.OUT_DIR / "figures"
    if not rows:
        return
    for ds in _dataset_list(rows):
        for kind in ("cs", "rp", "vo", "storage"):
            plot_grouped_stacked_qbars(rows, ds, kind, out / f"{kind}_qbars_{ds}.pdf")
    for kind in ("cs", "rp", "vo", "storage"):
        plot_pt_scale(rows, kind, out / f"{kind}_pt_scale.pdf")


def make_all_plots(src: str | Path | None = None) -> None:
    src_path = Path(src) if src is not None else (config.OUT_DIR / "tables" / "summary_comparison.csv")
    if not src_path.exists():
        src_path = config.OUT_DIR / "tables" / "summary_real_matrix.csv"
    if not src_path.exists():
        src_path = config.OUT_DIR / "tables" / "summary.csv"
    if not src_path.exists():
        raise FileNotFoundError(src_path)
    write_aggregate_csv(src_path, config.OUT_DIR / "tables" / "summary_agg.csv")
    make_paper_plots(src_path, config.OUT_DIR / "figures")
