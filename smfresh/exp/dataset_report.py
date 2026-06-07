from __future__ import annotations

import csv
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, Any


@dataclass
class DatasetSummary:
    name: str
    file: str
    exists: bool
    vertices: int
    edges: int
    label_count: int
    experiment_edge_cap: int


@dataclass
class QueryTemplateSummary:
    query: str
    vertices: int
    edges: int
    topology: str
    directed: str


def _safe_int(x: str):
    try:
        return int(x)
    except ValueError:
        return None


def iter_edge_txt(path: str | Path, max_edges: int | None = None):
    path = Path(path)
    n = 0
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.replace(",", " ").split()
            if len(parts) < 2:
                continue
            a = _safe_int(parts[0])
            b = _safe_int(parts[1])
            if a is None or b is None:
                continue
            yield a, b
            n += 1
            if max_edges is not None and n >= max_edges:
                break


def summarize_edge_file(path: str | Path, max_edges: int | None = None) -> tuple[int, int]:
    verts = set()
    edge_count = 0
    for a, b in iter_edge_txt(path, max_edges=max_edges):
        verts.add(a)
        verts.add(b)
        edge_count += 1
    return len(verts), edge_count


def dataset_summaries(config_mod: Any, count_full: bool = True) -> list[DatasetSummary]:
    raw_dir = Path(config_mod.RAW_DIR)
    raw_files = dict(getattr(config_mod, "RAW_FILES", {}))
    label_cnt = dict(getattr(config_mod, "LABEL_CNT", {}))
    cap = int(getattr(config_mod, "REAL_MAX_EDGES", 0) or 0)

    out: list[DatasetSummary] = []
    for name, fn in raw_files.items():
        path = raw_dir / fn
        if path.exists():
            # Count the whole raw file by default for the paper dataset table.
            # If a project wants a faster smoke report, pass count_full=False.
            limit = None if count_full else cap or None
            v, e = summarize_edge_file(path, max_edges=limit)
        else:
            v, e = 0, 0
        out.append(
            DatasetSummary(
                name=name,
                file=fn,
                exists=path.exists(),
                vertices=v,
                edges=e,
                label_count=int(label_cnt.get(name, 0)),
                experiment_edge_cap=cap,
            )
        )
    return out


def _query_fields(q: Any) -> tuple[int, list[tuple[int, int]]]:
    n = getattr(q, "n", None)
    edges = getattr(q, "edges", None)
    if edges is None:
        edges = getattr(q, "ed", None)
    if edges is None and isinstance(q, dict):
        n = q.get("n", n)
        edges = q.get("edges", q.get("ed", []))
    edges = list(edges or [])
    if n is None:
        verts = set()
        for a, b in edges:
            verts.add(a)
            verts.add(b)
        n = len(verts)
    return int(n), [(int(a), int(b)) for a, b in edges]


def _topology_name(name: str, n: int, m: int, edges: list[tuple[int, int]]) -> str:
    if name == "Q7":
        return "directed path"
    if name == "Q8":
        return "directed out-star"
    if name == "Q1":
        return "directed cycle"
    if name in {"Q2", "Q4", "Q6"}:
        return "dense cyclic"
    if name in {"Q3", "Q5"}:
        return "branching / join"
    # fallback heuristic
    out_deg = {}
    in_deg = {}
    for a, b in edges:
        out_deg[a] = out_deg.get(a, 0) + 1
        in_deg[b] = in_deg.get(b, 0) + 1
    if m == max(0, n - 1):
        return "tree/path-like"
    if any(d >= n - 1 for d in out_deg.values()):
        return "star-like"
    if m >= n:
        return "cyclic"
    return "sparse"


def query_template_summaries() -> list[QueryTemplateSummary]:
    try:
        from smfresh.graph.query import templates

        tmpl = templates()
    except Exception:
        tmpl = {}

    out: list[QueryTemplateSummary] = []
    for name in sorted(tmpl.keys()):
        n, edges = _query_fields(tmpl[name])
        out.append(
            QueryTemplateSummary(
                query=name,
                vertices=n,
                edges=len(edges),
                topology=_topology_name(name, n, len(edges), edges),
                directed="yes",
            )
        )
    return out


def write_csv(rows: Iterable[Any], out_path: str | Path) -> None:
    rows = list(rows)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        out_path.write_text("", encoding="utf-8")
        return
    dicts = [asdict(r) if hasattr(r, "__dataclass_fields__") else dict(r) for r in rows]
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(dicts[0].keys()))
        w.writeheader()
        w.writerows(dicts)


def _latex_escape(s: Any) -> str:
    return str(s).replace("_", r"\_")


def write_dataset_latex(rows: Iterable[DatasetSummary], out_path: str | Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        r"\begin{tabular}{lrrrr}",
        r"\toprule",
        r"Dataset & $|V|$ & $|E|$ & $|\Sigma|$ & Edge cap \\",
        r"\midrule",
    ]
    for r in rows:
        lines.append(
            f"{_latex_escape(r.name)} & {r.vertices} & {r.edges} & {r.label_count} & {r.experiment_edge_cap} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", ""])
    out_path.write_text("\n".join(lines), encoding="utf-8")


def write_query_latex(rows: Iterable[QueryTemplateSummary], out_path: str | Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        r"\begin{tabular}{lrrl}",
        r"\toprule",
        r"Query & $|V_q|$ & $|E_q|$ & Topology \\",
        r"\midrule",
    ]
    for r in rows:
        lines.append(
            f"{_latex_escape(r.query)} & {r.vertices} & {r.edges} & {_latex_escape(r.topology)} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", ""])
    out_path.write_text("\n".join(lines), encoding="utf-8")


def make_dataset_workload_outputs(config_mod: Any, out_dir: str | Path = "outputs/tables") -> dict[str, int]:
    out_dir = Path(out_dir)
    ds = dataset_summaries(config_mod, count_full=True)
    qs = query_template_summaries()

    write_csv(ds, out_dir / "dataset_summary.csv")
    write_csv(qs, out_dir / "query_template_summary.csv")
    write_dataset_latex(ds, out_dir / "table_dataset_summary.tex")
    write_query_latex(qs, out_dir / "table_query_templates.tex")

    return {"datasets": len(ds), "queries": len(qs)}
