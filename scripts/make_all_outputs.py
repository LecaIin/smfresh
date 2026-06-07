from _bootstrap import add_project_root

add_project_root()

import csv
from pathlib import Path

import config
from smfresh.exp.baseline_models import write_comparison_csv
from smfresh.exp.plots import write_aggregate_csv, make_paper_plots
from smfresh.exp.report import make_paper_tables


def _read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as f:
        return [dict(r) for r in csv.DictReader(f)]


def main():
    tables = config.OUT_DIR / "tables"
    src = tables / "summary_real_matrix.csv"
    if not src.exists():
        src = tables / "summary.csv"
    if not src.exists():
        print("[skip] no summary CSV found")
        return

    rows = _read_csv(src)
    comp = tables / "summary_comparison.csv"
    write_comparison_csv(rows, comp)
    write_aggregate_csv(comp, tables / "summary_agg.csv")
    make_paper_plots(comp, config.OUT_DIR / "figures")
    make_paper_tables(src, comp, tables)
    print(f"[ok] paper outputs written from {src}")


if __name__ == "__main__":
    main()
