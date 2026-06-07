from _bootstrap import add_project_root
add_project_root()

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from smfresh.exp.runner import run_all

if __name__ == "__main__":
    records = run_all()
    for r in records:
        print(r.as_csv_row())
    print("[ok] wrote outputs/tables/summary.csv")
