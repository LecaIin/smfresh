from _bootstrap import add_project_root

add_project_root()

import csv
from pathlib import Path
import config


def main() -> None:
    table_dir = config.OUT_DIR / "tables"
    patterns = (
        "summary_one_shot_main_*_q1_q8.csv",
        "summary_one_shot_pt_scale_*.csv",
    )
    files = []
    for pattern in patterns:
        files.extend(sorted(table_dir.glob(pattern)))

    if not files:
        raise SystemExit("[skip] no one-shot result files found")

    rows = []
    keys = []
    for path in files:
        with path.open("r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append(row)
                for key in row:
                    if key not in keys:
                        keys.append(key)

    out = table_dir / "summary_one_shot_all.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[ok] merged {len(rows)} rows from {len(files)} files into {out}")


if __name__ == "__main__":
    main()
