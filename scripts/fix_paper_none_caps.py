"""Patch real_runner.py so paper max_edges=None means "full graph".

Run from project root:
    python scripts/fix_paper_none_caps.py

Why:
    paper mode intentionally passes max_edges=None.  The old run_real_smoke()
    treated None as "use config.REAL_MAX_EDGES", which is 2000 for smoke runs.
    Therefore paper mode printed max_edges=None but actually loaded only 2000
    edges.  This patch introduces an _UNSET sentinel so:
      - omitted max_edges keeps smoke default config.REAL_MAX_EDGES;
      - explicit max_edges=None means no edge cap.
"""

from pathlib import Path
import re

path = Path("smfresh/exp/real_runner.py")
text = path.read_text(encoding="utf-8")

if "_UNSET = object()" not in text:
    text = text.replace(
        "from smfresh.graph.updates import Batch, apply_batch, sample_edge_updates\n",
        "from smfresh.graph.updates import Batch, apply_batch, sample_edge_updates\n\n\n_UNSET = object()\n",
    )

# Change run_real_smoke default max_edges=None to sentinel, preserving type annotations loosely.
text = re.sub(
    r"(def run_real_smoke\([\s\S]*?\n\s*)max_edges:\s*[^=]+=\s*None,",
    r"\1max_edges=_UNSET,",
    text,
    count=1,
)

# If a max_vertices argument exists in the user's local patched file, make it sentinel too.
text = re.sub(
    r"(def run_real_smoke\([\s\S]*?\n\s*)max_vertices:\s*[^=]+=\s*None,",
    r"\1max_vertices=_UNSET,",
    text,
    count=1,
)

# Replace fallback expressions inside build_real_plan call.
text = text.replace(
    "max_edges=config.REAL_MAX_EDGES if max_edges is None else max_edges,",
    "max_edges=(config.REAL_MAX_EDGES if max_edges is _UNSET else max_edges),",
)

# Optional max_vertices fallback if present.
text = text.replace(
    "max_vertices=config.REAL_MAX_VERTICES if max_vertices is None else max_vertices,",
    "max_vertices=(getattr(config, 'REAL_MAX_VERTICES', None) if max_vertices is _UNSET else max_vertices),",
)
text = text.replace(
    "max_vertices=getattr(config, 'REAL_MAX_VERTICES', None) if max_vertices is None else max_vertices,",
    "max_vertices=(getattr(config, 'REAL_MAX_VERTICES', None) if max_vertices is _UNSET else max_vertices),",
)

path.write_text(text, encoding="utf-8")
print("[ok] patched", path)
print("[info] explicit max_edges=None now means full graph")
