"""Load SNAP-style edge-list files."""

from __future__ import annotations

from pathlib import Path

from .model import Graph


def load_edge_txt(path: str | Path, directed: bool = True, max_edges: int | None = None) -> Graph:
    """Load a whitespace-separated edge list.

    Lines starting with '#' are ignored. The loader preserves the direction in
    the file by default. If ``directed`` is false, each edge is inserted in both
    directions.
    """

    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"missing edge file: {p}")

    g = Graph()
    seen = 0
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
            g.add_e(a, b, "biz")
            if not directed:
                g.add_e(b, a, "biz")
            seen += 1
            if max_edges is not None and seen >= max_edges:
                break
    return g
