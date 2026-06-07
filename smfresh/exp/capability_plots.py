from __future__ import annotations

import csv
from dataclasses import asdict, is_dataclass
from pathlib import Path
from statistics import mean
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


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


def _scheme_agg(rows: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = {}

    for r in rows:
        scheme = str(r.get("scheme", ""))
        if not scheme:
            continue
        groups.setdefault(scheme, []).append(r)

    out = []
    for scheme, rs in sorted(groups.items()):
        integrity_supported = any(_bool(r.get("integrity_supported", True)) for r in rs)
        completeness_supported = any(_bool(r.get("completeness_supported", True)) for r in rs)
        freshness_supported = any(_bool(r.get("freshness_supported", True)) for r in rs)

        out.append(
            {
                "scheme": scheme,
                "integrity_ms": mean(_num(r.get("integrity_ms")) for r in rs),
                "completeness_ms": mean(_num(r.get("completeness_ms")) for r in rs)
                if completeness_supported
                else 0.0,
                "freshness_ms": mean(_num(r.get("freshness_ms")) for r in rs)
                if freshness_supported
                else 0.0,
                "vo_bytes": mean(_num(r.get("vo_bytes")) for r in rs),
                "integrity_supported": integrity_supported,
                "completeness_supported": completeness_supported,
                "freshness_supported": freshness_supported,
            }
        )

    order = {"SMFresh": 0, "AMatching*": 1, "ACC": 2}
    out.sort(key=lambda r: order.get(r["scheme"], 99))
    return out


def plot_capability_verification(src: Any, out_path: str | Path) -> None:
    rows = _scheme_agg(_read_rows(src))
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not rows:
        return

    labels = [r["scheme"] for r in rows]
    x = list(range(len(rows)))

    integrity = [_num(r["integrity_ms"]) for r in rows]
    completeness = [_num(r["completeness_ms"]) for r in rows]
    freshness = [_num(r["freshness_ms"]) for r in rows]

    fig, ax = plt.subplots(figsize=(6.5, 4.0))

    ax.bar(x, integrity, label="Integrity")
    ax.bar(x, completeness, bottom=integrity, label="Completeness")
    bottom2 = [a + b for a, b in zip(integrity, completeness)]
    ax.bar(x, freshness, bottom=bottom2, label="Freshness")

    for i, r in enumerate(rows):
        if not r.get("completeness_supported", True):
            ax.text(
                i,
                integrity[i] + max(max(integrity + completeness + freshness), 1.0) * 0.03,
                "Comp. N/A",
                ha="center",
                va="bottom",
                fontsize=8,
            )

    ax.set_ylabel("RP verification time (ms)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def plot_capability_vo_size(src: Any, out_path: str | Path) -> None:
    rows = _scheme_agg(_read_rows(src))
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not rows:
        return

    labels = [r["scheme"] for r in rows]
    x = list(range(len(rows)))
    vo_kb = [_num(r["vo_bytes"]) / 1024.0 for r in rows]

    fig, ax = plt.subplots(figsize=(6.5, 4.0))
    ax.bar(x, vo_kb)

    for i, r in enumerate(rows):
        if not r.get("completeness_supported", True):
            ax.text(
                i,
                vo_kb[i] + max(max(vo_kb), 1.0) * 0.03,
                "Comp. N/A",
                ha="center",
                va="bottom",
                fontsize=8,
            )

    ax.set_ylabel("VO size (KB)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)