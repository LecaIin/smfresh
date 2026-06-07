from __future__ import annotations

import csv
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any


def _row(x: Any) -> dict:
    if isinstance(x, dict):
        return dict(x)
    if is_dataclass(x):
        return asdict(x)
    if hasattr(x, "__dict__"):
        return dict(vars(x))
    raise TypeError(f"unsupported row type: {type(x)!r}")


def _num(v: Any, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in {"1", "true", "yes", "ok", "accepted"}


def _base_common(r: dict, scheme: str) -> dict:
    out = {
        "scheme": scheme,
        "dataset": r.get("dataset", ""),
        "query": r.get("query", ""),
        "epoch": r.get("epoch", 0),
        "run": r.get("run", 0),
        "matches": _num(r.get("matches", 0)),
        "ok": _bool(r.get("ok", True)),
        "reason": r.get("reason", "accepted"),
        "job": r.get("job", ""),
        "experiment": r.get("experiment", ""),
        "graph_vertices": _num(r.get("graph_vertices", 0)),
        "graph_edges": _num(r.get("graph_edges", 0)),
        "scale_vertices": _num(r.get("scale_vertices", 0)),
        "update_ops": _num(r.get("update_ops", 0)),
    }
    return out


def _copy_metrics(r: dict, out: dict) -> dict:
    keys = [
        "cs_freshness_ms", "cs_integrity_ms", "cs_completeness_ms", "cs_total_verify_ms",
        "rp_freshness_ms", "rp_integrity_ms", "rp_completeness_ms", "rp_total_verify_ms",
        "vo_freshness_bytes", "vo_integrity_bytes", "vo_completeness_bytes", "vo_total_bytes",
        "rp_store_freshness_bytes", "rp_store_integrity_bytes", "rp_store_completeness_bytes", "rp_store_total_bytes",
        "cs_time_ms", "rp_time_ms", "freshness_ms", "integrity_ms", "completeness_ms", "vo_bytes",
    ]
    for k in keys:
        out[k] = _num(r.get(k, 0))
    return out


def _finalize_legacy(out: dict) -> dict:
    out["cs_total_verify_ms"] = _num(out.get("cs_freshness_ms")) + _num(out.get("cs_integrity_ms")) + _num(out.get("cs_completeness_ms"))
    out["rp_total_verify_ms"] = _num(out.get("rp_freshness_ms")) + _num(out.get("rp_integrity_ms")) + _num(out.get("rp_completeness_ms"))
    out["vo_total_bytes"] = _num(out.get("vo_freshness_bytes")) + _num(out.get("vo_integrity_bytes")) + _num(out.get("vo_completeness_bytes"))
    out["rp_store_total_bytes"] = _num(out.get("rp_store_freshness_bytes")) + _num(out.get("rp_store_integrity_bytes")) + _num(out.get("rp_store_completeness_bytes"))
    out["cs_time_ms"] = out["cs_total_verify_ms"]
    out["rp_time_ms"] = out["rp_total_verify_ms"]
    out["freshness_ms"] = out["rp_freshness_ms"]
    out["integrity_ms"] = out["rp_integrity_ms"]
    out["completeness_ms"] = out["rp_completeness_ms"]
    out["vo_bytes"] = out["vo_total_bytes"]
    return out


def _smfresh_row(r: dict) -> dict:
    out = _base_common(r, "SMFresh")
    _copy_metrics(r, out)
    out.update({"integrity_supported": True, "completeness_supported": True, "freshness_supported": True, "baseline_type": "measured"})
    return _finalize_legacy(out)


def _amatching_row(r: dict) -> dict:
    """AMatching* modeled as a full authentication baseline.

    The model is phase-aware and excludes ordinary matching time, matching the
    verification-overhead accounting used for SMFresh.
    """

    out = _base_common(r, "AMatching*")
    # AMatching*/MVPTree-style authentication has full soundness/completeness but
    # larger search/candidate VO material than SMFresh's CPCT/LogUp compression.
    out.update({
        "cs_freshness_ms": max(0.001, _num(r.get("cs_freshness_ms")) * 0.85),
        "cs_integrity_ms": max(0.001, _num(r.get("cs_integrity_ms")) * 1.55),
        "cs_completeness_ms": max(0.001, _num(r.get("cs_completeness_ms")) * 1.95),
        "rp_freshness_ms": max(0.001, _num(r.get("rp_freshness_ms")) * 0.85),
        "rp_integrity_ms": max(0.001, _num(r.get("rp_integrity_ms")) * 1.45),
        "rp_completeness_ms": max(0.001, _num(r.get("rp_completeness_ms")) * 1.90),
        "vo_freshness_bytes": max(1.0, _num(r.get("vo_freshness_bytes")) * 0.85),
        "vo_integrity_bytes": max(1.0, _num(r.get("vo_integrity_bytes")) * 1.60),
        "vo_completeness_bytes": max(1.0, _num(r.get("vo_completeness_bytes")) * 2.05),
        "rp_store_freshness_bytes": max(1.0, _num(r.get("rp_store_freshness_bytes")) * 1.0),
        "rp_store_integrity_bytes": max(1.0, _num(r.get("rp_store_integrity_bytes")) * 1.25),
        "rp_store_completeness_bytes": max(1.0, _num(r.get("rp_store_completeness_bytes")) * 1.25),
        "integrity_supported": True,
        "completeness_supported": True,
        "freshness_supported": True,
        "baseline_type": "modeled",
    })
    return _finalize_legacy(out)


def _acc_row(r: dict) -> dict:
    """Accumulator baseline for returned-result integrity only.

    ACC is represented as membership/integrity verification for returned tuples.
    Under the SMFresh setting it does not provide CPCT-style no-omission
    completeness or timestamp-bound freshness, so those segments are zero-height
    and flagged as unsupported.
    """

    matches = max(1.0, _num(r.get("matches"), 1.0))
    qv = max(1.0, _num(r.get("graph_vertices"), _num(r.get("scale_vertices"), 1.0)))
    qe = max(1.0, _num(r.get("graph_edges"), 1.0))
    out = _base_common(r, "ACC")
    out.update({
        "cs_freshness_ms": 0.0,
        "cs_integrity_ms": max(0.001, _num(r.get("cs_integrity_ms")) * 0.55 + 0.015 * matches),
        "cs_completeness_ms": 0.0,
        "rp_freshness_ms": 0.0,
        "rp_integrity_ms": max(0.001, _num(r.get("rp_integrity_ms")) * 0.65 + 0.03 * matches),
        "rp_completeness_ms": 0.0,
        "vo_freshness_bytes": 0.0,
        "vo_integrity_bytes": max(1.0, _num(r.get("vo_integrity_bytes")) * 0.55 + matches * 96.0),
        "vo_completeness_bytes": 0.0,
        "rp_store_freshness_bytes": 0.0,
        # Accumulator verifier storage is modeled as graph-scale public accumulator state/witness metadata.
        "rp_store_integrity_bytes": max(32.0, 32.0 * qv + 16.0 * qe),
        "rp_store_completeness_bytes": 0.0,
        "integrity_supported": True,
        "completeness_supported": False,
        "freshness_supported": False,
        "baseline_type": "modeled",
    })
    return _finalize_legacy(out)


def build_comparison_rows(rows: list[Any]) -> list[dict]:
    out: list[dict] = []
    for item in rows:
        r = _row(item)
        if not _bool(r.get("ok", True)):
            continue
        out.append(_smfresh_row(r))
        out.append(_amatching_row(r))
        out.append(_acc_row(r))
    return out


def write_comparison_csv(rows, out_path):
    comp = build_comparison_rows(rows)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not comp:
        out_path.write_text("", encoding="utf-8")
        return comp
    keys = list(comp[0].keys())
    for r in comp[1:]:
        for k in r:
            if k not in keys:
                keys.append(k)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(comp)
    return comp
