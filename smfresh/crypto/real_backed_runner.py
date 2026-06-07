"""Run logical SMFresh plus real-crypto sidecar verification in one command."""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from time import perf_counter

from smfresh.crypto.real_crypto_runtime import load_real_crypto_backends, real_crypto_available
from smfresh.crypto.real_query_materializer import materialize_real_query_sidecar
from smfresh.crypto.real_query_verifier import verify_real_query_sidecar
from smfresh.exp.runner import run_all


def _row(x):
    if isinstance(x, dict):
        return dict(x)
    if is_dataclass(x):
        return asdict(x)
    if hasattr(x, "__dict__"):
        return dict(vars(x))
    return {"value": str(x)}


def run_real_backed_demo(out_path: str | Path = "outputs/tables/summary_real_backed_demo.json") -> dict:
    logical_records = [_row(x) for x in run_all()]

    if not real_crypto_available():
        payload = {
            "ok": False,
            "reason": "real crypto unavailable",
            "logical_records": logical_records,
            "real_crypto": None,
        }
    else:
        b = load_real_crypto_backends()
        t0 = perf_counter()
        sidecar = materialize_real_query_sidecar(
            b,
            hvc_vector=[11, 22, 33, 44, 55],
            opening_coords=[0, 2, 4],
            layout_hash="real-backed-demo-layout",
            epoch=1,
        )
        cs_ms = (perf_counter() - t0) * 1000.0

        t1 = perf_counter()
        verify = verify_real_query_sidecar(sidecar)
        rp_ms = (perf_counter() - t1) * 1000.0

        payload = {
            "ok": bool(verify.ok),
            "reason": verify.reason,
            "logical_records": logical_records,
            "real_crypto": {
                "cs_materialize_ms": cs_ms,
                "rp_verify_ms": rp_ms,
                "hvc_openings": verify.hvc_openings,
                "remainder_openings": verify.remainder_openings,
                "derivative_openings": verify.derivative_openings,
                "sidecar": sidecar.to_json(),
            },
        }

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload
