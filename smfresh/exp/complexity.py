"""Small LaTeX helpers for the paper's complexity discussion."""

from __future__ import annotations

from pathlib import Path

import config


ROWS = [
    {
        "scheme": "SMFresh",
        "state": "HVC-LogUpLDR",
        "integrity": r"KZG-HVC openings + MatchNode binding",
        "completeness": r"CPCT exact child-set coverage",
        "freshness": r"timestamp-bound state header",
        "verifier": r"$O(|\mathsf{Open}|+|\mathsf{CPCT}|)$",
    },
    {
        "scheme": "AMatching*",
        "state": "ADS roots",
        "integrity": r"authenticated candidate/search trace",
        "completeness": r"recursive search-space proof",
        "freshness": r"dynamic root anchor",
        "verifier": r"$O(|\mathsf{VO.F}|+|\mathsf{VO.S}|)$",
    },
    {
        "scheme": "ACC",
        "state": "accumulator",
        "integrity": r"membership witnesses for returned records",
        "completeness": r"N/A",
        "freshness": r"latest accumulator value",
        "verifier": r"$O(|E(R_q)|+|V(R_q)|)$",
    },
]


def write_complexity_table(path: str | Path | None = None) -> Path:
    if path is None:
        path = config.OUT_DIR / "tables" / "table_complexity_summary.tex"
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        r"\begin{tabular}{lllll}",
        r"\toprule",
        r"Scheme & State anchor & Integrity & Completeness & RP cost \\",
        r"\midrule",
    ]
    for r in ROWS:
        lines.append(
            f"{r['scheme']} & {r['state']} & {r['integrity']} & {r['completeness']} & {r['verifier']} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
