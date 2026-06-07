from __future__ import annotations

import csv
from pathlib import Path
from statistics import mean
from typing import Any


def _read_csv(path: str | Path) -> list[dict]:
    path = Path(path)
    if not path.exists():
        return []
    with path.open(newline='', encoding='utf-8') as f:
        return [dict(r) for r in csv.DictReader(f)]


def _num(x: Any, default: float = 0.0) -> float:
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def _bool(x: Any) -> bool:
    if isinstance(x, bool):
        return x
    return str(x).strip().lower() in {'1', 'true', 'yes', 'ok', 'accepted'}


def _fmt(x: Any, digits: int = 2) -> str:
    try:
        return f'{float(x):.{digits}f}'
    except (TypeError, ValueError):
        return str(x)


def _escape_tex(s: Any) -> str:
    t = str(s)
    return (t.replace('\\', r'\textbackslash{}').replace('&', r'\&').replace('%', r'\%').replace('$', r'\$').replace('#', r'\#').replace('_', r'\_').replace('{', r'\{').replace('}', r'\}').replace('~', r'\textasciitilde{}').replace('^', r'\textasciicircum{}'))


def group_mean(rows: list[dict], keys: tuple[str, ...]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        if not _bool(r.get('ok', True)):
            continue
        groups.setdefault(tuple(r.get(k, '') for k in keys), []).append(r)
    metric_keys = [
        'cs_total_verify_ms', 'rp_total_verify_ms', 'vo_total_bytes', 'rp_store_total_bytes',
        'cs_integrity_ms', 'cs_completeness_ms', 'cs_freshness_ms',
        'rp_integrity_ms', 'rp_completeness_ms', 'rp_freshness_ms',
        'matches', 'ok_rate'
    ]
    out = []
    for key, rs in sorted(groups.items()):
        item = {k: v for k, v in zip(keys, key)}
        item['runs'] = len(rs)
        for m in metric_keys:
            if m == 'ok_rate':
                item[m] = mean(1.0 if _bool(r.get('ok', True)) else 0.0 for r in rs)
            else:
                item[m] = mean(_num(r.get(m)) for r in rs)
        for flag in ('integrity_supported', 'completeness_supported', 'freshness_supported', 'baseline_type'):
            vals = [r.get(flag) for r in rs if flag in r]
            if vals:
                item[flag] = vals[0]
        out.append(item)
    return out


def write_csv(rows: list[dict], out_path: str | Path) -> list[dict]:
    out_path = Path(out_path); out_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        out_path.write_text('', encoding='utf-8'); return rows
    fields = list(rows[0].keys())
    with out_path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)
    return rows


def write_smfresh_summary_table(src: str | Path, out_path: str | Path) -> None:
    rows = [r for r in _read_csv(src) if str(r.get('scheme', 'SMFresh')) == 'SMFresh' and _bool(r.get('ok', True))]
    agg = group_mean(rows, ('dataset', 'query'))
    lines = [r'\begin{tabular}{l l r r r r}', r'\toprule', r'Dataset & Query & CS(ms) & RP(ms) & VO(KB) & Matches \\', r'\midrule']
    for r in agg:
        lines.append(f"{_escape_tex(r['dataset'])} & {_escape_tex(r['query'])} & {_fmt(r['cs_total_verify_ms'])} & {_fmt(r['rp_total_verify_ms'])} & {_fmt(r['vo_total_bytes'] / 1024.0)} & {_fmt(r['matches'], 1)} \\")
    lines += [r'\bottomrule', r'\end{tabular}']
    out_path = Path(out_path); out_path.parent.mkdir(parents=True, exist_ok=True); out_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def _support_cell(v: Any) -> str:
    return r'\checkmark' if _bool(v) else 'N/A'


def write_capability_table(src: str | Path, out_path: str | Path) -> None:
    rows = _read_csv(src)
    if not rows:
        Path(out_path).write_text('', encoding='utf-8'); return
    agg = group_mean(rows, ('scheme',))
    lines = [r'\begin{tabular}{l c c c r r}', r'\toprule', r'Scheme & Integrity & Completeness & Freshness & RP(ms) & VO(KB) \\', r'\midrule']
    for r in agg:
        lines.append(f"{_escape_tex(r['scheme'])} & {_support_cell(r.get('integrity_supported', True))} & {_support_cell(r.get('completeness_supported', True))} & {_support_cell(r.get('freshness_supported', True))} & {_fmt(r['rp_total_verify_ms'])} & {_fmt(r['vo_total_bytes'] / 1024.0)} \\")
    lines += [r'\bottomrule', r'\end{tabular}']
    out_path = Path(out_path); out_path.parent.mkdir(parents=True, exist_ok=True); out_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def make_paper_tables(summary_csv: str | Path, comparison_csv: str | Path, out_dir: str | Path = 'outputs/tables') -> None:
    out_dir = Path(out_dir)
    write_smfresh_summary_table(summary_csv, out_dir / 'table_smfresh_summary.tex')
    write_capability_table(comparison_csv, out_dir / 'table_capability_comparison.tex')
