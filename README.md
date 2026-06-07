# SMFresh Artifact

This repository contains the reproduction code for **SMFresh: A Freshness-Aware Verification Scheme for Outsourced Subgraph Matching**.

SMFresh evaluates outsourced subgraph matching under four metrics used in the paper:

1. **CS proof-generation time**
2. **RP verification time**
3. **VO size**
4. **DO update maintenance time**

The evaluated matching semantics are **directed, vertex-labeled, injective, non-induced subgraph matching**.

## 1. Repository layout

Run all commands from the repository root:

```text
SMFresh/
├── config.py
├── scripts/
│   ├── fetch_ckzg_trusted_setup.py
│   ├── run_smfresh.py
│   ├── run_smfresh_real_crypto.py
│   ├── run_experiment_matrix.py
│   ├── run_one_shot_paper.py
│   ├── run_one_shot_pt_scale.py
│   ├── merge_one_shot_results.py
│   └── make_all_outputs.py
├── smfresh/
│   ├── algebra/
│   ├── crypto/
│   ├── graph/
│   ├── ldr/
│   ├── cpct/
│   ├── protocol/
│   ├── vo/
│   └── exp/
├── data/
│   ├── raw/
│   └── trusted_setup/
└── outputs/
    ├── tables/
    ├── figures/
    ├── logs/
    └── cache/
```

`config.py` must be placed in the repository root. The helper `scripts/_bootstrap.py` adds the root directory to `sys.path` for standalone scripts.

## 2. Environment setup

The code was developed with Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
# .venv\Scripts\activate         # Windows PowerShell

pip install -r requirements.txt
```

The real cryptographic implementation uses:

- `py_ecc` for BLS12-381 group operations and BLS-style authorization;
- `ckzg` for KZG commitments and evaluation openings.

## 3. Datasets

The current ICDE paper uses the following graph datasets:

| Dataset name in code | Paper name | Raw file expected under `data/raw/` |
|---|---|---|
| `email` | Email (em) | `snap-Email-Enron.txt` |
| `dblp` | DBLP (db) | `snap-com-dblp.txt` |
| `youtube` | Youtube (yt) | `snap-com-youtube.txt` |
| `patents` | Patents (pt) | `snap-cit-Patents.txt` |

Do **not** include Wiki-Talk or synthetic graphs in the current ICDE reproduction unless you intentionally run extra experiments not reported in the paper.

The graph statistics reported in the paper are:

| Dataset | \|V(G)\| | \|E(G)\| | \|Σ\| | Δmax |
|---|---:|---:|---:|---:|
| Email (em) | 36,692 | 183,831 | 20 | 1,383 |
| DBLP (db) | 317,080 | 1,049,866 | 15 | 343 |
| Youtube (yt) | 1,134,890 | 2,987,624 | 25 | 28,754 |
| Patents (pt) | 3,774,768 | 16,518,947 | 20 | 793 |

Place the raw files as:

```text
data/raw/snap-Email-Enron.txt
data/raw/snap-com-dblp.txt
data/raw/snap-com-youtube.txt
data/raw/snap-cit-Patents.txt
```

## 4. Trusted setup

The KZG backend requires a trusted setup file at:

```text
data/trusted_setup/trusted_setup.txt
```

If the file is not present, fetch it with:

```bash
python scripts/fetch_ckzg_trusted_setup.py
```

## 5. Current-paper configuration

Before running the paper workload, make sure `config.py` matches the ICDE paper. In particular, use the following paper-level settings:

```python
QUERY_NAMES = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7", "Q8")
PAPER_QUERY_NAMES = QUERY_NAMES
PAPER_TEMPLATE_NAMES = QUERY_NAMES

PAPER_QUERY_PER_TEMPLATE = 50

PAPER_DATASETS = (
    "email",
    "dblp",
    "youtube",
    "patents",
)

PAPER_TEMPLATE_DATASETS = (
    "email",
    "dblp",
    "youtube",
)

PAPER_PT_DATASET = "patents"
PAPER_PT_SCALES = (
    20_000,
    40_000,
    80_000,
    160_000,
    320_000,
    640_000,
    1_280_000,
    2_560_000,
)
PAPER_PT_QUERY_NAMES = ("Q2", "Q7")
PAPER_PT_QUERY_PER_TEMPLATE = 50

PAPER_EPOCHS = 67
PAPER_UPD_PER_EPOCH = 5000
PAPER_VERIFY_GAP = 3

LOGUP_M = 4
MATRIX_MODE = "paper"
```

The current paper version implements freshness through **timestamp-bound state authorization**: the latest timestamp is bound to the HVC-LogUpLDR commitment through DO authorization. It should not use time-associated graph records or system-labeled temporal structures.

If older local scripts still refer to `TIME_EDGES`, `PAPER_TIME_EDGES`, `make_time_graph`, or `replace_time_ops`, these paths are legacy code and should not be used for the current ICDE experiments.

## 6. Smoke tests

Run a lightweight functionality test:

```bash
python scripts/run_smfresh.py
```

Run the real-cryptography demo:

```bash
python scripts/run_smfresh_real_crypto.py
```

These tests are only sanity checks. They do not reproduce the full paper workload.

## 7. Reproducing the paper experiments

### 7.1 Query-template experiment on Email, DBLP, and Youtube

This corresponds to the paper experiment varying query templates Q1--Q8 on em/db/yt.

Use the current-paper configuration in Section 5, especially:

```python
PAPER_TEMPLATE_DATASETS = ("email", "dblp", "youtube")
PAPER_QUERY_NAMES = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7", "Q8")
PAPER_QUERY_PER_TEMPLATE = 50
```

Then run:

```bash
python scripts/run_experiment_matrix.py
python scripts/make_all_outputs.py
```

Main outputs:

```text
outputs/tables/summary_real_matrix.csv
outputs/tables/summary_comparison.csv
outputs/tables/summary_agg.csv
outputs/figures/
```

This experiment supports the figure that reports CS proof-generation time, RP verification time, and VO size under different query templates.

### 7.2 Patents scalability experiment

This corresponds to the paper scalability experiment on sampled Patents graphs, varying the number of vertices and reporting results for Q2 and Q7.

Use:

```python
PAPER_PT_DATASET = "patents"
PAPER_PT_QUERY_NAMES = ("Q2", "Q7")
PAPER_PT_QUERY_PER_TEMPLATE = 50
PAPER_PT_SCALES = (
    20_000,
    40_000,
    80_000,
    160_000,
    320_000,
    640_000,
    1_280_000,
    2_560_000,
)
```

Then run:

```bash
python scripts/run_one_shot_pt_scale.py
python scripts/merge_one_shot_results.py
python scripts/make_all_outputs.py
```

Main outputs:

```text
outputs/tables/summary_real_matrix.csv
outputs/tables/summary_one_shot_all.csv
outputs/tables/summary_comparison.csv
outputs/figures/
```

If your local `scripts/run_one_shot_pt_scale.py` still contains a reduced scale list or only one query, update its `PT_SCALES` and `QUERY_NAMES` to match the configuration above.

### 7.3 DO update-maintenance experiment

This experiment evaluates SMFresh DO-side update maintenance on Email, DBLP, and Youtube.

The plotting script expects six CSV files:

```text
email_smfresh_do_single_batch_update_cost.csv
email_smfresh_do_frequency_total_cost.csv
dblp_smfresh_do_single_batch_update_cost.csv
dblp_smfresh_do_frequency_total_cost.csv
youtube_smfresh_do_single_batch_update_cost.csv
youtube_smfresh_do_frequency_total_cost.csv
```

Place these CSV files under a directory such as:

```text
data/raw/wt_do_update_benchmark_results/
```

Then run the plotting script:

```bash
python scripts/plot_smfresh_do_update_cost_em_db_yt_v2.py \
    --input-dir data/raw/wt_do_update_benchmark_results \
    --output-dir outputs/figures/do_update \
    --metric median_s
```

Expected outputs:

```text
outputs/figures/do_update/smfresh_do_single_batch_update_cost_em_db_yt.png
outputs/figures/do_update/smfresh_do_single_batch_update_cost_em_db_yt.pdf
outputs/figures/do_update/smfresh_do_frequency_total_cost_em_db_yt.png
outputs/figures/do_update/smfresh_do_frequency_total_cost_em_db_yt.pdf
```

The first figure varies the per-batch update size. The second fixes the total update budget and varies the per-round batch size.

## 8. Generating final paper figures

The repository produces raw and aggregated experiment outputs under `outputs/`. If you use the final paper plotting scripts, run them after the corresponding CSV files have been generated.

Typical workflow:

```bash
python scripts/run_experiment_matrix.py
python scripts/run_one_shot_pt_scale.py
python scripts/merge_one_shot_results.py
python scripts/make_all_outputs.py
```

Then run the figure-specific plotting scripts used for the final paper layout, if present:

```bash
python scripts/group1_without_freshness_english.py
python scripts/group2_pt_scale_time_without_freshness_interval_refined_english.py
python scripts/group3_vo_size_total_rebalanced_mb_solid_acc_compressed_font28_english.py
python scripts/plot_smfresh_do_update_cost_em_db_yt_v2.py \
    --input-dir data/raw/wt_do_update_benchmark_results \
    --output-dir outputs/figures/do_update \
    --metric median_s
```

The final plotting scripts may require copying or moving generated CSV files to the input paths expected by each script.

## 9. Baselines

The paper compares SMFresh with two representative baselines:

- **AMatching**, a full-authentication baseline that verifies candidate generation and recursive authenticated search/pruning evidence;
- **ACC**, an accumulator-based integrity baseline that verifies returned graph records through accumulator membership witnesses but does not provide a search-space coverage proof.

The artifact uses the same data graphs, injected labels, query templates, and generated query instances across the compared schemes. ACC is reported as N/A for semantic completeness because it does not verify no-omission.

## 10. Output files

Common output locations:

```text
outputs/tables/summary.csv
outputs/tables/summary_real_matrix.csv
outputs/tables/summary_comparison.csv
outputs/tables/summary_agg.csv
outputs/tables/table_smfresh_summary.tex
outputs/tables/table_capability_comparison.tex
outputs/figures/
outputs/logs/
outputs/cache/
```

## 11. Reproducibility notes

- Run all scripts from the repository root.
- Use the same random seed in `config.py`.
- Use the same dataset file names as listed above.
- Full graph runs can be expensive; run smoke tests before launching full experiments.
- Slight timing differences are expected across hardware and dependency versions.
- Remove transient files before release, including `__pycache__/`, `*.pyc`, local logs, absolute paths, and machine-specific files.

## 12. License

Add a license before public release, subject to your institution's policy.
