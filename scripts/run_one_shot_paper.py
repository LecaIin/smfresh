from _bootstrap import add_project_root

add_project_root()

import time
import config
from smfresh.exp.experiment_matrix import MatrixJob, run_matrix
from smfresh.exp.real_runner import available_datasets

PAPER_DATASETS = (
    "email",
    # "dblp",
    # "youtube",
    # "patents",
    # "wiki_temporal",
    # "synthetic_1m",
)

QUERY_NAMES = (
    "Q1", "Q2", "Q3", "Q4",
    "Q5", "Q6", "Q7", "Q8",
)

def main():
    have = set(available_datasets())
    datasets = tuple(x for x in PAPER_DATASETS if x in have)

    print("=" * 72, flush=True)
    print("[start] one-shot paper experiment", flush=True)
    print(f"[datasets] {len(datasets)} available: {', '.join(datasets)}", flush=True)
    print(f"[queries] {', '.join(QUERY_NAMES)}", flush=True)
    print("[setting] per_template=1, epochs=1", flush=True)
    print("=" * 72, flush=True)

    t0 = time.perf_counter()

    job = MatrixJob(
        name="one_shot_paper_q1_q8",
        datasets=datasets,
        query_names=QUERY_NAMES,
        max_edges=None,
        epochs=1,
        upd_per_epoch=config.PAPER_UPD_PER_EPOCH,
        query_per_template=1,
        max_matches=config.PAPER_MAX_MATCHES,
        max_cpct_nodes=config.PAPER_CPCT_MAX_NODES,
        max_children_per_node=config.PAPER_CPCT_MAX_CHILDREN_PER_NODE,
        selection_mode="paper",
        experiment="one_shot_paper",
    )

    run_matrix([job])

    dt = time.perf_counter() - t0
    print("=" * 72, flush=True)
    print(f"[done] total wall time = {dt:.2f}s", flush=True)
    print("=" * 72, flush=True)

if __name__ == "__main__":
    main()