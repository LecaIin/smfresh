from _bootstrap import add_project_root

add_project_root()

import time
import config
from smfresh.exp.experiment_matrix import MatrixJob, run_matrix

MISSING_JOBS = [
    MatrixJob(
        name="missing_dblp_q2_q5",
        datasets=("dblp",),
        query_names=("Q2", "Q5"),
        max_edges=None,
        epochs=1,
        upd_per_epoch=config.PAPER_UPD_PER_EPOCH,
        query_per_template=1,
        max_matches=config.PAPER_MAX_MATCHES,
        max_cpct_nodes=config.PAPER_CPCT_MAX_NODES,
        max_children_per_node=config.PAPER_CPCT_MAX_CHILDREN_PER_NODE,
        selection_mode="paper",
        experiment="missing_template_points",
    ),
    MatrixJob(
        name="missing_youtube_q2_q4_q5_q6",
        datasets=("youtube",),
        query_names=("Q2", "Q4", "Q5", "Q6"),
        max_edges=None,
        epochs=1,
        upd_per_epoch=config.PAPER_UPD_PER_EPOCH,
        query_per_template=1,
        max_matches=config.PAPER_MAX_MATCHES,
        max_cpct_nodes=config.PAPER_CPCT_MAX_NODES,
        max_children_per_node=config.PAPER_CPCT_MAX_CHILDREN_PER_NODE,
        selection_mode="paper",
        experiment="missing_template_points",
    ),
]

def main():
    print("=" * 72, flush=True)
    print("[start] targeted missing-template experiment", flush=True)
    print("=" * 72, flush=True)

    t0 = time.perf_counter()
    run_matrix(MISSING_JOBS)
    dt = time.perf_counter() - t0

    print("=" * 72, flush=True)
    print(f"[done] total wall time = {dt:.2f}s", flush=True)
    print("=" * 72, flush=True)

if __name__ == "__main__":
    main()