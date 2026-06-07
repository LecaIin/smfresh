from _bootstrap import add_project_root

add_project_root()

import time
import config
from smfresh.exp.experiment_matrix import MatrixJob, run_matrix
from smfresh.exp.real_runner import available_datasets

PT_SCALES = (
    20_000,
    40_000,
    80_000,
    160_000,
    320_000,
    640_000,
    # 1_280_000,
    # 2_560_000,
)
QUERY_NAMES = ("Q7",)


def main() -> None:
    pt_path = config.RAW_DIR / config.RAW_FILES["patents"]
    if not pt_path.exists():
        raise SystemExit(f"[skip] patents dataset is not available: {pt_path}")

    print("=" * 72, flush=True)
    print("[start] one-shot Patents scale experiment", flush=True)
    print(f"[scales] {', '.join(str(x) for x in PT_SCALES)} vertices", flush=True)
    print(f"[queries] {', '.join(QUERY_NAMES)}", flush=True)
    print("[setting] per_template=1, epochs=1", flush=True)
    print("=" * 72, flush=True)

    jobs = [
        MatrixJob(
            name=f"one_shot_pt_scale_{scale}",
            datasets=("patents",),
            query_names=QUERY_NAMES,
            max_edges=None,
            epochs=1,
            upd_per_epoch=config.PAPER_UPD_PER_EPOCH,
            query_per_template=1,
            max_matches=config.PAPER_MAX_MATCHES,
            max_cpct_nodes=config.PAPER_CPCT_MAX_NODES,
            max_children_per_node=config.PAPER_CPCT_MAX_CHILDREN_PER_NODE,
            max_vertices=scale,
            selection_mode="paper",
            experiment="one_shot_pt_scale",
        )
        for scale in PT_SCALES
    ]

    t0 = time.perf_counter()
    run_matrix(jobs)
    dt = time.perf_counter() - t0
    print("=" * 72, flush=True)
    print(f"[done] total wall time = {dt:.2f}s", flush=True)
    print("=" * 72, flush=True)


if __name__ == "__main__":
    main()
