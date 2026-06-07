"""Global experiment configuration for the SMFresh reproduction code.

Project layout:

SMFresh/
  config.py
  data/raw/*.txt
  data/trusted_setup/*.txt
  scripts/*.py
  smfresh/...

Run scripts from the project root.  scripts/_bootstrap.py also adds the project
root to sys.path automatically.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent
ROOT_DIR = ROOT

DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
DATA_RAW_DIR = RAW_DIR
RAW_DATA_DIR = RAW_DIR
TRUSTED_SETUP_DIR = DATA_DIR / "trusted_setup"
TRUSTED_SETUP_PATH = TRUSTED_SETUP_DIR / "trusted_setup.txt"

OUT_DIR = ROOT / "outputs"
OUTPUT_DIR = OUT_DIR
TABLE_DIR = OUT_DIR / "tables"
FIGURE_DIR = OUT_DIR / "figures"
LOG_DIR = OUT_DIR / "logs"
CACHE_DIR = OUT_DIR / "cache"

# ---------------------------------------------------------------------------
# Global reproducibility knobs.
# ---------------------------------------------------------------------------

SEED = 2026

# Query templates used in the paper workload.
QUERY_NAMES = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7", "Q8")
QUERY_TEMPLATE_NAMES = QUERY_NAMES

# AMatching-style labeled workload:
# for each data graph and each query template, generate 100 labeled query graphs.
QUERY_PER_TEMPLATE = 100
PAPER_QUERY_PER_TEMPLATE = 100
PAPER_QUERY_NAMES = QUERY_NAMES
PAPER_TEMPLATE_NAMES = QUERY_NAMES

# The paper experiment does not measure initialization.  It measures update-time
# verification overhead under 5 update rounds, with a query verification after
# every update round.
EPOCHS = 5
PAPER_EPOCHS = 5
PAPER_MEASURE_INIT = False
PAPER_QUERY_EVERY_EPOCH = True
VERIFY_GAP = 1
PAPER_VERIFY_GAP = 1

# Business/system update intensity per epoch.  Keep this explicit so changing it
# is visible in the paper artifact.
UPD_PER_EPOCH = 5000
PAPER_UPD_PER_EPOCH = 5000
TIME_EDGES = 20
PAPER_TIME_EDGES = 20

# Read full real graphs in paper mode.  Do not set this to 2000 unless you are
# intentionally running a quick/debug workload.
PAPER_MAX_EDGES = None
MATRIX_MODE = "paper"

# ---------------------------------------------------------------------------
# Unbounded execution settings.
#
# Do not truncate CPCT expansion, child-set size, or result enumeration.
# A query therefore runs to completion unless the operating system terminates
# the process because of time or memory.
# ---------------------------------------------------------------------------

CPCT_MAX_NODES = 500_000
CPCT_MAX_CHILDREN_PER_NODE = 500_000
PAPER_CPCT_MAX_NODES = 500_000
PAPER_CPCT_MAX_CHILDREN_PER_NODE = 500_000

PAPER_MAX_MATCHES = None
PAPER_QUERY_ATTEMPTS = 100

# ---------------------------------------------------------------------------
# Datasets and labels.
# ---------------------------------------------------------------------------

PAPER_DATASETS = (
    "email",
    "dblp",
    "youtube",
    "wiki_temporal",
    "synthetic_1m",
)
# Full Patents is intentionally excluded from the Q1-Q8 template workload.
# Patents is evaluated separately as a scale experiment, following AMatching.
PAPER_TEMPLATE_DATASETS = PAPER_DATASETS

LABEL_CNT = {
    "email": 20,
    "dblp": 15,
    "youtube": 25,
    "patents": 20,
    "wiki_temporal": 20,
    "synthetic_1m": 20,
}

RAW_FILES = {
    "email": "snap-Email-Enron.txt",
    "dblp": "snap-com-dblp.txt",
    "youtube": "snap-com-youtube.txt",
    "patents": "snap-cit-Patents.txt",
    "wiki_temporal": "snap-wiki-talk-temporal.txt",
    "synthetic_1m": "synthetic_graph_1M_nodes.txt",
}

# Patents/PT scaling experiment.  This is separate from the Q1-Q8 template
# workload because the full PT graph is very large.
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

# Keep PT scaling plots readable by default.  Set this to QUERY_NAMES if you
# want Q1-Q8 at every PT scale.
PAPER_PT_QUERY_NAMES = ("Q5", "Q8")
PAPER_PT_QUERY_PER_TEMPLATE = 100
PAPER_PT_EPOCHS = 5
PAPER_PT_UPD_PER_EPOCH = 5000
PAPER_PT_VERIFY_GAP = 1
PAPER_PT_MAX_EDGES = None

# ---------------------------------------------------------------------------
# Quick / smoke settings.
# These are not the paper workload.  They are only for fast sanity checks via:
#   $env:SMFRESH_MATRIX_MODE="quick"
# ---------------------------------------------------------------------------

QUICK_DATASETS = ("email",)
QUICK_MAX_EDGES = 2000
QUICK_EPOCHS = 1
QUICK_UPD_PER_EPOCH = 50
QUICK_VERIFY_GAP = 1
QUICK_QUERY_PER_TEMPLATE = 1
QUICK_QUERY_NAMES = ("Q1",)
QUICK_MAX_MATCHES = None
QUICK_QUERY_ATTEMPTS = 50
QUICK_CPCT_MAX_NODES = None
QUICK_CPCT_MAX_CHILDREN_PER_NODE = None

# Backward-compatible names used by older scripts.  They intentionally point to
# quick settings so run_real_smoke.py remains small, while run_experiment_matrix.py
# uses PAPER_* settings by default.
REAL_DATASETS = QUICK_DATASETS
REAL_MAX_EDGES = QUICK_MAX_EDGES
REAL_EPOCHS = QUICK_EPOCHS
REAL_UPD_PER_EPOCH = QUICK_UPD_PER_EPOCH
REAL_VERIFY_GAP = QUICK_VERIFY_GAP
REAL_QUERY_PER_TEMPLATE = QUICK_QUERY_PER_TEMPLATE
REAL_QUERY_NAMES = QUICK_QUERY_NAMES
REAL_MAX_MATCHES = None
REAL_QUERY_ATTEMPTS = QUICK_QUERY_ATTEMPTS

REAL_SMOKE_MAX_EDGES = 1000
REAL_SMOKE_EPOCHS = 1
REAL_SMOKE_UPD_PER_EPOCH = 20
REAL_SMOKE_QUERY_PER_TEMPLATE = 1
REAL_SMOKE_QUERY_NAMES = ("Q1",)
REAL_SMOKE_MAX_MATCHES = None
REAL_SMOKE_QUERY_ATTEMPTS = 20
REAL_SMOKE_CPCT_MAX_NODES = None
REAL_SMOKE_CPCT_MAX_CHILDREN_PER_NODE = None

REAL_FULL_DATASETS = ("email", "dblp")
REAL_FULL_MAX_EDGES = 20000
REAL_FULL_EPOCHS = 3
REAL_FULL_UPD_PER_EPOCH = 500
REAL_FULL_QUERY_PER_TEMPLATE = 2
REAL_FULL_QUERY_NAMES = ("Q1", "Q2", "Q3", "Q4", "Q5", "Q6")
REAL_FULL_MAX_MATCHES = None
REAL_FULL_QUERY_ATTEMPTS = 50
REAL_FULL_CPCT_MAX_NODES = None
REAL_FULL_CPCT_MAX_CHILDREN_PER_NODE = None

# ---------------------------------------------------------------------------
# Protocol / cryptographic parameters.
# ---------------------------------------------------------------------------

LOGUP_M = 4

# ---------------------------------------------------------------------------
# Analytical baseline model parameters.
# These do not change SMFresh.  They derive capability-aware AMatching*/ACC
# comparison rows from measured SMFresh workload statistics.
# ---------------------------------------------------------------------------

AMATCHING_CS_SCALE = 1.35
AMATCHING_INTEGRITY_SCALE = 1.20
AMATCHING_COMPLETENESS_SCALE = 1.80
AMATCHING_FRESHNESS_SCALE = 0.80
AMATCHING_VO_SCALE = 1.60

ACC_INTEGRITY_SCALE = 0.70
ACC_FRESHNESS_SCALE = 0.60
ACC_VO_PER_RESULT_EDGE = 96
ACC_LABEL_WITNESS_BYTES = 48