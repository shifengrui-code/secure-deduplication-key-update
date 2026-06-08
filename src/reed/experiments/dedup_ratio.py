from pathlib import Path
from typing import Dict, Any, List
from matplotlib import pyplot as plt
from reed.experiments.common import (
    ensure_dirs,
    log_line,
    write_csv,
    reset_file,
    make_bytes,
    save_line_plot,
    LOG_DIR,
    CSV_DIR,
    FIG_DIR,
)
from reed.csp.store import CSPStore
from reed.client.service import upload_chunk


DB_PATH = Path("results") / "dedup_ratio_reed_csp.db"
LOG_PATH = LOG_DIR / "dedup_ratio.log"
CSV_PATH = CSV_DIR / "dedup_ratio.csv"
FIG_PATH = FIG_DIR / "dedup_ratio.png"


def make_datasets() -> Dict[str, List[bytes]]:
    # 完全重复：10 份相同 64KB
    base_dup = make_bytes(64 * 1024, 100)
    duplicate = [base_dup for _ in range(10)]

    # 部分重复：前 32KB 相同，后 32KB 不同
    shared_prefix = make_bytes(32 * 1024, 200)
    partial_overlap = [
        shared_prefix + make_bytes(32 * 1024, 300 + i)
        for i in range(10)
    ]

    # 完全随机：10 份都不同
    random_set = [
        make_bytes(64 * 1024, 400 + i)
        for i in range(10)
    ]

    return {
        "duplicate": duplicate,
        "partial_overlap": partial_overlap,
        "random": random_set,
    }


def estimate_physical_size(store: CSPStore) -> int:
    total = 0
    rows = store.list_objects()
    for _, remainder, gathered_enc, rhC, _ in rows:
        total += len(remainder)
        total += len(gathered_enc)
        total += len(rhC)
    return total


def run_one_dataset(dataset_name: str, dataset: List[bytes]) -> Dict[str, Any]:
    store = CSPStore(str(DB_PATH))
    reset_file(DB_PATH)
    store = CSPStore(str(DB_PATH))

    logical_size = 0

    for data in dataset:
        logical_size += len(data)
        upload_chunk(store, data)

    physical_size = estimate_physical_size(store)

    dedup_ratio = logical_size / physical_size if physical_size > 0 else 0
    space_saving_rate = (
        (logical_size - physical_size) / logical_size if logical_size > 0 else 0
    )

    row = {
        "dataset_name": dataset_name,
        "logical_size": logical_size,
        "physical_size": physical_size,
        "dedup_ratio": round(dedup_ratio, 6),
        "space_saving_rate": round(space_saving_rate, 6),
    }
    return row


def make_figures(rows: List[Dict[str, Any]]) -> None:
    x = [r["dataset_name"] for r in rows]
    y = [r["dedup_ratio"] for r in rows]

    save_line_plot(
        x=list(range(len(x))),
        ys=[y],
        labels=["Dedup ratio"],
        title="Dedup Ratio Comparison",
        xlabel="Dataset Index",
        ylabel="Dedup Ratio",
        out_path=FIG_PATH,
    )
    plt.axhline(y=1, linestyle="--", linewidth=1)


def main() -> None:
    ensure_dirs()
    reset_file(LOG_PATH)
    reset_file(CSV_PATH)
    reset_file(DB_PATH)

    log_line(LOG_PATH, "=== Dedup ratio experiment started ===")

    datasets = make_datasets()
    rows: List[Dict[str, Any]] = []

    for dataset_name, dataset in datasets.items():
        log_line(LOG_PATH, f"Running dataset: {dataset_name}")
        row = run_one_dataset(dataset_name, dataset)
        rows.append(row)

        log_line(
            LOG_PATH,
            (
                f"Result for {dataset_name}: "
                f"logical_size={row['logical_size']}, "
                f"physical_size={row['physical_size']}, "
                f"dedup_ratio={row['dedup_ratio']}, "
                f"space_saving_rate={row['space_saving_rate']}"
            ),
        )

    write_csv(CSV_PATH, rows)
    make_figures(rows)

    log_line(LOG_PATH, f"CSV saved to: {CSV_PATH}")
    log_line(LOG_PATH, f"Figure saved to: {FIG_PATH}")
    log_line(LOG_PATH, "=== Dedup ratio experiment finished ===")


if __name__ == "__main__":
    main()