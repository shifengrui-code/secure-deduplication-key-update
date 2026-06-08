import csv
import os
import time
from pathlib import Path
from typing import Dict, List, Any
import matplotlib.pyplot as plt

RESULTS_DIR = Path("results")
LOG_DIR = RESULTS_DIR / "logs"
CSV_DIR = RESULTS_DIR / "csv"
FIG_DIR = RESULTS_DIR / "figures"


def ensure_dirs() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    CSV_DIR.mkdir(parents=True, exist_ok=True)
    FIG_DIR.mkdir(parents=True, exist_ok=True)


def now_str() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def log_line(log_path: Path, message: str) -> None:
    line = f"[{now_str()}] {message}"
    print(line)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def write_csv(csv_path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        return

    fieldnames = list(rows[0].keys())
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def timed_call(fn, *args, **kwargs):
    start = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return result, elapsed_ms


def reset_file(path: Path) -> None:
    if path.exists():
        path.unlink()


def make_bytes(size: int, seed: int) -> bytes:
    """
    Deterministic pseudo-random bytes for repeatable experiments.
    """
    import random
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(size))

def save_line_plot(x, ys, labels, title, xlabel, ylabel, out_path):


    plt.figure(figsize=(8, 5))
    for y, label in zip(ys, labels):
        plt.plot(x, y, marker="o", label=label)

    plt.title(title)
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.legend()
    plt.grid(True, linestyle="--", alpha=0.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=200)
    plt.close()