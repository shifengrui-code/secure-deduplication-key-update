import time
import math
import os
from os import urandom

import matplotlib.pyplot as plt

from reed.crypto.reenc import reenc_gathered
from reed.services.cloud_crypto_mock import cloud_encrypt_gathered
from reed.protocols.position_select import derive_pos_hint


# =========================
# CONFIG
# =========================

BLOCK_COUNTS = [2, 4, 8, 16, 32]

CLIENT_WORKERS = 4
CLOUD_WORKERS = 8

# 三种云端速度
SPEEDUPS = [1.0, 1.25, 1.5,1.75,2.0]

NEG_PARALLEL = True
REPEAT = 20

RESULT_DIR = "results/final_plot"
os.makedirs(RESULT_DIR, exist_ok=True)

rhc = urandom(32)
KFILE = b"kfile_test_123456"


# =========================
# measure base time
# =========================

def measure_avg():
    gathered = b"A" * 64
    t = b"\x00" * 32

    client_times = []
    cloud_times = []
    neg_times = []

    for _ in range(REPEAT):
        _, tc = time_call(reenc_gathered, KFILE, gathered)
        _, th = time_call(cloud_encrypt_gathered, KFILE, gathered)
        _, tn = time_call(derive_pos_hint, t, rhc)

        client_times.append(tc)
        cloud_times.append(th)
        neg_times.append(tn)

    return (
        sum(client_times) / REPEAT,
        sum(cloud_times) / REPEAT,
        sum(neg_times) / REPEAT,
    )


def time_call(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    t1 = time.perf_counter()
    return out, (t1 - t0) * 1000.0


# =========================
# core plot
# =========================

def plot_main(t_client, t_cloud, t_neg):

    plt.figure(figsize=(8, 5))

    # -------- 原方案 --------
    old_times = [
        math.ceil(n / CLIENT_WORKERS) * t_client
        for n in BLOCK_COUNTS
    ]

    plt.plot(
        BLOCK_COUNTS,
        old_times,
        marker='o',
        linewidth=2,
        label="Client (baseline)"
    )

    # -------- 新方案（不同 speedup）--------
    for s in SPEEDUPS:

        times = []
        t_cloud_eff = t_cloud / s

        for n in BLOCK_COUNTS:

            t_cloud_parallel = math.ceil(n / CLOUD_WORKERS) * t_cloud_eff

            if NEG_PARALLEL:
                t_neg_total = math.ceil(n / CLOUD_WORKERS) * t_neg
            else:
                t_neg_total = n * t_neg

            T_new = t_cloud_parallel + t_neg_total
            times.append(T_new)

        plt.plot(
            BLOCK_COUNTS,
            times,
            marker='s',
            linewidth=2,
            label=f"Cloud (speedup={s})"
        )

    # -------- 图设置 --------
    plt.xlabel("Number of gathered blocks (n)")
    plt.ylabel("Total time (ms)")
    plt.title("Batch Re-encryption under Different Cloud Speeds")
    plt.xticks(BLOCK_COUNTS)
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.legend()
    plt.tight_layout()

    path = os.path.join(RESULT_DIR, "final_comparison.png")
    plt.savefig(path, dpi=300)
    plt.show()

    print(f"[OK] Saved: {path}")


# =========================
# main
# =========================

def main():
    print("Measuring...")

    t_client, t_cloud, t_neg = measure_avg()

    print("\nBASE TIMES:")
    print(f"client: {t_client:.6f} ms")
    print(f"cloud : {t_cloud:.6f} ms")
    print(f"neg   : {t_neg:.6f} ms")

    plot_main(t_client, t_cloud, t_neg)


if __name__ == "__main__":
    main()