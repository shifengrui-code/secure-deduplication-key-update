import time
from os import urandom
from typing import List, Dict
import numpy as np
import matplotlib.pyplot as plt

from reed.crypto.reenc import reenc_gathered
from reed.services.cloud_crypto_mock import cloud_encrypt_gathered
from reed.protocols.position_select import derive_pos_hint
from reed.crypto.hash import H


# -----------------------------
# config
# -----------------------------
ORACLE_SECRET = b"demo_position_oracle_secret_v1"
POS_CONTEXT = b"SCDD_POS_V1"

# 改成连续 alpha（用于画图）
ALPHAS = np.linspace(0.1, 2.0, 50)

rhc = urandom(32)


# -----------------------------
# utils
# -----------------------------
def time_call(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    t1 = time.perf_counter()
    return out, (t1 - t0) * 1000.0  # ms


def build_pos_hint_from_t(t: bytes) -> bytes:
    return derive_pos_hint(t, rhc)


# -----------------------------
# core experiment
# -----------------------------
def run_once() -> Dict:

    gathered = b"A" * 64
    Kfile = b"kfile_test_123456"
    t = b"\x00" * 32

    _, t_client = time_call(reenc_gathered, Kfile, gathered)
    _, t_cloud = time_call(cloud_encrypt_gathered, Kfile, gathered)
    _, t_neg = time_call(build_pos_hint_from_t, t)

    return {
        "t_client_ms": t_client,
        "t_cloud_ms": t_cloud,
        "t_neg_ms": t_neg,
    }


# -----------------------------
# repeat + plot
# -----------------------------
def run_experiment(repeat: int = 20):
    records: List[Dict] = []

    for _ in range(repeat):
        records.append(run_once())

    avg_client = sum(r["t_client_ms"] for r in records) / repeat
    avg_cloud = sum(r["t_cloud_ms"] for r in records) / repeat
    avg_neg = sum(r["t_neg_ms"] for r in records) / repeat

    print("\n===== AVERAGE RESULTS =====")
    print(f"Client crypto time : {avg_client:.6f} ms")
    print(f"Cloud crypto time  : {avg_cloud:.6f} ms")
    print(f"Negotiation time   : {avg_neg:.6f} ms")

    # -------------------------
    # compute curve
    # -------------------------
    gains = []

    for alpha in ALPHAS:
        t_cloud_sim = avg_cloud * alpha
        net_gain = avg_client - t_cloud_sim - avg_neg
        gains.append(net_gain)

    # -------------------------
    # plot
    # -------------------------
    plt.figure()
    plt.plot(ALPHAS, gains)

    plt.axhline(0)  # 分界线

    plt.xlabel("Cloud speed / Local speed (alpha)")
    plt.ylabel("Benefit (ms)")
    plt.title("Benefit vs Alpha")

    plt.grid(True)

    plt.savefig("alpha_benefit.png", dpi=300)
    plt.show()

    print("\n[OK] Figure saved as alpha_benefit.png")


# -----------------------------
# main
# -----------------------------
if __name__ == "__main__":
    run_experiment()