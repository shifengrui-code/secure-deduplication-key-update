import time
from os import urandom
from typing import List, Dict
from reed.crypto.reenc import reenc_gathered
from reed.services.cloud_crypto_mock import cloud_encrypt_gathered
from reed.protocols.position_select import derive_pos_hint
from reed.crypto.hash import H


# -----------------------------
# config
# -----------------------------
ORACLE_SECRET = b"demo_position_oracle_secret_v1"
POS_CONTEXT = b"SCDD_POS_V1"

# 云端加速系数（可以改）
ALPHAS = [1.0, 0.5, 0.2]

rhc=urandom(32)
# -----------------------------
# utils
# -----------------------------
def time_call(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    t1 = time.perf_counter()
    return out, (t1 - t0) * 1000.0  # ms


def build_pos_hint_from_t(t: bytes) -> bytes:
    file_related_hash = H(t)
    return derive_pos_hint(t,rhc)


# -----------------------------
# core experiment
# -----------------------------
def run_once() -> Dict:
    """
    Run one measurement (independent of file size,
    because gathered size is fixed)
    """

    # 固定 gathered（64B = 512bit）
    gathered = b"A" * 64

    # mock key
    Kfile = b"kfile_test_123456"

    # mock t（固定32B）
    t = b"\x00" * 32

    # -------------------------
    # 1. client crypto
    # -------------------------
    _, t_client = time_call(reenc_gathered, Kfile, gathered)

    # -------------------------
    # 2. cloud crypto（当前是本地mock）
    # -------------------------
    _, t_cloud = time_call(cloud_encrypt_gathered, Kfile, gathered)

    # -------------------------
    # 3. negotiation
    # -------------------------
    _, t_neg = time_call(build_pos_hint_from_t, t)

    # -------------------------
    # compute gains
    # -------------------------
    results = {
        "t_client_ms": t_client,
        "t_cloud_ms": t_cloud,
        "t_neg_ms": t_neg,
        "sim": []
    }

    for alpha in ALPHAS:
        t_cloud_sim = t_cloud * alpha
        net_gain = t_client - t_cloud_sim - t_neg

        results["sim"].append({
            "alpha": alpha,
            "t_cloud_sim_ms": t_cloud_sim,
            "net_gain_ms": net_gain
        })

    return results


# -----------------------------
# repeat for stability
# -----------------------------
def run_experiment(repeat: int = 20):
    records: List[Dict] = []

    for _ in range(repeat):
        r = run_once()
        records.append(r)

    # 平均
    avg_client = sum(r["t_client_ms"] for r in records) / repeat
    avg_cloud = sum(r["t_cloud_ms"] for r in records) / repeat
    avg_neg = sum(r["t_neg_ms"] for r in records) / repeat

    print("\n===== AVERAGE RESULTS =====")
    print(f"Client crypto time : {avg_client:.6f} ms")
    print(f"Cloud crypto time  : {avg_cloud:.6f} ms")
    print(f"Negotiation time   : {avg_neg:.6f} ms")

    print("\n===== SIMULATION =====")
    for alpha in ALPHAS:
        t_cloud_sim = avg_cloud * alpha
        net_gain = avg_client - t_cloud_sim - avg_neg

        print(f"\n[alpha = {alpha}]")
        print(f"Simulated cloud time : {t_cloud_sim:.6f} ms")
        print(f"Net gain             : {net_gain:.6f} ms")

        if net_gain > 0:
            print("→ Improved scheme is beneficial")
        else:
            print("→ Negotiation overhead dominates")


# -----------------------------
# main
# -----------------------------
if __name__ == "__main__":
    run_experiment()