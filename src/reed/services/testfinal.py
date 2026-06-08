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

# 批量任务数量：每个任务对应一个 512bit gathered 块
BLOCK_COUNTS = [2, 4, 8, 16, 32]

# 并行度设置
CLIENT_WORKERS = 4       # 客户端有限并行
CLOUD_WORKERS = 8        # 云端较高并行

# 默认云端速度倍率
CLOUD_SPEEDUP = 1.25

# 是否假设位置提示协商也可以并行
NEG_PARALLEL = True

# 重复测量次数
REPEAT = 20

# speedup 分析用
SPEEDUP_LIST = [1.0, 1.25, 1.5, 1.75, 2.0]
SELECTED_BLOCKS = [4, 8, 16, 32]

RESULT_DIR = "results/batch_parallel"
os.makedirs(RESULT_DIR, exist_ok=True)

rhc = urandom(32)
KFILE = b"kfile_test_123456"


# =========================
# utils
# =========================

def time_call(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    t1 = time.perf_counter()
    return out, (t1 - t0) * 1000.0


def build_pos_hint_from_t(t: bytes) -> bytes:
    return derive_pos_hint(t, rhc)


# =========================
# base measurement
# =========================

def measure_once():
    gathered = b"A" * 64          # 512bit
    t = b"\x00" * 32

    _, t_client = time_call(reenc_gathered, KFILE, gathered)
    _, t_cloud = time_call(cloud_encrypt_gathered, KFILE, gathered)
    _, t_neg = time_call(build_pos_hint_from_t, t)

    return t_client, t_cloud, t_neg


def measure_avg():
    client_times = []
    cloud_times = []
    neg_times = []

    for _ in range(REPEAT):
        t_client, t_cloud, t_neg = measure_once()
        client_times.append(t_client)
        cloud_times.append(t_cloud)
        neg_times.append(t_neg)

    return (
        sum(client_times) / REPEAT,
        sum(cloud_times) / REPEAT,
        sum(neg_times) / REPEAT,
    )


# =========================
# simulation 1:
# block count changes
# =========================

def simulate_block_count(t_client, t_cloud, t_neg):
    blocks = []
    old_times = []
    new_times = []
    benefits = []

    t_cloud_eff = t_cloud / CLOUD_SPEEDUP

    for n in BLOCK_COUNTS:
        # 原方案：客户端有限并行处理 n 个 gathered 重加密任务
        t_old = math.ceil(n / CLIENT_WORKERS) * t_client

        # 新方案：云端并行处理 gathered 重加密
        t_cloud_parallel = math.ceil(n / CLOUD_WORKERS) * t_cloud_eff

        # 位置提示协商开销
        if NEG_PARALLEL:
            t_neg_total = math.ceil(n / CLOUD_WORKERS) * t_neg
        else:
            t_neg_total = n * t_neg

        t_new = t_cloud_parallel + t_neg_total
        benefit = t_old - t_new

        blocks.append(n)
        old_times.append(t_old)
        new_times.append(t_new)
        benefits.append(benefit)

    return blocks, old_times, new_times, benefits


# =========================
# simulation 2:
# cloud speedup changes
# =========================

def simulate_speedup_curve(t_client, t_cloud, t_neg):
    results = {}

    for n in SELECTED_BLOCKS:
        benefits = []

        for speedup in SPEEDUP_LIST:
            t_cloud_eff = t_cloud / speedup

            t_old = math.ceil(n / CLIENT_WORKERS) * t_client
            t_cloud_parallel = math.ceil(n / CLOUD_WORKERS) * t_cloud_eff

            if NEG_PARALLEL:
                t_neg_total = math.ceil(n / CLOUD_WORKERS) * t_neg
            else:
                t_neg_total = n * t_neg

            t_new = t_cloud_parallel + t_neg_total
            benefit = t_old - t_new

            benefits.append(benefit)

        results[n] = benefits

    return results


# =========================
# plotting
# =========================

def plot_time_comparison(blocks, old_times, new_times):
    plt.figure(figsize=(8, 5))

    plt.plot(blocks, old_times, marker="o", label="Client parallel re-encryption")
    plt.plot(blocks, new_times, marker="s", label="Cloud parallel re-encryption + negotiation")

    plt.xlabel("Number of gathered blocks")
    plt.ylabel("Total time (ms)")
    plt.title("Batch Re-encryption Time Comparison")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.legend()
    plt.tight_layout()

    path = os.path.join(RESULT_DIR, "time_comparison.png")
    plt.savefig(path, dpi=300)
    plt.show()
    print(f"[OK] Saved: {path}")


def plot_benefit(blocks, benefits):
    plt.figure(figsize=(8, 5))

    plt.plot(blocks, benefits, marker="o")
    plt.axhline(0)

    plt.xlabel("Number of gathered blocks")
    plt.ylabel("Benefit (ms) = old - new")
    plt.title("Benefit vs Batch Size")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.tight_layout()

    path = os.path.join(RESULT_DIR, "benefit.png")
    plt.savefig(path, dpi=300)
    plt.show()
    print(f"[OK] Saved: {path}")


def plot_speedup_benefit(speedup_results):
    plt.figure(figsize=(8, 5))

    for n, benefits in speedup_results.items():
        plt.plot(SPEEDUP_LIST, benefits, marker="o", label=f"n={n}")

    plt.axhline(0)

    plt.xlabel("Cloud speedup")
    plt.ylabel("Benefit (ms) = old - new")
    plt.title("Benefit vs Cloud Speedup")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.legend()
    plt.tight_layout()

    path = os.path.join(RESULT_DIR, "speedup_benefit.png")
    plt.savefig(path, dpi=300)
    plt.show()
    print(f"[OK] Saved: {path}")


# =========================
# main
# =========================

def main():
    print("Measuring base times...")

    t_client, t_cloud, t_neg = measure_avg()

    print("\n===== BASE TIMES =====")
    print(f"Client gathered reenc : {t_client:.6f} ms")
    print(f"Cloud gathered reenc  : {t_cloud:.6f} ms")
    print(f"Negotiation           : {t_neg:.6f} ms")

    print("\n===== CONFIG =====")
    print(f"Client workers : {CLIENT_WORKERS}")
    print(f"Cloud workers  : {CLOUD_WORKERS}")
    print(f"Cloud speedup  : {CLOUD_SPEEDUP}")
    print(f"Negotiation parallel : {NEG_PARALLEL}")

    blocks, old_times, new_times, benefits = simulate_block_count(
        t_client, t_cloud, t_neg
    )

    print("\n===== BLOCK COUNT RESULTS =====")
    for i in range(len(blocks)):
        print(f"\n[n = {blocks[i]}]")
        print(f"Old scheme : {old_times[i]:.6f} ms")
        print(f"New scheme : {new_times[i]:.6f} ms")
        print(f"Benefit    : {benefits[i]:.6f} ms")

    plot_time_comparison(blocks, old_times, new_times)
    plot_benefit(blocks, benefits)

    speedup_results = simulate_speedup_curve(
        t_client, t_cloud, t_neg
    )

    print("\n===== SPEEDUP RESULTS =====")
    for n, benefit_list in speedup_results.items():
        print(f"\n[n = {n}]")
        for speedup, benefit in zip(SPEEDUP_LIST, benefit_list):
            print(f"speedup={speedup}: benefit={benefit:.6f} ms")

    plot_speedup_benefit(speedup_results)


if __name__ == "__main__":
    main()