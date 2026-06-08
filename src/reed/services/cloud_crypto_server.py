import time
from concurrent.futures import ProcessPoolExecutor
from typing import Dict, List, Tuple

from reed.crypto.reenc import reenc_gathered
from reed.protocols.position_select import derive_pos_hint


# =============================
# 配置
# =============================

# 你现在的位置提示机制里用到的固定参数
RHC = b"fixed_rhc_for_test_32bytes_value!!"
T = b"\x00" * 32

# mock key
KFILE = b"kfile_test_123456"

# gathered 大小
GATHERED_SIZE = 64  # bytes

# 测试的文件 chunk 数
CHUNK_COUNTS = [1, 4, 8, 16, 32, 64, 128]

# 云端并行 worker 数
WORKERS = 4

# 每个点重复次数
REPEAT = 10


# =============================
# 计时工具
# =============================

def time_call(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    t1 = time.perf_counter()
    return out, (t1 - t0) * 1000.0  # ms


# =============================
# 协商开销
# =============================

def build_pos_hint_from_t(t: bytes, rhc: bytes) -> bytes:
    return derive_pos_hint(t, rhc)


# =============================
# 客户端串行加密
# =============================

def client_encrypt_file_serial(kfile: bytes, gathered_list: List[bytes]) -> float:
    t0 = time.perf_counter()
    for g in gathered_list:
        reenc_gathered(kfile, g)
    t1 = time.perf_counter()
    return (t1 - t0) * 1000.0  # ms


# =============================
# 云端并行加密
# 注意：worker 必须放在顶层，Windows 下才能被多进程序列化
# =============================

def _cloud_worker(args: Tuple[bytes, bytes]) -> bytes:
    kfile, gathered = args
    return reenc_gathered(kfile, gathered)


def cloud_encrypt_file_parallel(kfile: bytes, gathered_list: List[bytes], workers: int = 4) -> float:
    args = [(kfile, g) for g in gathered_list]

    t0 = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_cloud_worker, args))
    t1 = time.perf_counter()

    return (t1 - t0) * 1000.0  # ms


# =============================
# 单组实验
# =============================

def run_one_case(num_chunks: int, workers: int = 4) -> Dict:
    """
    文件级收益指标：
        gain = T_client_file - T_cloud_file - T_neg_once

    其中：
    - T_client_file: 文件中 n 个 chunk 客户端串行加密总时间
    - T_cloud_file: 文件中 n 个 chunk 云端并行加密总时间
    - T_neg_once: 一次文件级协商时间
    """
    gathered_list = [b"A" * GATHERED_SIZE for _ in range(num_chunks)]

    # 1) 客户端文件级串行加密时间
    t_client_file = client_encrypt_file_serial(KFILE, gathered_list)

    # 2) 云端文件级并行加密时间
    t_cloud_file = cloud_encrypt_file_parallel(KFILE, gathered_list, workers=workers)

    # 3) 一次文件级协商时间
    _, t_neg_once = time_call(build_pos_hint_from_t, T, RHC)

    # 4) 文件级收益
    gain = t_client_file - t_cloud_file - t_neg_once

    return {
        "num_chunks": num_chunks,
        "t_client_file_ms": t_client_file,
        "t_cloud_file_ms": t_cloud_file,
        "t_neg_once_ms": t_neg_once,
        "gain_ms": gain,
    }


# =============================
# 多次重复，取平均
# =============================

def run_experiment(
    chunk_counts: List[int] = None,
    workers: int = 4,
    repeat: int = 10,
) -> List[Dict]:
    if chunk_counts is None:
        chunk_counts = CHUNK_COUNTS

    all_rows: List[Dict] = []

    for n in chunk_counts:
        rows = [run_one_case(n, workers=workers) for _ in range(repeat)]

        avg_client = sum(r["t_client_file_ms"] for r in rows) / repeat
        avg_cloud = sum(r["t_cloud_file_ms"] for r in rows) / repeat
        avg_neg = sum(r["t_neg_once_ms"] for r in rows) / repeat
        avg_gain = sum(r["gain_ms"] for r in rows) / repeat

        all_rows.append({
            "num_chunks": n,
            "t_client_file_ms": avg_client,
            "t_cloud_file_ms": avg_cloud,
            "t_neg_once_ms": avg_neg,
            "gain_ms": avg_gain,
        })

    return all_rows


# =============================
# 输出结果
# =============================

def print_results(rows: List[Dict], workers: int):
    print("\n===== FILE-LEVEL PARALLEL TRADE-OFF =====")
    print(f"workers = {workers}, gathered_size = {GATHERED_SIZE} bytes\n")

    for r in rows:
        print(
            f"chunks={r['num_chunks']:>3d} | "
            f"client_file={r['t_client_file_ms']:.6f} ms | "
            f"cloud_file={r['t_cloud_file_ms']:.6f} ms | "
            f"neg_once={r['t_neg_once_ms']:.6f} ms | "
            f"gain={r['gain_ms']:.6f} ms"
        )

        if r["gain_ms"] > 0:
            print("   -> 文件级上改进方案更划算")
        else:
            print("   -> 文件级上当前仍不划算")


# =============================
# main
# =============================

def main():
    rows = run_experiment(
        chunk_counts=CHUNK_COUNTS,
        workers=WORKERS,
        repeat=REPEAT,
    )
    print_results(rows, workers=WORKERS)


if __name__ == "__main__":
    main()