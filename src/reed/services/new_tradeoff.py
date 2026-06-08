import time
from math import ceil
from concurrent.futures import ProcessPoolExecutor
from typing import List

from reed.crypto.reenc import reenc_gathered
from reed.protocols.position_select import derive_pos_hint


RHC = b"fixed_rhc_for_test_32bytes_value!!"
T = b"\x00" * 32
KFILE = b"kfile_test_123456"
GATHERED_SIZE = 64

CHUNK_COUNTS = [1, 4, 8, 16, 32, 64, 128, 256]
WORKERS = 4
REPEAT = 10


def time_call(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    t1 = time.perf_counter()
    return out, (t1 - t0) * 1000.0


def build_pos_hint_from_t(t: bytes, rhc: bytes) -> bytes:
    return derive_pos_hint(t, rhc)


def client_encrypt_file_serial(kfile: bytes, gathered_list: List[bytes]) -> float:
    t0 = time.perf_counter()
    for g in gathered_list:
        reenc_gathered(kfile, g)
    t1 = time.perf_counter()
    return (t1 - t0) * 1000.0


def _cloud_batch_worker(args):
    kfile, batch = args
    out = []
    for g in batch:
        out.append(reenc_gathered(kfile, g))
    return out


def split_batches(gathered_list: List[bytes], workers: int) -> List[List[bytes]]:
    if len(gathered_list) == 0:
        return []
    batch_size = ceil(len(gathered_list) / workers)
    return [gathered_list[i:i + batch_size] for i in range(0, len(gathered_list), batch_size)]


def cloud_encrypt_file_parallel_batched(kfile: bytes, gathered_list: List[bytes], workers: int = 4) -> float:
    batches = split_batches(gathered_list, workers)
    args = [(kfile, batch) for batch in batches]

    t0 = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_cloud_batch_worker, args))
    t1 = time.perf_counter()

    return (t1 - t0) * 1000.0


def run_one_case(num_chunks: int, workers: int = 4):
    gathered_list = [b"A" * GATHERED_SIZE for _ in range(num_chunks)]

    t_client = client_encrypt_file_serial(KFILE, gathered_list)
    t_cloud = cloud_encrypt_file_parallel_batched(KFILE, gathered_list, workers=workers)
    _, t_neg = time_call(build_pos_hint_from_t, T, RHC)

    gain = t_client - t_cloud - t_neg

    return {
        "num_chunks": num_chunks,
        "t_client_file_ms": t_client,
        "t_cloud_file_ms": t_cloud,
        "t_neg_once_ms": t_neg,
        "gain_ms": gain,
    }


def run_experiment():
    rows = []
    for n in CHUNK_COUNTS:
        trials = [run_one_case(n, workers=WORKERS) for _ in range(REPEAT)]

        rows.append({
            "num_chunks": n,
            "t_client_file_ms": sum(r["t_client_file_ms"] for r in trials) / REPEAT,
            "t_cloud_file_ms": sum(r["t_cloud_file_ms"] for r in trials) / REPEAT,
            "t_neg_once_ms": sum(r["t_neg_once_ms"] for r in trials) / REPEAT,
            "gain_ms": sum(r["gain_ms"] for r in trials) / REPEAT,
        })

    print("\n===== FILE-LEVEL BATCHED PARALLEL TRADE-OFF =====")
    for r in rows:
        print(
            f"chunks={r['num_chunks']:>3d} | "
            f"client={r['t_client_file_ms']:.6f} ms | "
            f"cloud={r['t_cloud_file_ms']:.6f} ms | "
            f"neg={r['t_neg_once_ms']:.6f} ms | "
            f"gain={r['gain_ms']:.6f} ms"
        )
        if r["gain_ms"] > 0:
            print("   -> 文件级上改进方案更划算")
        else:
            print("   -> 当前仍不划算")


if __name__ == "__main__":
    run_experiment()