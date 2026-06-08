import os
import time
from pathlib import Path
from typing import Dict, Any, List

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
from reed.client.service import (
    upload_chunk,
    key_update_chunk_profile,
)
from reed.services.keyserver_mock import oprf_get_km
from reed.crypto.mle import mle_encrypt_det
from reed.crypto.caont import caont_transform
from reed.protocols.dedup import pack_C, derive_kfile
from reed.protocols.packing import split_gather_remainder
from reed.crypto.reenc import reenc_gathered


DB_PATH = Path("results") / "update_cost_reed_csp.db"
LOG_PATH = LOG_DIR / "update_cost.log"
CSV_PATH = CSV_DIR / "update_cost.csv"

FIG_TOTAL_TIME_PATH = FIG_DIR / "update_cost_total_time.png"
FIG_CORE_TIME_PATH = FIG_DIR / "update_cost_core_reenc_time.png"
FIG_BYTES_PATH = FIG_DIR / "update_cost_bytes.png"



def naive_update_profile(data: bytes) -> Dict[str, Any]:
    """
    Naive baseline:
    re-encrypt the whole chunk and rebuild the whole stored object.
    """
    t0 = time.perf_counter()

    # Simulate full update by regenerating the whole cryptographic state
    KM = oprf_get_km(data)
    C1 = mle_encrypt_det(KM, data)
    pkg = caont_transform(C1)
    t, C2 = pkg.t, pkg.C2
    C = pack_C(t, C2)

    rhC_new = os.urandom(32)
    Kfile_new = derive_kfile(C, rhC_new)
    remainder_new, gathered_new, meta_new = split_gather_remainder(C2, t, Kfile_new)

    t1 = time.perf_counter()

    gathered_enc_new = reenc_gathered(Kfile_new, gathered_new)

    t2 = time.perf_counter()

    remainder_blob_new = meta_new.c2_total_bits.to_bytes(8, "big") + remainder_new

    t3 = time.perf_counter()

    return {
        "naive_total_update_time_ms": round((t3 - t0) * 1000.0, 3),
        "native_update_time_ms": round((t3 - t2) * 1000.0, 3),
        "naive_reenc_time_ms": round((t2 - t1) * 1000.0, 3),
        "naive_reenc_bytes": len(data),
        "naive_writeback_bytes": len(remainder_blob_new) + len(gathered_enc_new),
    }


def run_one_case(file_name: str, data: bytes) -> Dict[str, Any]:
    store = CSPStore(str(DB_PATH))

    # Upload once so that object exists in CSP
    upload_chunk(store, data)

    # SCDD profile
    scdd_prof = key_update_chunk_profile(store, data)
    print(f"SCDD re-encrypt time (ms): {scdd_prof['gathered_reenc_time_ms']:.6f}")
    print("SCDD re-encrypt bytes:", scdd_prof["gathered_enc_bytes"])
    if not scdd_prof["update_ok"]:
        raise RuntimeError(f"SCDD key update failed: {scdd_prof}")

    # Naive baseline profile
    naive_prof = naive_update_profile(data)

    row: Dict[str, Any] = {
        "file_name": file_name,
        "file_size": len(data),
        "update_ok": scdd_prof["update_ok"],

        "scdd_total_update_time_ms": scdd_prof["total_update_time_ms"],
        "scdd_state_rebuild_time_ms": scdd_prof["state_rebuild_time_ms"],
        "scdd_state_resplit_time_ms": scdd_prof["state_resplit_time_ms"],
        "scdd_gathered_reenc_time_ms": scdd_prof["gathered_reenc_time_ms"],
        "scdd_writeback_time_ms": scdd_prof["writeback_time_ms"],
        "scdd_gathered_plain_bytes": scdd_prof["gathered_plain_bytes"],
        "scdd_gathered_enc_bytes": scdd_prof["gathered_enc_bytes"],
        "scdd_remainder_bytes": scdd_prof["remainder_bytes"],

        "naive_total_update_time_ms": naive_prof["naive_total_update_time_ms"],
        "naive_reenc_time_ms": naive_prof["naive_reenc_time_ms"],
        "naive_reenc_bytes": naive_prof["naive_reenc_bytes"],
        "naive_writeback_bytes": naive_prof["naive_writeback_bytes"],
    }
    return row


def make_figures(rows: List[Dict[str, Any]]) -> None:
    rows = sorted(rows, key=lambda r: r["file_size"])

    x = [r["file_size"] for r in rows]

    # Figure 1: total update time
    y_scdd_total = [r["scdd_total_update_time_ms"] for r in rows]
    y_naive_total = [r["naive_total_update_time_ms"] for r in rows]

    save_line_plot(
        x=x,
        ys=[y_scdd_total, y_naive_total],
        labels=["SCDD total update", "Naive total update"],
        title="Key Update Total Time Comparison",
        xlabel="File Size (bytes)",
        ylabel="Time (ms)",
        out_path=FIG_TOTAL_TIME_PATH,
    )

    # Figure 2: core re-encryption time
    y_scdd_core = [r["scdd_gathered_reenc_time_ms"] for r in rows]
    y_naive_core = [r["naive_reenc_time_ms"] for r in rows]

    save_line_plot(
        x=x,
        ys=[y_scdd_core, y_naive_core],
        labels=["SCDD gathered re-encryption", "Naive full re-encryption"],
        title="Core Re-encryption Time Comparison",
        xlabel="File Size (bytes)",
        ylabel="Time (ms)",
        out_path=FIG_CORE_TIME_PATH,
    )

    # Figure 3: re-encrypted data volume
    y_scdd_bytes = [r["scdd_gathered_enc_bytes"] for r in rows]
    y_naive_bytes = [r["naive_reenc_bytes"] for r in rows]

    save_line_plot(
        x=x,
        ys=[y_scdd_bytes, y_naive_bytes],
        labels=["SCDD re-encrypted bytes", "Naive re-encrypted bytes"],
        title="Re-encrypted Data Volume Comparison",
        xlabel="File Size (bytes)",
        ylabel="Bytes",
        out_path=FIG_BYTES_PATH,
    )
    #Key Update Time
    # ---------------------------
    y_scdd_update = [r["scdd_gathered_reenc_time_ms"] for r in rows]
    y_naive_update = [r["naive_reenc_time_ms"] for r in rows]

    save_line_plot(
        x=x,
        ys=[y_scdd_update, y_naive_update],
        labels=["SCDD key update", "Naive key update"],
        title="Key Update Time Comparison",
        xlabel="File Size (bytes)",
        ylabel="Time (ms)",
        out_path=FIG_CORE_TIME_PATH,
    )


def main() -> None:
    ensure_dirs()
    reset_file(LOG_PATH)
    reset_file(CSV_PATH)
    reset_file(DB_PATH)

    log_line(LOG_PATH, "=== Update cost experiment started ===")

    test_cases = [
        ("case_1_1KB.bin", make_bytes(1024, 11)),
        ("case_2_4KB.bin", make_bytes(4096, 12)),
        ("case_3_16KB.bin", make_bytes(16 * 1024, 13)),
        ("case_4_64KB.bin", make_bytes(64 * 1024, 14)),
        ("case_5_256KB.bin", make_bytes(256 * 1024, 15)),
        ("case_6_1MB.bin", make_bytes(1024 * 1024, 16)),
    ]

    rows: List[Dict[str, Any]] = []

    for file_name, data in test_cases:
        log_line(LOG_PATH, f"Running case: {file_name}, size={len(data)} bytes")
        row = run_one_case(file_name, data)
        rows.append(row)

        log_line(
            LOG_PATH,
            (
                f"Result for {file_name}: "
                f"update_ok={row['update_ok']}, "
                f"scdd_total_update_time_ms={row['scdd_total_update_time_ms']}, "
                f"scdd_gathered_reenc_time_ms={row['scdd_gathered_reenc_time_ms']}, "
                f"scdd_gathered_enc_bytes={row['scdd_gathered_enc_bytes']}, "
                f"naive_total_update_time_ms={row['naive_total_update_time_ms']}, "
                f"naive_reenc_time_ms={row['naive_reenc_time_ms']}, "
                f"naive_reenc_bytes={row['naive_reenc_bytes']}"
            ),
        )

    write_csv(CSV_PATH, rows)
    make_figures(rows)

    log_line(LOG_PATH, f"CSV saved to: {CSV_PATH}")
    log_line(LOG_PATH, f"Figure saved to: {FIG_TOTAL_TIME_PATH}")
    log_line(LOG_PATH, f"Figure saved to: {FIG_CORE_TIME_PATH}")
    log_line(LOG_PATH, f"Figure saved to: {FIG_BYTES_PATH}")
    log_line(LOG_PATH, "=== Update cost experiment finished ===")


if __name__ == "__main__":
    main()