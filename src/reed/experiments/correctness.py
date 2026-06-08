from pathlib import Path
from typing import Dict, Any, List

from reed.experiments.common import (
    ensure_dirs,
    log_line,
    write_csv,
    timed_call,
    reset_file,
    make_bytes,
    LOG_DIR,
    CSV_DIR,
)
from reed.csp.store import CSPStore
from reed.client.service import upload_chunk, download_chunk, key_update_chunk

DB_PATH = Path("results") / "correctness_reed_csp.db"
LOG_PATH = LOG_DIR / "correctness.log"
CSV_PATH = CSV_DIR / "correctness.csv"


def run_one_case(file_name: str, data: bytes) -> Dict[str, Any]:
    """
    One correctness experiment case.
    Verifies:
      1) upload + recover
      2) repeat upload + recover
      3) key update + recover
      4) old state invalidation
    """
    store = CSPStore(str(DB_PATH))

    result: Dict[str, Any] = {
        "file_name": file_name,
        "file_size": len(data),
        "upload_ok": False,
        "recover_ok": False,
        "repeat_upload_ok": False,
        "repeat_recover_ok": False,
        "key_update_ok": False,
        "recover_after_update_ok": False,
        "old_state_blocked": False,
        "upload_time_ms": None,
        "repeat_upload_time_ms": None,
        "update_time_ms": None,
    }

    # 1. first upload
    hC_1, t_upload_1 = timed_call(upload_chunk, store, data)
    result["upload_time_ms"] = round(t_upload_1, 3)
    result["upload_ok"] = hC_1 is not None

    # 2. recover after first upload
    recovered_1, _ = timed_call(download_chunk, store, data)
    result["recover_ok"] = recovered_1 == data

    # 3. repeat upload
    hC_2, t_upload_2 = timed_call(upload_chunk, store, data)
    result["repeat_upload_time_ms"] = round(t_upload_2, 3)
    result["repeat_upload_ok"] = (hC_2 == hC_1)

    # 4. recover after repeat upload
    recovered_2, _ = timed_call(download_chunk, store, data)
    result["repeat_recover_ok"] = recovered_2 == data

    # 5. save old object state before key update
    obj_before = store.get_object(hC_1)
    if obj_before is None:
        return result

    old_remainder_blob, old_gathered_enc, old_rhC, old_version = obj_before

    # 6. key update
    ok_update, t_update = timed_call(key_update_chunk, store, data)
    result["update_time_ms"] = round(t_update, 3)
    result["key_update_ok"] = bool(ok_update)

    # 7. recover after key update
    recovered_3, _ = timed_call(download_chunk, store, data)
    result["recover_after_update_ok"] = recovered_3 == data

    # 8. check whether old state has been invalidated
    # We define "old_state_blocked" pragmatically:
    # after update, at least one of remainder / gathered / rhC / version must change
    # and current download still succeeds using new state.
    obj_after = store.get_object(hC_1)
    if obj_after is not None:
        new_remainder_blob, new_gathered_enc, new_rhC, new_version = obj_after

        state_changed = (
                old_remainder_blob != new_remainder_blob
                or old_gathered_enc != new_gathered_enc
                or old_rhC != new_rhC
                or old_version != new_version
        )

        result["old_state_blocked"] = state_changed and result["recover_after_update_ok"]

    return result


def main() -> None:
    ensure_dirs()
    reset_file(LOG_PATH)
    reset_file(CSV_PATH)
    reset_file(DB_PATH)

    log_line(LOG_PATH, "=== Correctness experiment started ===")


    test_cases = [
        ("case_1_1KB.bin", make_bytes(1024, 1)),
        ("case_2_4KB.bin", make_bytes(4096, 2)),
        ("case_3_16KB.bin", make_bytes(16 * 1024, 3)),
        ("case_4_64KB.bin", make_bytes(64 * 1024, 4)),
        ("case_5_256KB.bin", make_bytes(256 * 1024, 5)),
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
                f"upload_ok={row['upload_ok']}, "
                f"recover_ok={row['recover_ok']}, "
                f"repeat_upload_ok={row['repeat_upload_ok']}, "
                f"repeat_recover_ok={row['repeat_recover_ok']}, "
                f"key_update_ok={row['key_update_ok']}, "
                f"recover_after_update_ok={row['recover_after_update_ok']}, "
                f"old_state_blocked={row['old_state_blocked']}"
            ),
        )
    print("row length:",len(rows))
    write_csv(CSV_PATH, rows)
    total = len(rows)
    passed = sum(
        1
        for r in rows
        if (
                r["upload_ok"]
                and r["recover_ok"]
                and r["repeat_upload_ok"]
                and r["repeat_recover_ok"]
                and r["key_update_ok"]
                and r["recover_after_update_ok"]
                and r["old_state_blocked"]
        )
    )

    log_line(LOG_PATH, f"Passed {passed}/{total} cases")
    log_line(LOG_PATH, f"CSV saved to: {CSV_PATH}")
    log_line(LOG_PATH, "=== Correctness experiment finished ===")


if __name__ == "__main__":
    main()

print("csv path:", CSV_PATH)
print("csv saved to:", CSV_PATH)
