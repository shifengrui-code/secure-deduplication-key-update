from __future__ import annotations

import base64
import time
from typing import Tuple

import requests


BASE_URL = "http://127.0.0.1:5055"


def b64e(x: bytes) -> str:
    return base64.b64encode(x).decode("ascii")


def b64d(x: str) -> bytes:
    return base64.b64decode(x.encode("ascii"))


def cloud_encrypt_gathered_http(kfile: bytes, gathered: bytes) -> Tuple[bytes, float, float]:
    """
    Returns:
        gathered_enc,
        end_to_end_time_ms,
        server_crypto_time_ms
    """
    payload = {
        "kfile": b64e(kfile),
        "gathered": b64e(gathered),
    }

    t0 = time.perf_counter()
    resp = requests.post(f"{BASE_URL}/encrypt_gathered", json=payload, timeout=10)
    t1 = time.perf_counter()
    resp.raise_for_status()

    body = resp.json()
    gathered_enc = b64d(body["gathered_enc"])
    return gathered_enc, (t1 - t0) * 1000.0, float(body["server_crypto_time_ms"])


def cloud_decrypt_gathered_http(kfile: bytes, gathered_enc: bytes) -> Tuple[bytes, float, float]:
    payload = {
        "kfile": b64e(kfile),
        "gathered_enc": b64e(gathered_enc),
    }

    t0 = time.perf_counter()
    resp = requests.post(f"{BASE_URL}/decrypt_gathered", json=payload, timeout=10)
    t1 = time.perf_counter()
    resp.raise_for_status()

    body = resp.json()
    gathered = b64d(body["gathered"])
    return gathered, (t1 - t0) * 1000.0, float(body["server_crypto_time_ms"])