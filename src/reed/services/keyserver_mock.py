# src/reed/services/keyserver_mock.py
from reed.crypto.hash import H

def oprf_get_km(chunk: bytes) -> bytes:
    """
    Mock OPRF output. Real paper uses RSA-OPRF/blind signature.
    Here we deterministically derive KM (64 bytes) from chunk.
    """
    x = H(chunk)              # 32
    return H(x + b"KM-1") + H(x + b"KM-2")  # 64 bytes
