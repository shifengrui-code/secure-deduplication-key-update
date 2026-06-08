# src/reed/crypto/hash.py
import hashlib

HASH_LEN = 32  # SHA-256 bytes

#用sha256来获取哈希值
def H(data: bytes) -> bytes:
    """SHA-256 hash -> 32 bytes."""
    return hashlib.sha256(data).digest()

def prg_expand(seed32: bytes, out_len: int) -> bytes:
    """
   将32字节的种子扩展为和chunk一样长的，用来涂掉c1
    """
    if len(seed32) != HASH_LEN:
        raise ValueError(f"seed32 must be {HASH_LEN} bytes")
    out = bytearray()
    counter = 0
    while len(out) < out_len:
        out.extend(H(seed32 + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[:out_len])

def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor_bytes requires equal lengths")
    return bytes(x ^ y for x, y in zip(a, b))
