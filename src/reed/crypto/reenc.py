# src/reed/crypto/reenc.py
from reed.crypto.hash import H, prg_expand, xor_bytes

def reenc_gathered(Kfile: bytes, gathered: bytes) -> bytes:
    ks = prg_expand(H(Kfile), len(gathered))
    return xor_bytes(gathered, ks)

def redec_gathered(Kfile: bytes, gathered_p: bytes) -> bytes:
    ks = prg_expand(H(Kfile), len(gathered_p))
    return xor_bytes(gathered_p, ks)

