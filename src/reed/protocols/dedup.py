from reed.crypto.hash import H

def pack_C(t: bytes, C2: bytes) -> bytes:
    return t + C2

def compute_hC(C: bytes) -> bytes:
    return H(C)

def derive_kfile(C: bytes, rhC: bytes) -> bytes:
    return H(C + rhC)

