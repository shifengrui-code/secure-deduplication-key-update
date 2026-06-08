# src/reed/crypto/caont.py
from dataclasses import dataclass
from .hash import H, prg_expand, xor_bytes, HASH_LEN

@dataclass(frozen=True)
class CAONTPackage:
    """
    Paper-style CAONT output: (t, C2)
    - t: 32 bytes
    - C2: same length as input C1
    """
    t: bytes
    C2: bytes

def caont_transform(C1: bytes) -> CAONTPackage:
    """
    Based on the paper's CAONT description:
      h2 = H(C1)
      G(h2) = E(h2, P)  (we implement as PRG expansion from h2)
      C2 = C1 XOR G(h2)
      t = h2 XOR XOR_all_blocks(C2)   (blocks are 32 bytes; zero-pad last)
    """
    if len(C1) == 0:
        raise ValueError("C1 must be non-empty")

    h2 = H(C1)  # 32 bytes
    G = prg_expand(h2, len(C1))#伪随机扩展得到的掩码
    C2 = xor_bytes(C1, G)#输入mle加密后的密文和掩码异或的结果

    # self-XOR into 32-byte blocks
    t = h2
    for i in range(0, len(C2), HASH_LEN):
        block = C2[i:i + HASH_LEN]
        if len(block) < HASH_LEN:
            block = block + b"\x00" * (HASH_LEN - len(block))  # deterministic pad
        t = xor_bytes(t, block)

    return CAONTPackage(t=t, C2=C2)

def caont_recover(pkg: CAONTPackage) -> bytes:
    """
    Recover C1 from (t, C2):
      h2 = t XOR XOR_all_blocks(C2)
      C1 = C2 XOR G(h2)
      verify H(C1)==h2
    """
    t, C2 = pkg.t, pkg.C2
    if len(t) != HASH_LEN:
        raise ValueError("t must be 32 bytes")
    if len(C2) == 0:
        raise ValueError("C2 must be non-empty")

    h2 = t
    for i in range(0, len(C2), HASH_LEN):
        block = C2[i:i + HASH_LEN]
        if len(block) < HASH_LEN:
            block = block + b"\x00" * (HASH_LEN - len(block))
        h2 = xor_bytes(h2, block)

    G = prg_expand(h2, len(C2))
    C1 = xor_bytes(C2, G)

    if H(C1) != h2:
        raise ValueError("CAONT integrity check failed: H(C1) != h2")
    return C1
