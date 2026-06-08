from dataclasses import dataclass
from typing import Tuple, List, Set



from reed.crypto.bitops import bytes_to_bits, bits_to_bytes, BitArray
from reed.protocols.position_select import select_positions_from_hint
ORACLE_SECRET = b"demo_position_oracle_secret_v1"

@dataclass
class ChunkMeta:
    c2_total_bits: int
def split_gather_remainder(C2: bytes, t: bytes, pos_hint: bytes) -> Tuple[bytes, bytes, ChunkMeta]:
    C2b = BitArray(C2)
    n = C2b.nbits
    if n < 512:
        raise ValueError("C2 too short (<512 bits)")

    # s2: last 256 bits
    s2 = [C2b.get_bit(n - 256 + i) for i in range(256)]

    # s1 positions from first (n-256) bits
    L = n - 256
    pos = select_positions_from_hint(pos_hint, L)
    pos_sorted = sorted(pos)
    pos_set: Set[int] = set(pos_sorted)

    s1 = [C2b.get_bit(p) for p in pos_sorted]

    # remainder bits: all bits in [0,L) excluding pos
    rem_bits: List[int] = []
    for i in range(L):
        if i not in pos_set:
            rem_bits.append(C2b.get_bit(i))

    gathered = bits_to_bytes(s1 + s2)       # 512 bits => 64 bytes
    remainder = t + bits_to_bytes(rem_bits) # store t first
    meta = ChunkMeta(c2_total_bits=n)
    return remainder, gathered, meta


def recover_C2_t(remainder: bytes, gathered: bytes, pos_hint: bytes, meta: ChunkMeta) -> Tuple[bytes, bytes]:
    if len(gathered) != 64:
        raise ValueError("gathered must be 64 bytes (512 bits)")

    t = remainder[:32]
    rem_payload = remainder[32:]

    g_bits = bytes_to_bits(gathered)
    s1 = g_bits[:256]
    s2 = g_bits[256:512]

    n = meta.c2_total_bits
    L = n - 256

    pos = select_positions_from_hint(pos_hint, L)
    pos_sorted = sorted(pos)
    pos_set = set(pos_sorted)

    rem_bits = bytes_to_bits(rem_payload)
    expected = n - 512
    if len(rem_bits) < expected:
        raise ValueError("remainder payload too short")
    rem_bits = rem_bits[:expected]

    firstL = [0] * L
    it_rem = iter(rem_bits)
    it_s1 = iter(s1)

    for i in range(L):
        if i in pos_set:
            firstL[i] = next(it_s1)
        else:
            firstL[i] = next(it_rem)

    C2_bits = firstL + s2
    C2 = bits_to_bytes(C2_bits)
    return C2, t

