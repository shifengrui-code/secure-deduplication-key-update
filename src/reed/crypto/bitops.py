from typing import List

class BitArray:
    def __init__(self, data: bytes):
        self.data = bytearray(data)
        self.nbits = len(self.data) * 8

    def get_bit(self, idx: int) -> int:
        byte_i, bit_i = divmod(idx, 8)
        return (self.data[byte_i] >> (7 - bit_i)) & 1

    def set_bit(self, idx: int, val: int) -> None:
        byte_i, bit_i = divmod(idx, 8)
        mask = 1 << (7 - bit_i)
        if val:
            self.data[byte_i] |= mask
        else:
            self.data[byte_i] &= (~mask) & 0xFF

def bits_to_bytes(bits: List[int]) -> bytes:
    pad = (-len(bits)) % 8
    bits = bits + [0] * pad
    out = bytearray(len(bits) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (7 - (i % 8))
    return bytes(out)

def bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for k in range(8):
            bits.append((byte >> (7 - k)) & 1)
    return bits

