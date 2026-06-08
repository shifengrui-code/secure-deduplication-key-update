# src/reed/protocols/position_select.py
from typing import List, Set
from reed.crypto.hash import H
import hashlib


def _hash_to_pos(seed: bytes, round_idx: int, hash_idx: int, total_bits: int) -> int:
    h = hashlib.blake2b(
        seed + round_idx.to_bytes(4, "big") + hash_idx.to_bytes(2, "big"),
        digest_size=16,
    ).digest()
    return int.from_bytes(h, "big") % total_bits


def select_256_positions(Kfile: bytes, L_bits: int) -> List[int]:
    """
    Old method: positions directly derived from Kfile.
    Keep for compatibility / comparison.
    """
    if L_bits <= 256:
        raise ValueError("L_bits must be > 256")
    if len(Kfile) == 0:
        raise ValueError("Kfile must be non-empty")

    selected: Set[int] = set()
    positions: List[int] = []

    i = 1
    while len(positions) < 256:
        seed = Kfile + i.to_bytes(2, "big")
        pos = int.from_bytes(H(seed), "big") % L_bits

        while pos in selected:
            seed = Kfile + pos.to_bytes(4, "big")
            pos = int.from_bytes(H(seed), "big") % L_bits

        selected.add(pos)
        positions.append(pos)
        i += 1

    return positions


def select_positions_bloom(
    seed: bytes,
    total_bits: int,
    target_positions: int = 256,
    k_hashes: int = 4,
) -> List[int]:
    """
    Bloom-filter style position selection.
    Returns a sorted list of selected bit positions.
    """
    if target_positions <= 0:
        return []
    if total_bits <= 0:
        raise ValueError("total_bits must be positive")

    selected = set()
    round_idx = 0

    while len(selected) < min(target_positions, total_bits):
        for h_idx in range(k_hashes):
            pos = _hash_to_pos(seed, round_idx, h_idx, total_bits)
            selected.add(pos)
            if len(selected) >= min(target_positions, total_bits):
                break
        round_idx += 1

    return sorted(selected)


# =========================
# New: pos_hint-based logic
# =========================

def derive_client_value(file_related_hash: bytes, context: bytes = b"") -> bytes:
    """
    Client-side contribution.
    """
    if not file_related_hash:
        raise ValueError("file_related_hash must be non-empty")
    return H(b"CLIENT_POS" + file_related_hash + context)


def derive_oracle_value(oracle_secret: bytes, context: bytes = b"") -> bytes:
    """
    Position oracle contribution.
    """
    if not oracle_secret:
        raise ValueError("oracle_secret must be non-empty")
    return H(b"ORACLE_POS" + oracle_secret + context)


# def derive_pos_hint(
#     t: bytes,
#     rhc: bytes,
#     oracle_secret: bytes,
# ) -> bytes:
#     """
#     pos_hint = H(a || b || t || rhC)
#
#     a: client deterministic secret = H("CLIENT_SECRET" || t)
#     b: oracle_secret
#     """
#
#     if not (t and rhc and oracle_secret):
#         raise ValueError("inputs must be non-empty")
#
#     # a：客户端 deterministic secret（不能随机！）
#     a = H(b"CLIENT_SECRET" + t)
#
#     # b：oracle secret（随机）
#     b = oracle_secret
#
#     return H(
#         b"POS_HINT_V2" +
#         a +
#         b +
#         t +
#         rhc
#     )
from reed.crypto.hash import H

CLIENT_SECRET = b"client_secret_fixed_v1"
ORACLE_SECRET = b"oracle_secret_fixed_v1"

def derive_pos_hint(t: bytes, rhc: bytes) -> bytes:
    a = H(CLIENT_SECRET + t)
    b = H(ORACLE_SECRET + rhc)
    return H(b"POS_HINT_V3" + a + b)

def select_positions_from_hint(
    pos_hint: bytes,
    total_bits: int,
    target_positions: int = 256,
    k_hashes: int = 4,
) -> List[int]:
    """
    New method: positions derived from pos_hint instead of Kfile.
    """
    if not pos_hint:
        raise ValueError("pos_hint must be non-empty")

    return select_positions_bloom(
        seed=pos_hint,
        total_bits=total_bits,
        target_positions=target_positions,
        k_hashes=k_hashes,
    )