import os
import time
from typing import Optional, Dict, Any

from reed.csp.store import CSPStore
from reed.services.keyserver_mock import oprf_get_km
from reed.crypto.hash import H
from reed.crypto.mle import mle_encrypt_det, mle_decrypt_det
from reed.crypto.caont import caont_transform, caont_recover, CAONTPackage
from reed.crypto.reenc import reenc_gathered, redec_gathered
from reed.protocols.dedup import pack_C, derive_kfile
from reed.protocols.packing import split_gather_remainder, recover_C2_t, ChunkMeta


def _build_object_id_and_context(chunk: bytes):
    """
    Recompute the deterministic cryptographic context for one chunk.
    This is used to derive hC and later recover/update the chunk.
    """
    KM = oprf_get_km(chunk)
    C1 = mle_encrypt_det(KM, chunk)
    pkg = caont_transform(C1)
    t, C2 = pkg.t, pkg.C2
    C = pack_C(t, C2)
    hC = H(C).hex()
    return KM, C1, t, C2, C, hC


def upload_chunk(store: CSPStore, chunk: bytes) -> str:
    """
    Upload one chunk to CSP.
    Returns hC as object identifier.
    """
    KM, C1, t, C2, C, hC = _build_object_id_and_context(chunk)

    old = store.get_object(hC)
    if old is None:
        rhC = os.urandom(32)
        version = 1
    else:
        _, _, rhC, version = old

    Kfile = derive_kfile(C, rhC)
    remainder, gathered, meta = split_gather_remainder(C2, t, Kfile)
    gathered_enc = reenc_gathered(Kfile, gathered)

    # serialize meta: first 8 bytes store c2_total_bits
    remainder_blob = meta.c2_total_bits.to_bytes(8, "big") + remainder

    store.put_object(
        hC=hC,
        remainder=remainder_blob,
        gathered_enc=gathered_enc,
        rhC=rhC,
        version=version,
    )
    return hC


def download_chunk(store: CSPStore, chunk: bytes) -> Optional[bytes]:
    """
    Demo-style download: recompute hC from plaintext chunk to find the object.
    Later you can replace this with download by hC directly.
    """
    KM, C1, t, C2, C, hC = _build_object_id_and_context(chunk)

    obj = store.get_object(hC)
    if obj is None:
        return None

    remainder_blob, gathered_enc, rhC, version = obj

    c2_total_bits = int.from_bytes(remainder_blob[:8], "big")
    remainder = remainder_blob[8:]
    meta = ChunkMeta(c2_total_bits=c2_total_bits)

    Kfile = derive_kfile(C, rhC)
    gathered = redec_gathered(Kfile, gathered_enc)
    C2_rec, t_rec = recover_C2_t(remainder, gathered, Kfile, meta)

    C1_rec = caont_recover(CAONTPackage(t=t_rec, C2=C2_rec))
    chunk_rec = mle_decrypt_det(KM, C1_rec)
    return chunk_rec


def key_update_chunk(store: CSPStore, chunk: bytes) -> bool:
    """
    Perform key update for one stored chunk.
    """
    KM, C1, t, C2, C, hC = _build_object_id_and_context(chunk)

    obj = store.get_object(hC)
    if obj is None:
        return False

    remainder_blob, gathered_enc, rhC_old, version_old = obj

    c2_total_bits = int.from_bytes(remainder_blob[:8], "big")
    remainder_old = remainder_blob[8:]
    meta_old = ChunkMeta(c2_total_bits=c2_total_bits)

    # recover old full state
    Kfile_old = derive_kfile(C, rhC_old)
    gathered_old = redec_gathered(Kfile_old, gathered_enc)
    C2_old, t_old = recover_C2_t(remainder_old, gathered_old, Kfile_old, meta_old)

    # ask CSP to update rhC
    rhC_new = store.update_rhC(hC)
    Kfile_new = derive_kfile(C, rhC_new)

    # rebuild new split
    remainder_new, gathered_new, meta_new = split_gather_remainder(C2_old, t_old, Kfile_new)
    gathered_enc_new = reenc_gathered(Kfile_new, gathered_new)
    remainder_blob_new = meta_new.c2_total_bits.to_bytes(8, "big") + remainder_new

    # overwrite with new state
    store.put_object(
        hC=hC,
        remainder=remainder_blob_new,
        gathered_enc=gathered_enc_new,
        rhC=rhC_new,
        version=version_old + 1,
    )
    return True


def get_raw_object_state(store: CSPStore, chunk: bytes) -> Optional[Dict[str, Any]]:
    """
    Helper for experiments: inspect current stored state.
    """

    _, _, _, _, _, hC = _build_object_id_and_context(chunk)
    obj = store.get_object(hC)
    if obj is None:
        return None

    remainder_blob, gathered_enc, rhC, version = obj
    return {
        "hC": hC,
        "remainder_blob": remainder_blob,
        "gathered_enc": gathered_enc,
        "rhC": rhC,
        "version": version,
    }

def key_update_chunk_profile(store: CSPStore, chunk: bytes) -> Dict[str, Any]:
    """
    Profile one key-update operation and return detailed timing/cost breakdown.
    """
    total_t0=time.perf_counter()
    KM, C1, t, C2, C, hC = _build_object_id_and_context(chunk)

    obj = store.get_object(hC)
    if obj is None:
        return {
            "update_ok": False,
            "error": "object_not_found",
        }

    remainder_blob, gathered_enc, rhC_old, version_old = obj

    c2_total_bits = int.from_bytes(remainder_blob[:8], "big")
    remainder_old = remainder_blob[8:]
    meta_old = ChunkMeta(c2_total_bits=c2_total_bits)

    # Stage 1: rebuild old full state
    t0 = time.perf_counter()

    Kfile_old = derive_kfile(C, rhC_old)
    gathered_old = redec_gathered(Kfile_old, gathered_enc)
    C2_old, t_old = recover_C2_t(remainder_old, gathered_old, Kfile_old, meta_old)

    t1 = time.perf_counter()
    state_rebuild_time_ms = (t1 - t0) * 1000.0

    # Stage 2: update rhC and derive new key
    rhC_new = store.update_rhC(hC)
    Kfile_new = derive_kfile(C, rhC_new)

    # Stage 3: rebuild new split
    t2 = time.perf_counter()

    remainder_new, gathered_new, meta_new = split_gather_remainder(C2_old, t_old, Kfile_new)

    t3 = time.perf_counter()
    state_resplit_time_ms = (t3 - t2) * 1000.0

    # Stage 4: re-encrypt gathered only
    t4 = time.perf_counter()

    gathered_enc_new = reenc_gathered(Kfile_new, gathered_new)

    t5 = time.perf_counter()
    gathered_reenc_time_ms = (t5 - t4) * 1000.0

    # Stage 5: write back
    t6 = time.perf_counter()

    remainder_blob_new = meta_new.c2_total_bits.to_bytes(8, "big") + remainder_new
    store.put_object(
        hC=hC,
        remainder=remainder_blob_new,
        gathered_enc=gathered_enc_new,
        rhC=rhC_new,
        version=version_old + 1,
    )

    t7 = time.perf_counter()
    writeback_time_ms = (t7 - t6) * 1000.0

    t8 = time.perf_counter()
    total_update_time_ms = (t8-t0) * 1000.0

    return {
        "update_ok": True,
        "hC": hC,
        "state_rebuild_time_ms": round(state_rebuild_time_ms, 3),
        "state_resplit_time_ms": round(state_resplit_time_ms, 3),
        "gathered_reenc_time_ms": round(gathered_reenc_time_ms, 3),
        "writeback_time_ms": round(writeback_time_ms, 3),
        "total_update_time_ms": round(total_update_time_ms, 3),
        "gathered_plain_bytes": len(gathered_new),
        "gathered_enc_bytes": len(gathered_enc_new),
        "remainder_bytes": len(remainder_blob_new),
    }