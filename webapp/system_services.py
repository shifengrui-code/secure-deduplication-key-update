import os
import json
import hashlib
import pickle
from typing import Dict, Any

import os
from reed.crypto.hash import H
from reed.protocols.position_select import derive_pos_hint
from reed.services.keyserver_mock import oprf_get_km
from reed.crypto.mle import mle_encrypt_det, mle_decrypt_det
from reed.crypto.caont import caont_transform, caont_recover, CAONTPackage
from reed.crypto.reenc import reenc_gathered, redec_gathered
from reed.protocols.dedup import pack_C, derive_kfile
from reed.protocols.packing import split_gather_remainder, recover_C2_t
from reed.services.cloud_crypto_mock import (
    cloud_encrypt_gathered,
    cloud_decrypt_gathered,
    cloud_update_gathered_ciphertext,
)


CLOUD_STORAGE_DIR = os.path.join(os.path.dirname(__file__), "cloud_storage")
os.makedirs(CLOUD_STORAGE_DIR, exist_ok=True)
RHC_MAP_PATH = os.path.join(CLOUD_STORAGE_DIR, "hc_rhc_map.json")


def get_or_create_rhc(hc: str) -> bytes:
    if os.path.exists(RHC_MAP_PATH):
        with open(RHC_MAP_PATH, "r", encoding="utf-8") as f:
            rhc_map = json.load(f)
    else:
        rhc_map = {}

    if hc in rhc_map:
        return bytes.fromhex(rhc_map[hc])

    rhC = os.urandom(32)
    rhc_map[hc] = rhC.hex()

    with open(RHC_MAP_PATH, "w", encoding="utf-8") as f:
        json.dump(rhc_map, f, indent=2)

    return rhC
def simple_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_and_store_file(data: bytes) -> Dict[str, Any]:
    """
    上传时调用：
    用你当前端到端主函数里的逻辑，把文件处理成云端对象
    """
    # 1. MLE -> C1
    KM = oprf_get_km(data)
    C1 = mle_encrypt_det(KM, data)

    # 2. CAONT -> (t, C2)
    pkg = caont_transform(C1)
    t, C2 = pkg.t, pkg.C2

    # 3. mock CSP secret / version secret
    # rhC = os.urandom(32)

    # 4. Kfile
    C = pack_C(t, C2)
    hc = simple_hash(C)
    rhC = get_or_create_rhc(hc)
    Kfile = derive_kfile(C, rhC)

    # 5. pos_hint
    pos_hint = derive_pos_hint(t, rhC)

    # 6. split
    remainder, gathered, meta = split_gather_remainder(C2, t, pos_hint)

    # 7. 云端加密 gathered
    gathered_p = cloud_encrypt_gathered(Kfile, gathered)

    # 8. object_id
    object_id = simple_hash(data)

    # 9. 保存到“云端”
    save_cloud_object(
        object_id=object_id,
        remainder=remainder,
        gathered_p=gathered_p,
        rhC=rhC,
        meta=meta,
        Kfile=Kfile,
        KM=KM,
    )

    # 10. 返回一些业务层需要的信息
    return {
        "object_id": object_id,
        "filesize": len(data),
        "status": "encrypted",
        "gathered_tag": simple_hash(gathered_p),
        "remainder_tag": simple_hash(remainder),
    }


def recover_file_from_storage(object_id: str) -> bytes:
    """
    下载时调用：
    从云端对象恢复文件
    """
    obj = load_cloud_object(object_id)

    remainder = obj["remainder"]
    gathered_p = obj["gathered_p"]
    rhC = obj["rhC"]
    meta = obj["meta"]

    # 从 remainder 里取回 t
    t = remainder[:32]

    # 注意：下载时仍然需要重新导出 pos_hint / Kfile
    # 这里先按你当前主函数逻辑做
    # 因为 C 依赖 t, C2，但 Kfile 其实需要完整 C
    # 你当前系统里如果 Kfile 下载前需要 keyserver 授权，
    # 后面我们再把这块替换成授权接口
    #
    # 暂时做法：
    # 先通过解 gathered -> recover_C2_t -> 得到 C2_rec
    # 然后拼回 C -> derive_kfile 的顺序在这里不成立，
    # 所以当前版本需要在上传时把 Kfile 或可恢复信息留出。
    #
    # 为了先跑通系统，我们先在存储中额外保存 Kfile。
    Kfile = obj["Kfile"]

    pos_hint = derive_pos_hint(t, rhC)

    # 云端解密 gathered
    gathered_rec = cloud_decrypt_gathered(Kfile, gathered_p)

    # recover C2,t
    C2_rec, t_rec = recover_C2_t(remainder, gathered_rec, pos_hint, meta)

    # CAONT recover C1
    C1_rec = caont_recover(CAONTPackage(t=t_rec, C2=C2_rec))

    # 当前版本先把 KM 也存下来，后面再接 key server
    KM = obj["KM"]

    # MLE decrypt chunk
    chunk_rec = mle_decrypt_det(KM, C1_rec)
    return chunk_rec


def save_cloud_object(
    object_id: str,
    remainder: bytes,
    gathered_p: bytes,
    rhC: bytes,
    meta: Any,
    Kfile: bytes = None,
    KM: bytes = None,
) -> None:
    object_dir = os.path.join(CLOUD_STORAGE_DIR, object_id)
    os.makedirs(object_dir, exist_ok=True)

    with open(os.path.join(object_dir, "remainder.bin"), "wb") as f:
        f.write(remainder)

    with open(os.path.join(object_dir, "gathered_p.bin"), "wb") as f:
        f.write(gathered_p)

    with open(os.path.join(object_dir, "rhC.bin"), "wb") as f:
        f.write(rhC)

    with open(os.path.join(object_dir, "meta.pkl"), "wb") as f:
        pickle.dump(meta, f)

    # 为了先让系统跑通，当前版本先把 Kfile 和 KM 也存起来
    # 后面再替换成你真正的 key server 授权
    if Kfile is not None:
        with open(os.path.join(object_dir, "Kfile.bin"), "wb") as f:
            f.write(Kfile)

    if KM is not None:
        with open(os.path.join(object_dir, "KM.bin"), "wb") as f:
            f.write(KM)


def load_cloud_object(object_id: str) -> Dict[str, Any]:
    object_dir = os.path.join(CLOUD_STORAGE_DIR, object_id)

    with open(os.path.join(object_dir, "remainder.bin"), "rb") as f:
        remainder = f.read()

    with open(os.path.join(object_dir, "gathered_p.bin"), "rb") as f:
        gathered_p = f.read()

    with open(os.path.join(object_dir, "rhC.bin"), "rb") as f:
        rhC = f.read()

    with open(os.path.join(object_dir, "meta.pkl"), "rb") as f:
        meta = pickle.load(f)

    Kfile = None
    KM = None

    kfile_path = os.path.join(object_dir, "Kfile.bin")
    km_path = os.path.join(object_dir, "KM.bin")

    if os.path.exists(kfile_path):
        with open(kfile_path, "rb") as f:
            Kfile = f.read()

    if os.path.exists(km_path):
        with open(km_path, "rb") as f:
            KM = f.read()

    return {
        "remainder": remainder,
        "gathered_p": gathered_p,
        "rhC": rhC,
        "meta": meta,
        "Kfile": Kfile,
        "KM": KM,
    }



