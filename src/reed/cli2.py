import os

from reed.services.keyserver_mock import oprf_get_km
from reed.crypto.mle import mle_encrypt_det, mle_decrypt_det
from reed.crypto.caont import caont_transform, caont_recover, CAONTPackage
from reed.crypto.reenc import reenc_gathered, redec_gathered
from reed.protocols.dedup import pack_C, derive_kfile
from reed.protocols.packing import split_gather_remainder, recover_C2_t


def demo_end_to_end():
    print("=== Demo: SCDD core workflow ===")

    # 1. Original plaintext
    chunk = os.urandom(4096)
    print("[1] Plaintext chunk generated:", len(chunk), "bytes")

    # 2. MLE encryption
    KM = oprf_get_km(chunk)
    C1 = mle_encrypt_det(KM, chunk)
    print("[2] MLE encryption done")

    # 3. CAONT transform
    pkg = caont_transform(C1)
    t, C2 = pkg.t, pkg.C2
    print("[3] CAONT transform done")

    # 4. File key derivation
    rhC = os.urandom(32)
    C = pack_C(t, C2)
    Kfile = derive_kfile(C, rhC)
    print("[4] K_file derived")

    # 5. Split into remainder + gathered
    remainder, gathered, meta = split_gather_remainder(C2, t, Kfile)
    gathered_enc = reenc_gathered(Kfile, gathered)
    print("[5] Split and re-encryption done")

    # 6. Recover before key update
    gathered_rec = redec_gathered(Kfile, gathered_enc)
    C2_rec, t_rec = recover_C2_t(remainder, gathered_rec, Kfile, meta)
    C1_rec = caont_recover(CAONTPackage(t=t_rec, C2=C2_rec))
    chunk_rec = mle_decrypt_det(KM, C1_rec)

    print("[6] Recovery before key update:", chunk_rec == chunk)

    # 7. Simulate key update
    rhC_new = os.urandom(32)
    Kfile_new = derive_kfile(C, rhC_new)

    remainder_new, gathered_new, meta_new = split_gather_remainder(C2, t, Kfile_new)
    gathered_enc_new = reenc_gathered(Kfile_new, gathered_new)
    print("[7] Key update done")

    # 8. Try to recover with old gathered / old key after update
    try:
        old_gathered_rec = redec_gathered(Kfile, gathered_enc)
        C2_old, t_old = recover_C2_t(remainder_new, old_gathered_rec, Kfile, meta_new)
        _ = caont_recover(CAONTPackage(t=t_old, C2=C2_old))
        print("[8] Old state attack: UNEXPECTED SUCCESS")
    except Exception as e:
        print("[8] Old state attack blocked:", type(e).__name__)

    # 9. Recover with new key / new gathered
    gathered_rec_new = redec_gathered(Kfile_new, gathered_enc_new)
    C2_rec_new, t_rec_new = recover_C2_t(remainder_new, gathered_rec_new, Kfile_new, meta_new)
    C1_rec_new = caont_recover(CAONTPackage(t=t_rec_new, C2=C2_rec_new))
    chunk_rec_new = mle_decrypt_det(KM, C1_rec_new)

    print("[9] Recovery after key update with new state:", chunk_rec_new == chunk)
    print("=== Demo finished ===")


if __name__ == "__main__":
    demo_end_to_end()