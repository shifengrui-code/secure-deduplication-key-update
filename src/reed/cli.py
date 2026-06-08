from reed.client.upload import upload_file
# src/reed/cli.py
import os
from reed.crypto.caont import caont_transform, caont_recover

# src/reed/cli.py
# src/reed/cli.py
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
CLIENT_SECRET = b"client_secret_fixed_v1"
ORACLE_SECRET = b"oracle_secret_fixed_v1"
def main():
    chunk = os.urandom(4096)

    # MLE -> C1
    KM = oprf_get_km(chunk)
    C1 = mle_encrypt_det(KM, chunk)

    # CAONT -> (t, C2)
    pkg = caont_transform(C1)
    t, C2 = pkg.t, pkg.C2

    # mock CSP secret
    rhC = os.urandom(32)

    # Kfile
    C = pack_C(t, C2)
    Kfile = derive_kfile(C, rhC)

    # split
    file_related_hash = H(t)
    context = b"SCDD_POS_V1"
    pos_hint = derive_pos_hint(t,rhC)

    remainder, gathered, meta = split_gather_remainder(C2, t, pos_hint)
    #remainder, gathered, meta = split_gather_remainder(C2, t, kfile)

    # re-encrypt gathered only
    gathered_p = cloud_encrypt_gathered(Kfile,gathered)

    # download: decrypt gathered and recover C2,t
    gathered_rec = cloud_decrypt_gathered(Kfile,gathered_p)

    C2_rec, t_rec = recover_C2_t(remainder, gathered_rec, pos_hint, meta)

    # CAONT recover C1
    C1_rec = caont_recover(CAONTPackage(t=t_rec, C2=C2_rec))

    # MLE decrypt chunk
    chunk_rec = mle_decrypt_det(KM, C1_rec)

    print("END-TO-END OK:", chunk_rec == chunk)

    # negative: flip 1 bit in gathered -> should fail
    bad = bytearray(gathered_rec)
    bad[0] ^= 1
    try:
        C2_bad, t_bad = recover_C2_t(remainder, bytes(bad), Kfile, meta)
        _ = caont_recover(CAONTPackage(t=t_bad, C2=C2_bad))
        print("NEGATIVE TEST FAILED (unexpected success)")
    except Exception as e:
        print("NEGATIVE TEST OK (failed as expected):", type(e).__name__)

if __name__ == "__main__":
    main()





