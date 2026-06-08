# src/reed/services/cloud_crypto_mock.py
from reed.crypto.reenc import reenc_gathered, redec_gathered


def cloud_encrypt_gathered(Kfile: bytes, gathered: bytes) -> bytes:
    """
    Cloud-side gathered encryption.
    """
    return reenc_gathered(Kfile, gathered)


def cloud_decrypt_gathered(Kfile: bytes, gathered_enc: bytes) -> bytes:
    """
    Cloud-side gathered decryption.
    Note: this only decrypts the gathered block, not the whole file.
    """
    return redec_gathered(Kfile, gathered_enc)


def cloud_update_gathered_ciphertext(
    old_Kfile: bytes,
    new_Kfile: bytes,
    gathered_enc_old: bytes,
) -> bytes:
    """
    Cloud-side ciphertext update for gathered:
        gathered_enc_old --(old_Kfile decrypt)--> gathered
        gathered         --(new_Kfile encrypt)--> gathered_enc_new
    """
    gathered = cloud_decrypt_gathered(old_Kfile, gathered_enc_old)
    gathered_enc_new = cloud_encrypt_gathered(new_Kfile, gathered)
    return gathered_enc_new