# src/reed/crypto/mle.py
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

def mle_encrypt_det(KM: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """
    Deterministic encryption using AES-SIV.
    KM must be 64 bytes for AESSIV (AES-256-SIV).
    """
    if len(KM) != 64:
        raise ValueError("KM must be 64 bytes for AES-SIV (AESSIV)")
    aead = AESSIV(KM)
    ad = [aad] if aad else []
    return aead.encrypt(plaintext, ad)

def mle_decrypt_det(KM: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    if len(KM) != 64:
        raise ValueError("KM must be 64 bytes for AES-SIV (AESSIV)")
    aead = AESSIV(KM)
    ad = [aad] if aad else []
    return aead.decrypt(ciphertext, ad)

