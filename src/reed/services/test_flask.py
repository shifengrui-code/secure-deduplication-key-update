from reed.services.cloud_crypto_http import cloud_encrypt_gathered_http

Kfile = b"kfile_test_1234567890"
gathered = b"A" * 64

gathered_enc, e2e_ms, server_ms = cloud_encrypt_gathered_http(Kfile, gathered)

print("gathered_enc len =", len(gathered_enc))
print("end-to-end ms   =", e2e_ms)
print("server crypto ms=", server_ms)