from cryptseal import (
    SecureKey,
)

with SecureKey.create(label="My app") as key:
    reference = key.reference()
    ciphertext = key.protect(b"private setting", aad=b"settings:1")

with SecureKey.open(reference) as key:
    plaintext = key.unprotect(ciphertext, aad=b"settings:1")
    assert plaintext == b"private setting"

print("Round trip OK")
