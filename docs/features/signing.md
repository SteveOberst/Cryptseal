# Signing

Use `SigningKey` for messages that another process or application needs to
verify. A signing key cannot be passed to `SecureKey` encryption methods.
Signing references, credential names, and key handles are separated from data
protection.

## Platform support

The built-in mechanisms use these formats:

| Mechanism | Algorithm | Signature bytes | Public key |
| --- | --- | --- | --- |
| Windows Hello | RSA-PKCS#1 v1.5 with SHA-256 | Raw RSA signature | DER SubjectPublicKeyInfo |
| Secure Enclave (macOS preview) | ECDSA P-256 with SHA-256 | ASN.1 DER sequence | DER SubjectPublicKeyInfo |
| Linux built-in mechanism | Unsupported | None | None |
| External FIDO2 | Not exposed for general-purpose signing | None | None |

The verifier implements both algorithms on Windows, macOS, and Linux. It runs
offline and does not request authentication. Signing credentials use their
configured native verification policy. The provider owns its interaction and
reuse rules; see [Native verification policy](../security.md#native-verification-policy).

Pass the original message bytes to sign and verify; both operations hash the
message with SHA-256. Do not prehash it unless your protocol explicitly signs
those digest bytes. DER SubjectPublicKeyInfo is the binary public-key format
used by the API; retain the exact bytes with the algorithm identifier.

## Choose a guide

Choose the task you need:

- [Sign data](../guides/sign-data.md): probe, enroll a signing credential,
  retain its reference and public key, and produce a signature.
- [Verify signatures](../guides/verify-signatures.md): verify exact message
  bytes and distribute trusted public keys.

The macOS Secure Enclave signing implementation is a preview feature.
Signing has software-fixture tests on Windows and Linux. Real Windows Hello signing,
cross-language verification through Python, JNI, and JNA, cancellation, and
credential deletion passed locally. See
[verification status](../capabilities.md#verification-status).
