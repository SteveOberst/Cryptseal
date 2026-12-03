# Python API

Import the application API from `cryptseal`. Its types and methods are generated
from the owning C++ API; ctypes and raw C handles are internal details.
See [Setup](../getting-started.md) for installation.

## Policies and preflight

`KeyPolicy(required: Capability = Capability(0))` holds required properties.
`Capability` is an `IntFlag`; combine members with `|`. `Backend`,
`Availability`, `Status`, and `SigningAlgorithm` are integer enums.

Both key classes expose the same factories:

| Factory | Result |
| --- | --- |
| `probe(policy: KeyPolicy = KeyPolicy()) -> Preflight` | Assesses enrollment without authentication UI. |
| `create(*, label: str = "", policy: KeyPolicy = KeyPolicy()) -> Self` | Enrolls a new independent credential. Can request authentication. |
| `open(reference: bytes, *, policy: KeyPolicy = KeyPolicy()) -> Self` | Opens the exact credential and enforces the policy. Never creates a replacement. |
| `delete_reference(reference: bytes) -> None` | Deletes a credential by reference where supported. |

Use `SecureKey` for encryption and `SigningKey` for signing. The two purposes
are independent. A `Preflight` contains immutable `policy` and `capabilities`
values. `can_create()` means enrollment can be attempted; it can still fail.
`requires_key_assessment()` identifies requirements creation must establish on
the concrete key. Pass the same policy to create or open.

`Capabilities` is an immutable snapshot with `backend`, `availability`, `reason`,
`enforced`, `reported`, `unavailable`, and `native_detail` fields.
`satisfies(policy)` checks candidate availability and every required bit in
`enforced`. `unknown()` returns known properties absent from all three masks.
Reports don't change native policy or refresh after authentication. See
[Platform capabilities](../capabilities.md).

On Windows, storage policies requiring `HARDWARE_BACKED` or `DEVICE_BOUND`
select `WINDOWS_HELLO_TPM`. Opening follows the backend in the saved reference
and doesn't upgrade an existing key. Reported-only properties don't satisfy
requirements.

## Key lifecycle

Both owning key classes have these methods:

| Method | Behavior |
| --- | --- |
| `capabilities() -> Capabilities` | Returns the assessed key report. |
| `reference() -> bytes` | Returns an owned copy of the opaque reopening reference. |
| `is_open() -> bool` | Reports whether the local handle is open. |
| `close() -> None` | Releases the local handle. Repeated calls are harmless. |
| `delete() -> None` | Deletes the system credential where supported; closes on success. Failure leaves the handle open. |
| `__enter__()` / `__exit__(...)` | Supports `with` and closes on exit. |

Direct construction raises `TypeError`. Persist the reference before storing
encrypted data. Closing doesn't delete the credential; deleting can make data
unrecoverable. Encryption and signing references aren't interchangeable.
Windows supports deletion; Secure Enclave and external FIDO2 return
`UNSUPPORTED`.

Deletion by reference doesn't require opening a handle. Windows Hello TPM
checks both identities before removing either credential, treats absent halves
as complete, and allows retry after partial failure. Preserve the reference on
failure. See [Manage key lifecycles](../guides/key-lifecycle.md).

## Protect and unprotect data

`SecureKey` provides these operations:

```text
protect(data: bytes, *, aad: bytes = b"",
        authentication: FidoAuthentication = FidoAuthentication()) -> bytes
unprotect(ciphertext: bytes, *, aad: bytes = b"",
          authentication: FidoAuthentication = FidoAuthentication()) -> bytes
check_gate() -> None
```

`protect` returns a ciphertext envelope. `unprotect` checks the original key,
associated data, and authentication tag before returning plaintext. Empty data
and associated data are valid. `check_gate` is a mechanism-specific diagnostic
that can prompt and doesn't update the report. FIDO2 returns `UNSUPPORTED` for
this diagnostic. See [Protect application data](../usage.md).

## External FIDO2

`FidoDevice(path: str)` identifies a transport. `FidoDevice.discover()` returns
a list of attached paths, or an empty list. Discovery doesn't probe every
authenticator; paths can change after reconnection.

Select a device and use these storage factories:

```text
SecureKey.probe_fido(device, policy=KeyPolicy()) -> Preflight
SecureKey.create_fido(device, *, label="", policy=KeyPolicy(),
                      authentication=FidoAuthentication()) -> SecureKey
SecureKey.open_fido(device, reference, *, policy=KeyPolicy()) -> SecureKey
```

Choose `FidoAuthentication.built_in_uv()` or
`FidoAuthentication.with_pin(pin: bytes)`. The PIN must contain 1–63 UTF-8 bytes
without NUL. Supply the value to creation and subsequent data operations.
It represents the external authenticator's verification method; Windows
controls Windows Hello authentication. A nonempty external PIN is rejected
for built-in keys. See [Use a FIDO2 authenticator](../guides/fido2.md).

## Sign and verify data

`SigningKey` adds these methods:

| Method | Behavior |
| --- | --- |
| `algorithm() -> SigningAlgorithm` | Returns the fixed credential algorithm. |
| `public_key() -> SigningPublicKey` | Returns an independent public-key value. |
| `sign(data: bytes) -> bytes` | Signs the exact message through the native authentication policy. Empty messages are valid. |

`SigningPublicKey.from_der(algorithm, der: bytes)` validates the key and its
algorithm. `algorithm()` returns the algorithm; `export_der()` returns DER
SubjectPublicKeyInfo bytes. `verify(data: bytes, signature: bytes) -> bool`
works after the private handle closes, without a credential or authentication
UI. A mismatch returns false; malformed imports and operational failures raise.
Import validates structure, not the identity of the key's owner.

`RSA_PKCS1_SHA256` uses raw RSA PKCS#1-v1.5 signature bytes;
`ECDSA_P256_SHA256` uses DER ECDSA. Both hash the supplied message with SHA-256.
Persist and authenticate the algorithm with the public key. See
[Sign data](../guides/sign-data.md) and
[Verify signatures](../guides/verify-signatures.md).

## Exceptions

`CryptsealError` exposes `status`, `native_detail`, and the inherited message.
Recognized statuses use `Status`; an unknown native status retains its integer.
See [Handle errors](../errors.md) and [input limits](c.md#limits).

Byte inputs must be `bytes`; `bytearray` and `memoryview` aren't accepted.
Invalid types raise `TypeError`. Invalid PINs, out-of-range policy masks, and
NUL paths raise `ValueError`. Closed-key operations raise `ValueError`, except
idempotent `close()` and `is_open()`.

A lock serializes operations and closure on one handle. ctypes releases the
Python interpreter lock during native calls. Calls are synchronous and can
wait for user interaction. Application-owned plaintext and PIN values aren't
automatically wiped.

## ABI compatibility

The loader requires ABI 4 and raises `ImportError` for a mismatched library.
Stored-data and reference formats are versioned independently of the ABI.
The build installs the complete generated package; `python/src/cryptseal`
contains private runtime support and isn't an importable SDK checkout.
