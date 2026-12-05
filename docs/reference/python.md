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
| `probe(policy=KeyPolicy(), provider=KeyProvider.system()) -> Preflight` | Assesses enrollment without authentication UI. |
| `create(*, label="", policy=KeyPolicy(), provider=KeyProvider.system(), authentication=Authentication.automatic()) -> Self` | Enrolls an independent credential. Can request authentication. |
| `open(reference: bytes, *, policy=KeyPolicy(), provider=KeyProvider.system()) -> Self` | Opens the exact credential and enforces the policy. Never creates a replacement. |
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

On Windows, `SILENT_OPERATIONS` selects `WINDOWS_TPM` for enrollment. When a
policy omits that bit, `HARDWARE_BACKED` or `DEVICE_BOUND` selects
`WINDOWS_HELLO_TPM`. Opening a saved reference uses its recorded backend.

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
        authentication: Authentication = Authentication.automatic()) -> bytes
unprotect(ciphertext: bytes, *, aad: bytes = b"",
          authentication: Authentication = Authentication.automatic()) -> bytes
check_gate() -> None
```

`protect` returns a ciphertext envelope. `unprotect` checks the original key,
associated data, and authentication tag before returning plaintext. Empty data
and associated data are valid. `check_gate` is a mechanism-specific diagnostic
that can prompt and doesn't update the report. FIDO2 returns `UNSUPPORTED` for
this diagnostic. See [Protect application data](../usage.md).

## Provider selection and authentication

`KeyProvider.system()` returns the default system selection.
`KeyProvider.discover()` returns a list containing that selection and
discovered authenticators, without authentication UI. The system entry can
be unsupported. Probe every selection for the intended key type and policy.

`display_name()` returns a UI label. `accepts_pin_input()` returns whether the
adapter accepts application-supplied PIN input; it doesn't report whether a
PIN is configured or required. Labels and list positions aren't persistent
identities. Provider values don't hold credentials or authentication sessions.
An unsupported operation fails without switching to another provider. FIDO2
storage is supported; general-purpose FIDO2 signing isn't.

`Authentication.automatic()` leaves verification to the provider and doesn't
retry with a PIN. `Authentication.pin(pin: bytes)` copies 1–63 UTF-8 bytes
without NUL. Supply the value to creation and each operation that needs it.
Keys and references don't retain that input. System providers reject supplied
PINs with `INVALID_ARGUMENT`; Windows Hello and Touch ID use system UI.
See [Choose a key provider](../guides/providers.md).

## Configure one operation

`OperationOptions.create(reason="", timeout_ms=0, parent_window=0)` creates
single-use options for a built-in provider. Pass `options=options` with
`SecureKey.create`, `protect`, `unprotect`, `SigningKey.create`, or `sign`.
Call `options.cancel()` from another thread to request cancellation. Keep the
key open until the call returns. See [Manage native prompts](../guides/native-prompts.md).

## Sign and verify data

`SigningKey` adds these methods:

| Method | Behavior |
| --- | --- |
| `algorithm() -> SigningAlgorithm` | Returns the fixed credential algorithm. |
| `public_key() -> SigningPublicKey` | Returns an independent public-key value. |
| `sign(data: bytes, *, authentication=Authentication.automatic()) -> bytes` | Signs the exact message through the native authentication policy. Empty messages are valid. |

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
Invalid types raise `TypeError`. Invalid PINs and out-of-range policy masks
raise `ValueError`. Unknown policy bits raise `CryptsealError` with
`INVALID_ARGUMENT`. Closed-key operations raise `ValueError`, except
idempotent `close()` and `is_open()`.

A lock serializes operations and closure on one handle. ctypes releases the
Python interpreter lock during native calls. Calls are synchronous and can
wait for user interaction. Application-owned plaintext and PIN values aren't
automatically wiped.

## ABI compatibility

The loader requires ABI 5 and raises `ImportError` for a mismatched library.
See [Stored format compatibility](../security.md#stored-format-compatibility)
for SDK upgrades that use existing records.
The build installs the complete generated package; `python/src/cryptseal`
contains private runtime support and isn't an importable SDK checkout.
