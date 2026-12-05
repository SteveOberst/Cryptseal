# C++ API

Use the C++20 API for owned keys, typed policies, and byte buffers. Include
`cryptseal/cryptseal.hpp`, or select `storage.hpp`, `signing.hpp`, or `provider.hpp`.
This hand-maintained abstraction wraps the C ABI and defines the public model
used to generate the Python and JVM APIs.

## Link the library

Use the [FetchContent setup](../getting-started.md), or link an installed SDK:

```cmake
find_package(cryptseal CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE cryptseal::cpp)
```

Replace `my_app` with your target. For an installed SDK, set `CMAKE_PREFIX_PATH`
to its prefix. The target supplies C++20, headers, and the native dependency.

## Values and policies

All public types are in namespace `cryptseal`:

| Type | Meaning |
| --- | --- |
| `ByteBuffer` | Owned `std::vector<std::uint8_t>` result. |
| `ByteView` | Borrowed `std::span<const std::uint8_t>` input, needed for the call. |
| `KeyPolicy` | Required `Capability` mask; defaults to `Capability::NONE`. |
| `Capabilities` | Typed snapshot of backend, availability, reason, three property masks, and `native_detail`. |
| `Preflight` | Enrollment assessment containing `policy` and `capabilities`. |
| `KeyProvider` | Opaque provider selection, without a public transport path. |
| `Authentication` | Verification input for one operation. |
| `SigningPublicKey` | Algorithm and validated public-key bytes. |

`Backend`, `Availability`, `Status`, `Capability`, and `SigningAlgorithm` are
scoped enums. Combine capability bits with `|`; inspect them with `&`.
`Capabilities::satisfies(policy)` checks candidate availability and every
required bit in `enforced`. `unknown()` returns known properties outside all
three masks. See [Platform capabilities](../capabilities.md).

`Preflight::can_create()` means enrollment can be attempted.
`requires_key_assessment()` identifies requirements that creation must establish
on the actual key. Creation can still fail. Pass the same policy to create or
open; reports don't change native policy.

## Discover capabilities

These static methods don't request authentication UI:

| Signature | Result |
| --- | --- |
| `SecureKey::probe(KeyPolicy policy = {}, const KeyProvider& provider = {})` | Selected provider's storage `Preflight`. |
| `SigningKey::probe(KeyPolicy policy = {}, const KeyProvider& provider = {})` | Selected provider's signing `Preflight`. |
| `KeyProvider::system()` | Default system provider; doesn't establish availability. |
| `KeyProvider::discover()` | `std::vector<KeyProvider>` containing the system selection and discovered authenticators. |

On Windows, `SILENT_OPERATIONS` selects `WINDOWS_TPM` for enrollment. When a
policy omits that bit, `HARDWARE_BACKED` or `DEVICE_BOUND` selects
`WINDOWS_HELLO_TPM`. Probe each provider for the intended operation and policy.
An unavailable report is a successful query and carries a reason. Discovery
failures throw.

## Create and open keys

Both key types use the same factory and lifecycle pattern:

```text
create(std::string_view label = {}, KeyPolicy policy = {},
       const KeyProvider& provider = {},
       const Authentication& authentication = {})
open(ByteView reference, KeyPolicy policy = {},
     const KeyProvider& provider = {})
delete_reference(ByteView reference)
```

Factories return move-only owners by value. Labels are UTF-8. Create enrolls
an independent credential; open uses the exact reference and never creates a
replacement or upgrades its backend. Both enforce the policy before returning.

Both classes expose `capabilities()`, `reference()`, `close() noexcept`,
`is_open() const noexcept`, and `delete_credential()`. Closing releases the
local handle. Deletion removes the credential where supported and closes on
success; failure leaves the handle open. Windows supports deletion; Secure
Enclave and external FIDO2 return `UNSUPPORTED`.

Deletion by reference doesn't require opening a handle. Windows Hello TPM
checks both identities before deleting either half and allows retry after
partial failure. Preserve the reference on failure. See
[Manage key lifecycles](../guides/key-lifecycle.md).

## Use an encryption key

`SecureKey` adds these operations:

```text
ByteBuffer protect(ByteView data, ByteView aad = {},
                   const Authentication& authentication = {}) const
ByteBuffer unprotect(ByteView ciphertext, ByteView aad = {},
                     const Authentication& authentication = {}) const
void check_gate() const
```

Empty data and associated data are valid. `unprotect` checks the original key,
associated data, and authentication tag before returning plaintext.
`check_gate` is a mechanism-specific diagnostic that can prompt and doesn't
update capabilities. External FIDO2 returns `UNSUPPORTED` for this diagnostic.
See [Protect application data](../usage.md).

## Provider selection and authentication

Omitting `provider` selects `KeyProvider::system()`. `display_name()` returns
a UI label. `accepts_pin_input()` returns whether the adapter accepts an
application-supplied PIN; it doesn't report whether a PIN is configured or
required. Probe the provider with the intended key type and policy.

Provider values are copyable selections, not credentials or authentication
sessions. Discovery labels and list positions aren't persistent identities.
An unsupported operation returns `UNSUPPORTED` without switching providers.
The FIDO2 adapter supports storage but not general-purpose signing.

`Authentication::automatic()` leaves verification to the provider. It doesn't
retry with a PIN. `Authentication::pin(ByteView)` copies 1–63 UTF-8 bytes
without NUL. Supply that input to creation and each operation that needs it;
the key and reference don't retain it. System providers reject supplied PINs
with `INVALID_ARGUMENT`; Windows Hello and Touch ID use system UI.
See [Choose a key provider](../guides/providers.md).

## Configure one operation

`OperationOptions::create(reason, timeout_ms, parent_window)` configures an
optional prompt reason, deadline, and Windows foreground hint. Pass it as the
last argument to a built-in `SecureKey::create`, `protect`, `unprotect`,
`SigningKey::create`, or `sign` call. Keep the key and options alive until the
call returns. `cancel()` requests cancellation from another thread. Create new
options for each call. See [Manage native prompts](../guides/native-prompts.md).

## Use a signing key

`SigningKey::algorithm()` returns `SigningAlgorithm`; `public_key()` returns
`SigningPublicKey`; `sign(ByteView, const Authentication& = {})` returns signature
bytes for the exact
message. Empty messages are valid. Signing can request authentication.

`SigningPublicKey::from_der(SigningAlgorithm, ByteView)` validates and copies a
DER SubjectPublicKeyInfo key. `algorithm()` returns the algorithm;
`export_der()` returns an owned byte copy; `verify(ByteView data,
ByteView signature)` returns false for a mismatch. Values support equality.
Verification needs no private credential or authentication UI and works after
the signing handle closes. Malformed imports throw. Import doesn't establish
the owner's identity. See [Sign data](../guides/sign-data.md) and
[Verify signatures](../guides/verify-signatures.md) for algorithms and trust.

## Ownership and errors

Both key types close on destruction, including exception unwinding. Moves
transfer ownership; copying isn't supported. A moved-from key is closed.
`close()` is idempotent. Serialize operations and closure on one C++ object;
the wrapper doesn't add a per-handle lock.

Native failures throw `NativeError`: `status()` returns `Status`,
`native_detail()` retains the diagnostic, and `what()` includes the message
and numeric code. Closed keys throw `std::logic_error`; invalid PINs throw
`std::invalid_argument`. Allocation can throw `std::bad_alloc`.
See [Handle errors](../errors.md) and [input limits](c.md#limits).

The wrapper frees native output buffers on success and exception paths.
Application-owned standard containers aren't automatically wiped.

## ABI compatibility

The wrapper requires ABI 5 and throws `std::runtime_error` for a mismatched
library. See [Stored format compatibility](../security.md#stored-format-compatibility)
for SDK upgrades that use existing records.
