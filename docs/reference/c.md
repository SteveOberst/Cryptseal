# C API

Use this reference to call the native application binary interface (ABI) or
build another language binding.
Include the umbrella `cryptseal/cryptseal.h`, or select `abi/storage.h`,
`abi/fido.h`, or `abi/signing.h` under `cryptseal` for a feature-specific view.
The declarations use C linkage and fixed-width status and capability values;
lengths use the platform's `size_t`.

## Link the library

Build and install the `native` CMake component as described in
[Build and test](../development.md). A CMake consumer can then import the target:

```cmake
find_package(cryptseal CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE cryptseal::cryptseal)
```

Replace `my_app` with your existing executable or library target. Set
`CMAKE_PREFIX_PATH` to the native install prefix when configuring the consumer.
The `CS_API` macro controls export/import visibility; it is not an API call.

## Types and ownership

`cs_status` is `uint32_t`; zero (`CS_OK`) means success. Other values are listed
in [Handle errors](../errors.md), using the `CS_` prefix. `cs_key` is opaque.
Only a successful create or open returns an owning `cs_key *`.

The two public structures are:

```c
typedef struct cs_buffer {
    uint8_t *data;
    size_t size;
} cs_buffer;

typedef struct cs_capabilities {
    uint32_t backend;
    uint32_t availability;
    cs_status reason;
    uint32_t enforced;
    uint32_t reported;
    uint32_t unavailable;
    uint32_t native_detail;
} cs_capabilities;
```

`cs_buffer.data` points to owned output bytes and `size` gives their count. A
successful empty output can have a null pointer and size zero. Initialize an
output buffer to zero and release each result with `cs_buffer_free`, including
on error cleanup. Free a previous result before reusing its structure as an
output; never pass its allocation to the system `free` function.

`cs_capabilities` contains the fields described in
[Platform capabilities](../capabilities.md#report-fields). C backend constants
use `CS_BACKEND_` plus the documented name; availability constants use
`CS_AVAILABILITY_`; capability bits use `CS_` plus the property name.

## Limits

The header defines these ABI and size constants:

| Constant | Value | Applies to |
| --- | --- | --- |
| `CS_ABI_VERSION` | 5 | The public ABI version. |
| `CS_MAX_PAYLOAD` | 67,108,864 bytes (64 MiB) | Plaintext per protect/unprotect operation or message per sign/verify operation. Ciphertext includes additional envelope bytes. |
| `CS_MAX_AAD` | 1,048,576 bytes (1 MiB) | Associated data per operation. |
| `CS_MAX_REFERENCE` | 8192 bytes | Serialized key reference. |
| `CS_MAX_LABEL` | 64 bytes | UTF-8 label without ASCII control characters. |
| `CS_MAX_PUBLIC_KEY` | 4096 bytes | DER SubjectPublicKeyInfo public key. |
| `CS_MAX_SIGNATURE` | 1024 bytes | Signature bytes. |
| `CS_MAX_CIPHERTEXT` | `CS_MAX_PAYLOAD + 4161` bytes | Maximum accepted ciphertext buffer. The envelope layout remains internal. |
| `CS_MAX_PIN` | 63 bytes | UTF-8 external-authenticator PIN, without NUL. |
| `CS_MAX_DEVICE_PATH` | 4096 bytes | UTF-8 device path, excluding its NUL terminator. |
| `CS_MAX_DEVICE_LIST` | 1,048,576 bytes (1 MiB) | Serialized device-path list from discovery. |

External PINs have a 63-byte UTF-8 limit and cannot contain NUL. Device paths
must be valid NUL-terminated UTF-8 strings; the external backend limits paths
to 4096 bytes. Input byte pointers can be null when their corresponding length
is zero. An empty reference is not a valid key reference.

## Inspect compatibility

The discovery and diagnostic declarations are:

```c
uint32_t cs_abi_version(void);
const char *cs_status_message(cs_status status);
uint32_t cs_last_native_detail(void);
cs_status cs_probe(cs_capabilities *out);
cs_status cs_probe_for_policy(uint32_t required, cs_capabilities *out);
cs_status cs_fido_devices(cs_buffer *out);
cs_status cs_fido_probe(const char *device_path, cs_capabilities *out);
cs_status cs_fido_probe_for_policy(const char *device_path, uint32_t required,
                                    cs_capabilities *out);
```

`cs_abi_version` returns the ABI number. `cs_status_message` returns a borrowed
static string; do not free it. Unknown statuses return an unknown-status
message. `cs_last_native_detail` returns the native diagnostic recorded on the
calling thread where available, or zero. Capture diagnostics immediately after
a failed operation, before another native operation replaces them. They are not
an independent success indicator.

`cs_probe` writes the built-in mechanism's report without authentication UI.
`CS_OK` means a report was obtained, even if its `reason` is unavailable or
unsupported. `cs_fido_devices` returns external paths as consecutive
NUL-terminated strings in an owned buffer; no devices means an empty buffer.
`cs_fido_probe` writes the selected path's report. Neither external function
requests authentication. `CS_OK` from `cs_fido_probe` means a report was
obtained; its `reason` can still describe a device failure. Null required
pointers return `CS_INVALID_ARGUMENT`.

`cs_probe_for_policy` reports the built-in path selected for `required` without
enrollment or authentication UI. On Windows, `CS_SILENT_OPERATIONS` selects
`CS_BACKEND_WINDOWS_TPM` (value 6). When that bit is absent, `CS_HARDWARE_BACKED`
or `CS_DEVICE_BOUND` selects `CS_BACKEND_WINDOWS_HELLO_TPM` (value 5). The
default is `CS_BACKEND_WINDOWS_HELLO` (value 4). `CS_AVAILABILITY_CANDIDATE`
means the path can assess the remaining requirements during create or open.
It does not mean that `enforced` already covers every requirement. A report
with `CS_SECURITY_POLICY` means the path cannot meet the request. Opening a
reference always uses its recorded backend and never upgrades the key.

## Create and open built-in keys

The built-in factories are:

```c
cs_status cs_key_create(uint32_t required, cs_key **out);
cs_status cs_key_create_named(const uint8_t *label, size_t label_size,
                            uint32_t required, cs_key **out);
cs_status cs_key_open(const uint8_t *reference, size_t size,
                     uint32_t required, cs_key **out);
```

`required` is a bitwise OR of capability constants. Unknown property bits
are invalid.
`label` and `label_size` provide the display text; `cs_key_create` uses an empty
label. `reference` and `size` identify the existing credential for open.

On success, `out` receives an owning handle. On failure, a valid `out` is set
to null. Create enrolls a new independent key and can prompt; open never creates
a replacement. Unmet requirements return `CS_SECURITY_POLICY`. Opening an external reference through
`cs_key_open` returns `CS_DEVICE_REQUIRED`.

## Create and open external keys

The external factories select a device independently of the built-in backend:

```c
cs_status cs_fido_create(const char *device_path,
                        const uint8_t *label, size_t label_size,
                        const uint8_t *pin, size_t pin_size,
                        uint32_t required, cs_key **out);
cs_status cs_fido_open(const char *device_path,
                      const uint8_t *reference, size_t size,
                      uint32_t required, cs_key **out);
```

`device_path` is the exact discovered path. The label, reference, required mask,
and output ownership follow the built-in contracts. `pin` and `pin_size` supply
the authenticator PIN only for this call. Zero length selects enrolled built-in
verification. Creation requires `hmac-secret`, credential protection, and user
verification; it can wait for interaction with the authenticator. Open validates
reference structure and the selected device's capabilities without
authenticating or creating a credential. Successful open does not prove that
the device holds the credential; the next data operation checks possession.

## Inspect a key

An open key exposes its report and reference:

```c
cs_status cs_key_capabilities(const cs_key *key, cs_capabilities *out);
cs_status cs_key_reference(const cs_key *key, cs_buffer *out);
```

`cs_key_capabilities` copies the snapshot from create or open into `out`.
`cs_key_reference` returns an owned byte copy in `out`; persist it before
committing ciphertext. Both require non-null key and output pointers.

## Protect and decrypt bytes

The basic operations use empty API PINs:

```c
cs_status cs_protect(const cs_key *key, const uint8_t *data, size_t size,
                     const uint8_t *aad, size_t aad_size, cs_buffer *out);
cs_status cs_unprotect(const cs_key *key, const uint8_t *data, size_t size,
                       const uint8_t *aad, size_t aad_size, cs_buffer *out);
```

`data` and `size` specify plaintext for protect or a ciphertext envelope for
unprotect. `aad` and `aad_size` specify associated data; decrypt with the same
bytes. `out` receives owned ciphertext or authenticated plaintext on success.
Failure leaves a valid output structure empty; no partial plaintext is returned.

The PIN variants support external authenticators:

```c
cs_status cs_protect_with_pin(
    const cs_key *key, const uint8_t *data, size_t size,
    const uint8_t *aad, size_t aad_size,
    const uint8_t *pin, size_t pin_size, cs_buffer *out);
cs_status cs_unprotect_with_pin(
    const cs_key *key, const uint8_t *data, size_t size,
    const uint8_t *aad, size_t aad_size,
    const uint8_t *pin, size_t pin_size, cs_buffer *out);
```

`pin` is used only for the current operation. An empty PIN selects built-in
verification; a nonempty PIN for a built-in platform key returns
`CS_INVALID_ARGUMENT`. Protection can request authentication on Windows and
FIDO2; decryption requires the selected mechanism's protected operation.
Wrong-key, authentication, cancellation, and tag failures have separate
[statuses](../errors.md).

## Configure one operation

Allocate a `cs_operation` with `cs_operation_create(reason, reason_size,
parent_window, timeout_ms, &operation)`. Pass an optional UTF-8 prompt reason of
up to 256 bytes without ASCII control characters. Pass a same-process HWND as
`parent_window` on Windows or zero to omit it. The timeout starts at the native
call in milliseconds. Use zero for no deadline.

Pass the operation once to `cs_key_create_with_options`,
`cs_protect_with_options`, `cs_unprotect_with_options`,
`cs_signing_key_create_with_options`, or `cs_sign_with_options`. These entry
points take the same key, data, and output arguments as their basic variants,
with `operation` before the output argument. They support built-in providers.

Call `cs_operation_cancel(operation)` from another thread to request
cancellation. Keep the operation and key alive until the call and all
cancellation requests return, then call `cs_operation_close(operation)`. A
cancelled or expired call returns `CS_CANCELLED` or `CS_TIMED_OUT` when it
observes the request. The platform controls when any system prompt closes.
See [Manage native prompts](../guides/native-prompts.md).

## Check, delete, and release

The remaining lifecycle functions are:

```c
cs_status cs_key_check_gate(const cs_key *key);
cs_status cs_key_delete(const cs_key *key);
cs_status cs_key_delete_reference(const uint8_t *reference, size_t size);
void cs_key_close(cs_key *key);
void cs_buffer_free(cs_buffer *buffer);
```

`cs_key_check_gate` runs a mechanism-specific diagnostic with a disposable
challenge. It can prompt and does not promote capability claims. `CS_OK` means
the tested silent operation was refused; `CS_INCONCLUSIVE` means the diagnostic
did not establish a result; `CS_SECURITY_POLICY` means a silent operation
succeeded. External FIDO2 returns `CS_UNSUPPORTED`.

`cs_key_delete` removes the Windows credential where supported. It does not
close the C handle; call `cs_key_close` afterward. macOS and external FIDO2 return
`CS_UNSUPPORTED`. `cs_key_close` releases the local handle, and accepts null.
Any other use of that pointer after close is invalid. Coordinate handle closure
and credential deletion with calls on other threads.

`cs_key_delete_reference` removes credentials named by an exported reference
without opening a handle. On Windows Hello TPM, it checks both credential
identities before deleting either one, removes any matching Hello and TPM
halves, and treats already-absent halves as complete. If deletion fails, keep
the reference and retry; a mismatched identity returns an error without
deleting either credential. macOS and external FIDO2 return `CS_UNSUPPORTED`.
The reference follows the same nonempty, 8192-byte limit as key opening.

`cs_buffer_free` wipes and releases the owned allocation and resets the
structure to zero. It accepts a null structure pointer or an empty buffer.
Do not pass borrowed input bytes to it.

## Sign and verify messages

`abi/signing.h` defines a separate `cs_signing_key` handle. Encryption and
signing references cannot be opened through the other surface. The factories
clear a valid output pointer on failure, and output buffers use
`cs_buffer_free` as encryption results do. The declarations are:

```c
typedef struct cs_signing_key cs_signing_key;

enum {
    CS_SIGNING_NONE = 0,
    CS_SIGNING_RSA_PKCS1_SHA256 = 1,
    CS_SIGNING_ECDSA_P256_SHA256 = 2
};

cs_status cs_signing_probe(cs_capabilities *out);
cs_status cs_signing_probe_for_policy(uint32_t required, cs_capabilities *out);
cs_status cs_signing_key_create(const uint8_t *label, size_t label_size,
                                uint32_t required, cs_signing_key **out);
cs_status cs_signing_key_open(const uint8_t *reference, size_t size,
                              uint32_t required, cs_signing_key **out);
cs_status cs_signing_key_capabilities(const cs_signing_key *key,
                                      cs_capabilities *out);
cs_status cs_signing_key_algorithm(const cs_signing_key *key, uint32_t *out);
cs_status cs_signing_key_reference(const cs_signing_key *key, cs_buffer *out);
cs_status cs_signing_public_key(const cs_signing_key *key, cs_buffer *out);
cs_status cs_sign(const cs_signing_key *key, const uint8_t *data,
                  size_t size, cs_buffer *out);
cs_status cs_verify(uint32_t algorithm, const uint8_t *public_key,
                     size_t public_key_size, const uint8_t *data, size_t size,
                     const uint8_t *signature, size_t signature_size);
cs_status cs_signing_key_delete(const cs_signing_key *key);
cs_status cs_signing_key_delete_reference(const uint8_t *reference, size_t size);
cs_status cs_signing_public_key_validate(uint32_t algorithm,
                                       const uint8_t *public_key, size_t size);
void cs_signing_key_close(cs_signing_key *key);
```

`cs_signing_probe` reports availability without UI. The policy-specific signing
and FIDO2 probes use the same requirement checks as `cs_probe_for_policy`.
They return an unavailable `SECURITY_POLICY` report when the selected mechanism
cannot establish the requirements.

`cs_signing_key_delete_reference` validates the signing purpose and recorded
backend, then deletes without opening a handle where supported.
`cs_signing_public_key_validate` imports and checks the public key against its
algorithm without authentication UI; it validates structure, not owner identity.

Creation can prompt and
returns a new independent credential. Open never creates a replacement.
`cs_signing_key_capabilities` returns its assessed report;
`cs_signing_key_algorithm` returns the fixed signature algorithm. Reference and
public-key access do not sign data. `cs_sign` hashes the exact message with
SHA-256 and uses the selected native credential policy.

`cs_verify` runs offline and returns `CS_OK` for a match or
`CS_INVALID_SIGNATURE` for a mismatch. Invalid public-key data can return
`CS_INVALID_ARGUMENT`; unsupported algorithms return `CS_UNSUPPORTED`.
Verification does not prove that the public key belongs to a trusted person.

Signing accepts up to `CS_MAX_PAYLOAD` bytes. Public keys are bounded by
`CS_MAX_PUBLIC_KEY` (4096) and signatures by `CS_MAX_SIGNATURE` (1024). RSA
signatures are raw PKCS#1-v1.5/SHA-256 bytes; ECDSA P-256 signatures are DER.
Both algorithms use DER SubjectPublicKeyInfo public keys.
`CS_SIGNING_NONE` is the zero value written to an algorithm output on failure;
it is not a supported verification algorithm.

Close releases a signing handle without deleting its credential. Delete removes
the Windows credential; Secure Enclave deletion returns `CS_UNSUPPORTED`.
Serialize each raw handle's calls and close, as with encryption handles.

## ABI compatibility

Use bindings generated from headers with the same `CS_ABI_VERSION` as the
native library. The supplied loaders reject an ABI mismatch. The build
generates and checks the JNA mappings. See
[Stored format compatibility](../security.md#stored-format-compatibility)
for SDK upgrades that use existing records.
