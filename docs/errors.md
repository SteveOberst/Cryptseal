# Handle errors

Use the shared status codes to choose an application response to failed
discovery, enrollment, or data operations. Python raises `CryptsealError`, the
JVM throws `CryptsealException`, C++ throws `NativeError`, and C returns a
`cs_status`. A failed decrypt does not return plaintext.

## Status reference

C constants use `CS_` plus each name in this table. Python `Status` and JVM
`Status` use the names directly:

| Code | Name | Meaning and response |
| --- | --- | --- |
| 0 | `OK` | The call succeeded. For probes, inspect the report's availability and reason. |
| 1 | `UNSUPPORTED` | The operation or mechanism is absent. Offer a supported mechanism only through an explicit application choice. |
| 2 | `UNAVAILABLE` | The device or environment cannot provide the operation. Keep saved data and offer a retry after resolving availability. |
| 4 | `INVALID_ARGUMENT` | A pointer, property mask, label, PIN, or other argument violates its contract. Correct the call. |
| 5 | `INVALID_REFERENCE` | The saved reference is malformed or has an unsupported version. Preserve the original and investigate storage or version mismatch. |
| 6 | `INVALID_CIPHERTEXT` | The envelope or its authentication is invalid, including wrong associated data. Do not consume a plaintext result. |
| 7 | `WRONG_KEY` | The ciphertext/reference belongs to another key or backend. Load the original matching reference. |
| 8 | `CANCELLED` | Authentication was cancelled, denied, or timed out as mapped by the provider. Keep state and return control to the person. |
| 9 | `AUTH_FAILED` | Verification failed or the platform refused authentication. Keep the data and explain the failure. |
| 10 | `KEY_NOT_FOUND` | The selected credential could not be found. Do not silently enroll a replacement. |
| 11 | `KEY_INACCESSIBLE` | The key cannot be used or has been invalidated. Investigate account, device, and biometric changes. |
| 12 | `SECURITY_POLICY` | A required property or cryptographic policy could not be established. Do not drop requirements automatically. |
| 13 | `LIMIT_EXCEEDED` | An input exceeds a documented byte limit. Check sizes before retrying. |
| 14 | `PLATFORM_ERROR` | A native operation failed outside a more specific mapping. Inspect native diagnostics. |
| 15 | `OUT_OF_MEMORY` | A native allocation failed. Stop the operation and release application resources. |
| 16 | `INCONCLUSIVE` | A gate diagnostic did not establish its result. Do not treat this as successful enforcement evidence. |
| 17 | `PRF_UNAVAILABLE` | The required pseudorandom-function output was not enabled or returned. Inspect the selected mechanism. |
| 20 | `DEVICE_REQUIRED` | The reference needs an explicitly selected authenticator. Pass a discovered `KeyProvider` to `open`; C uses `cs_fido_open`. |
| 21 | `PIN_REQUIRED` | The authenticator needs an enrolled PIN or a supplied PIN for this call. |
| 22 | `PIN_INVALID` | The authenticator rejected the supplied PIN. Ask for correction; do not retry guesses automatically. |
| 23 | `PIN_BLOCKED` | The authenticator reports a blocked PIN. Use its recovery process. |
| 24 | `INVALID_SIGNATURE` | The signature does not match the message and public key. Reject the signed data. |
| 25 | `TPM_MISSING` | The operation needs a TPM 2.0 device. Check device availability. |
| 26 | `TPM_PROVIDER_UNAVAILABLE` | The native TPM provider could not be opened or queried. Keep the saved record and inspect the system error. |
| 27 | `HELLO_NOT_CONFIGURED` | Windows reports that Hello credentials are unavailable for this user. Check the Windows Hello setup and policy. |
| 28 | `SECURE_ENCLAVE_MISSING` | The Secure Enclave is unavailable to the process. |
| 29 | `BIOMETRY_NOT_ENROLLED` | The provider requires biometric enrollment. |
| 30 | `ENTITLEMENT_MISSING` | The host process lacks a required entitlement. |
| 31 | `AUTHENTICATOR_LOCKED` | The provider reports a locked authenticator. Keep the saved record and follow the platform recovery flow. |
| 32 | `INTERACTION_REQUIRED` | The provider requires UI for an operation that disallows it. Preserve the saved record. |
| 33 | `TIMED_OUT` | The Cryptseal operation deadline passed. Preserve the saved record and offer a retry. |
| 34 | `LIBRARY_NOT_LOADED` | The JVM SDK couldn't load the native library. Inspect the load status and retain the saved record. |

The OS can conflate cancellation, denial, timeouts, and credential availability.
Treat the status as the library's mapping of that result, not a reconstruction
of what the person did in the UI.

After `CANCELLED` or `TIMED_OUT`, the Windows Security dialog can stay open.
If it remains visible, have the person select **Cancel** before retrying. See
[Manage native prompts](guides/native-prompts.md).

`INVALID_SIGNATURE` (24) means a signature does not match. Python, JVM, and C++
offline-verification helpers return `false` for this status; other failures
remain exceptions.

## Capture diagnostics

Capture the library status and native detail together. In Python, read
`error.status` and `error.native_detail`. On the JVM, read `error.status()`,
`error.code()`, and `error.nativeDetail()`. In C, retain the returned status and
call `cs_last_native_detail()` on the same thread immediately after failure.
`cs_status_message(status)` provides a static description.

In C++, retain the caught `NativeError` and read its `status()` and
`native_detail()`. The exception captures diagnostics before cleanup, so you
don't need a separate ABI call to read them.

Native detail is optional and can be zero. Codes from Windows, macOS, and
libfido2 have different namespaces; do not compare a native code across
mechanisms. Python retains unrecognized status integers in an exception. Java
returns `Status.UNKNOWN` while preserving the original `code()`.

Language validation and loading failures are separate. See the
[Python exception contracts](reference/python.md#exceptions) and
[JVM exception contracts](reference/jvm.md#exceptions-and-transport-internals)
and [C++ exception contracts](reference/cpp.md#ownership-and-errors) before
treating every exception as a native authentication failure.

## Retain the original key state

Cancellation, an unplugged authenticator, or a temporarily locked session is not
an enrollment request. Keep the original reference and ciphertext for retries.
Opening a key does not create a replacement, and a replacement cannot decrypt
records protected by the original.

For an unrecoverable credential, use an explicit application recovery or data
reset flow. See [Credential loss and deletion](security.md#credential-loss-and-deletion).

Every status-returning C operation replaces the thread-local native detail,
including argument-validation failures. A successful operation clears it. Probe
reports can contain their own diagnostic while the probe call itself succeeds.
Read `cs_last_native_detail()` on the same thread immediately after a failed
operation. Status-text/version/detail queries and buffer/handle cleanup preserve
it. Binding exceptions capture the detail before cleanup or another operation.
