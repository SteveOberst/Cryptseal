# Java and Kotlin API

Use the generated Java 21 API from Java or Kotlin. Public types are in
`io.github.steveoberst.cryptseal`. The owning C++ API defines this model;
JNI and the optional JNA module provide interchangeable transports.
See [Setup](../getting-started.md#add-the-jvm-dependency) for Gradle dependencies
downloaded directly from GitHub Releases.

## Entry points

`SecureKey` owns storage credentials; `SigningKey` owns signing credentials.
Both expose these static factories:

```text
probe() -> Preflight
probe(KeyPolicy policy) -> Preflight
probe(KeyPolicy policy, KeyProvider provider) -> Preflight
create() -> owning key
create(String label) -> owning key
create(KeyPolicy policy) -> owning key
create(String label, KeyPolicy policy) -> owning key
create(String label, KeyPolicy policy, KeyProvider provider) -> owning key
create(String label, KeyPolicy policy, KeyProvider provider,
       Authentication authentication) -> owning key
open(byte[] reference) -> owning key
open(byte[] reference, KeyPolicy policy) -> owning key
open(byte[] reference, KeyPolicy policy, KeyProvider provider) -> owning key
deleteReference(byte[] reference) -> void
```

Create enrolls an independent credential and can request authentication. Open
uses the exact saved reference; it never creates a replacement or upgrades a
backend. Both enforce the policy. Encryption and signing references aren't
interchangeable. `Cryptseal.binding()` reports the selected `"jna"` or `"jni"`
transport for this class loader.

## Policy and report types

`KeyPolicy(Set<Capability> required)` copies requirements into an immutable
set. `KeyPolicy.DEFAULT` has no additional requirements; `required()` returns
the set. `Capability` is an enum.

`Preflight(KeyPolicy policy, Capabilities capabilities)` is an immutable
assessment. `canCreate()` means enrollment can be attempted; it can still
fail. `requiresKeyAssessment()` identifies requirements creation must establish
on the actual key. Probe doesn't request authentication UI. Pass the same
policy to create or open.

`Capabilities` has immutable `backend()`, `availability()`, `reason()`,
`enforced()`, `reported()`, `unavailable()`, and `nativeDetail()` accessors.
Its constructor takes those fields in that order and copies the three sets.
`satisfies(KeyPolicy)` checks candidate availability and all requirements in
`enforced()`. `unknown()` returns known properties outside all three sets.
Reports don't change native policy or refresh after authentication.
See [Platform capabilities](../capabilities.md).

`Capabilities.Backend` and `Capabilities.Availability` contain the shared
values. On Windows, `SILENT_OPERATIONS` selects `WINDOWS_TPM` for enrollment.
When a policy omits that bit, `HARDWARE_BACKED` or `DEVICE_BOUND` selects
`WINDOWS_HELLO_TPM`. `Status.code()` returns the numeric status.
`Status.UNKNOWN` represents an unrecognized native code.

## Key lifecycle

Both key classes implement `AutoCloseable` and expose these methods:

| Method | Behavior |
| --- | --- |
| `Capabilities capabilities()` | Returns the assessed key report. |
| `byte[] reference()` | Returns an owned reference copy for reopening. |
| `boolean isOpen()` | Reports whether the local handle is open. |
| `void close()` | Releases the local handle. Repeated calls are harmless. |
| `void delete()` | Deletes the credential where supported and closes on success. Failure leaves the handle open. |

Use Java try-with-resources or Kotlin `use`. Closing doesn't delete the
credential; deletion can make data unrecoverable. Windows supports deletion;
Secure Enclave and external FIDO2 return `UNSUPPORTED`.

Deletion by reference doesn't require opening a handle. Windows Hello TPM
checks both identities before deleting either half, treats absent halves as
complete, and permits retry after partial failure. Preserve the reference on
failure. See [Manage key lifecycles](../guides/key-lifecycle.md).

## Protect and unprotect data

`SecureKey` adds these methods:

```text
byte[] protect(byte[] data)
byte[] protect(byte[] data, byte[] aad)
byte[] protect(byte[] data, byte[] aad, Authentication authentication)
byte[] unprotect(byte[] ciphertext)
byte[] unprotect(byte[] ciphertext, byte[] aad)
byte[] unprotect(byte[] ciphertext, byte[] aad,
                 Authentication authentication)
void checkGate()
```

Empty data and associated data are valid. `unprotect` checks the original key,
associated data, and authentication tag before returning plaintext. Overloads
without `aad` use an empty array; those without authentication use
`Authentication.automatic()`. `checkGate` is a diagnostic that can prompt
and doesn't update capabilities. FIDO2 returns `UNSUPPORTED` for this diagnostic.
See [Protect application data](../usage.md).

## Provider selection and authentication

Overloads without a provider use `KeyProvider.system()`.
`KeyProvider.discover()` returns an immutable `List<KeyProvider>` containing
that selection and discovered authenticators. Discovery doesn't request
authentication UI; the system selection can be unsupported.

`displayName()` returns a UI label. `acceptsPinInput()` returns whether the
adapter accepts application-supplied PIN input; it doesn't report whether a
PIN is configured or required. Labels and list positions aren't persistent
identities. Provider values hold neither credentials nor authentication sessions.
Probe each provider for the intended operation and policy. Unsupported operations
fail without switching providers; FIDO2 doesn't expose general-purpose signing.

`Authentication.automatic()` leaves verification to the provider without
retrying with a PIN. `Authentication.pin(byte[])` copies 1–63 UTF-8 bytes
without NUL. Supply the value to creation and each operation that needs it.
Keys and references don't retain the input. System providers reject supplied
PINs with `INVALID_ARGUMENT`; Windows Hello and Touch ID use system UI.
See [Choose a key provider](../guides/providers.md).

## Configure one operation

`OperationOptions.create(String reason, int timeoutMs, long parentWindow)`
creates single-use options for a built-in provider. Overloads omit trailing
arguments and default to an empty reason, no deadline, and no foreground hint.
Pass the object after `Authentication` to `SecureKey.create`, `protect`,
`unprotect`, `SigningKey.create`, or `sign`. Invoke `cancel()` from another
thread to request cancellation. A report's `supportsOperationCancellation()`
indicates that the provider accepts cancellation while an operation is pending.
The system controls when its dialog closes.
See [Manage native prompts](../guides/native-prompts.md).

## Sign and verify data

`SigningKey` adds `SigningAlgorithm algorithm()`,
`SigningPublicKey publicKey()`, `byte[] sign(byte[] data)`, and
`byte[] sign(byte[] data, Authentication authentication)`. Signing hashes
the exact message with SHA-256 and uses the native authentication policy.
Empty messages are valid.

`SigningPublicKey.fromDer(SigningAlgorithm, byte[])` validates and copies a DER
SubjectPublicKeyInfo key. `algorithm()` returns the algorithm; `exportDer()`
returns a defensive byte copy. `verify(byte[] data, byte[] signature)` returns
false for a mismatch; operational errors throw. Values support equality and
hashing. Verification works after the private handle closes, without a
credential or authentication UI. Import validates structure, not owner identity.

`RSA_PKCS1_SHA256` uses raw RSA PKCS#1-v1.5 signatures;
`ECDSA_P256_SHA256` uses DER ECDSA. `code()` returns the native algorithm code.
See [Sign data](../guides/sign-data.md) and
[Verify signatures](../guides/verify-signatures.md).

## Exceptions and transport internals

`CryptsealException` extends `RuntimeException`. `status()` returns `Status`
or `UNKNOWN`; `code()` retains the numeric code; `nativeDetail()` retains the
OS diagnostic. Format the Java `int` as unsigned when displaying native
hexadecimal codes. See [Handle errors](../errors.md) and [limits](c.md#limits).

`Cryptseal.load()` attempts native loading and returns `false` when the platform
is unsupported or extraction, linking, or ABI validation fails. It does not
throw for these expected failures. `Cryptseal.loadStatus()` returns the cached
`LoadStatus.Loaded`, `LoadStatus.UnsupportedPlatform`, or `LoadStatus.LoadError`
result for the class loader. A load error includes its platform, message, and
cause. A failed load sets the preflight reason to `LIBRARY_NOT_LOADED`.
Unsupported targets use `UNSUPPORTED`. Operations throw `CryptsealException`
with the same status. `Cryptseal.binding()` reports the selected transport
even after a load failure.

Set `cryptseal.native.platform` to override the resource platform identifier,
`cryptseal.native.version` to override the extraction version directory, and
`cryptseal.native.dir` to choose the parent of the extraction tree. The defaults
are the detected platform, the packaged SDK version, and `java.io.tmpdir`.
Cryptseal creates an `instance-*` directory for each load under
`cryptseal/VERSION/PLATFORM` in that parent.

On Windows, JNI and JNA use the same cleanup mechanism. When Cryptseal loads
its packaged library, it attempts to remove unused instance directories for
the same platform in the same extraction tree, including under other SDK
versions. Active JVMs hold a lock on `.cryptseal-lease`. If Windows still holds
a file open, Cryptseal can retry cleanup on a later load.

If you upgraded from a release that didn't write `.cryptseal-lease`, exit the
JVMs that use those files before manually removing their unmarked `instance-*`
directories from the extraction tree.

Closed-handle operations throw `IllegalStateException`, except idempotent
`close()` and `isOpen()`. Null inputs throw `NullPointerException`; invalid
authenticator PINs throw `IllegalArgumentException`. Operations on one key are
serialized. `close()` rejects subsequent operations and defers native release
until the active call returns. Use `OperationOptions.cancel()` to request
cancellation separately. Calls are synchronous and can wait for interaction.
Application-owned arrays and authentication values aren't automatically wiped.

The `internal` and `jna.internal` packages contain transport details. The
separate `cryptseal-jna` dependency contains JNAerator-generated C mappings
and the adapter; it depends on the base SDK and the locked JNA runtime. It
doesn't duplicate or merge either dependency. JNAerator runs at build time.

## ABI compatibility

Both transports require ABI 5 and reject mismatched libraries during
initialization. See [Stored format compatibility](../security.md#stored-format-compatibility)
for SDK upgrades that use existing records.
