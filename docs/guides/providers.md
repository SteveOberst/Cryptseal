# Choose a key provider

Let your application's users choose between system authentication and a
discovered authenticator. The owning APIs use `KeyProvider` with the same
`probe`, `create`, and `open` methods for storage and signing. This guide
extends the persistent vault example; it doesn't change your security policy.

## Before you begin

Complete [Setup](../getting-started.md) and
[Save and reopen secrets](key-lifecycle.md). Omitting the provider selects the
system provider. For interactive storage it uses Windows Hello or macOS Secure
Enclave (preview). On Linux, select an external FIDO2 authenticator for
interactive storage. On supported Linux devices, the system provider can also
use [silent TPM storage](../capabilities.md#silent-storage).

For a FIDO2 authenticator, build with libfido2 enabled. The authenticator needs
`hmac-secret` and either a configured PIN or enrolled built-in user verification
(UV). On Linux, your account also needs permission to access its HID device.
FIDO2 isn't inherently limited to external devices, but Cryptseal's libfido2
adapter discovers attached authenticators; it doesn't turn Windows Hello into
a FIDO2 storage provider.

## Discover and assess providers

1. Run the vault example with `providers` to list selections and storage reports.
2. Select a provider explicitly in your UI.
3. Call `SecureKey.probe(policy, provider)` or `SigningKey.probe(policy, provider)`
   for that selection and your intended policy.
4. If `can_create()` / `canCreate()` is true, offer enrollment with the same
   provider and policy.

Discovery doesn't request authentication. The list includes the logical system
provider even if it is unsupported. Probe results describe a provider, operation,
and policy together: a provider can support storage without supporting signing.
FIDO2 general-purpose signing returns `UNSUPPORTED`.

Providers are opaque selections. `display_name()` / `displayName()` returns a UI
label; a label or list index isn't a persistent identity. The sample's index is
only a selection for that invocation. Show the choices again after discovery
changes, and don't silently select another authenticator. A credential reference
identifies the key; opening or using it with an unsuitable selection fails.

The examples use the same factories after selection. The C tab uses the low-level
ABI, where the application supplies the selected transport path explicitly:

::: code-group

<<< @/../examples/docs/c/vault.c#fido{c} [C]

<<< @/../examples/docs/cpp/vault.cpp#provider{cpp} [C++]

<<< @/../examples/docs/python/vault.py#provider{python} [Python]

<<< @/../examples/docs/java/Vault.java#provider{java} [Java]

<<< @/../examples/docs/kotlin/Vault.kt#provider{kotlin} [Kotlin]

:::

## Supply verification input

`Authentication.automatic()` leaves verification to the selected provider. System
providers open their native UI as needed. Authenticator providers use enrolled
built-in verification where available; automatic mode doesn't collect or retry
a PIN. The provider can return `PIN_REQUIRED` instead.

If the selected provider's `accepts_pin_input()` / `acceptsPinInput()` is true,
your application can collect an authenticator PIN through its own UI and pass
`Authentication.pin(pinBytes)`. This metadata describes accepted input; it doesn't
prove that a PIN is configured or required. The PIN must contain 1–63 UTF-8 bytes
without NUL. Supply the authentication value to creation and each data operation
that needs it. `open` doesn't take verification input; the next protected
operation performs authentication.

System providers reject application-supplied PINs with `INVALID_ARGUMENT`, before
creation. Never ask for a Windows Hello PIN in your application: Windows owns
that UI and decides which verification method applies. Authentication values
aren't sessions, and keys and references don't retain PIN input. Your application
still owns the lifetime of the authentication value and its input buffers.

## Verify a persistent round trip

1. In an empty sample directory, run `providers` and choose a storage candidate.
2. Run `provider-init PROVIDER_INDEX` with the C++, Python, Java, or Kotlin vault.
   If your authenticator needs a PIN, append `--pin` to request a terminal prompt.
3. Complete the selected provider's verification steps.
4. Exit the process, list providers again, and run
   `provider-read PROVIDER_INDEX` in the same directory. Append `--pin` if needed.

Replace `PROVIDER_INDEX` with the explicitly chosen index from that invocation's
list. No PIN appears in command-line arguments or sample files. Use a UTF-8
terminal for authenticator PIN input. Expect `Recovered setting OK`.

For the C vault, use `fido-init DEVICE_PATH` and `fido-read DEVICE_PATH` for an
attached authenticator, or `init` and `read` for the system provider. Replace
`DEVICE_PATH` with the exact path printed by the C probe and quote shell
characters. That low-level example prompts for the authenticator PIN; an empty
input selects built-in UV.

The owning API and C ABI use the same reference and ciphertext formats. A provider
selection isn't stored in the sample files; rediscover and explicitly select
the intended provider when reopening.

## Handle authentication failures

Keep the reference and ciphertext if an authenticator disappears or verification
is cancelled. For `PIN_REQUIRED`, offer PIN input only when the provider accepts
it. For `PIN_INVALID`, show the failure and let the person decide whether to
retry; don't loop PIN attempts. `PIN_BLOCKED` requires the authenticator's recovery
procedure. An unsupported operation never falls back to another provider.

Losing or resetting a credential can make data inaccessible. Another token
doesn't recover its credential. Cryptseal doesn't expose deletion of FIDO2
credentials. See [Handle errors](../errors.md),
[Manage key lifecycles](key-lifecycle.md), and [Security model](../security.md).
