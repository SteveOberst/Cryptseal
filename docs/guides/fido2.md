# Use an external authenticator

Protect application records with an attached FIDO2 authenticator on Windows,
macOS, or Linux. This guide uses the library APIs and the persistent `vault`
example. Linux has no built-in desktop authentication backend in Cryptseal;
external FIDO2 is an explicit device choice on every platform.

## Before you begin

Build with external FIDO2 enabled and complete [Setup](../getting-started.md).
Use a token that supports `hmac-secret` and either a configured PIN or enrolled
built-in user verification (UV). libfido2's OS support doesn't establish those
token properties. On Linux, your account also needs permission to access the
authenticator's HID device.

Physical-token enrollment and round trips need hardware validation. The
automated examples compile the FIDO2 calls but use a software fixture for storage
tests; they don't establish token compatibility.

## Discover and choose a device

1. Run the probe example from [Setup](../getting-started.md#check-compatibility).
2. Select a path and probe that device with your intended policy. Use
   `SecureKey.probe_fido` / `probeFido`, or C `cs_fido_probe_for_policy`.
3. If the returned preflight is a candidate, attempt creation with that policy.

Discovery doesn't prompt for authentication. A device can disappear or return an
unavailable report. Don't identify a credential solely by its position in the
discovery list, and don't silently select another token.

The vault examples rediscover the explicitly selected path and use the owning
key factories (the C tab uses opaque ABI handles):

::: code-group

<<< @/../examples/docs/c/vault.c#fido{c} [C]

<<< @/../examples/docs/cpp/vault.cpp#fido{cpp} [C++]

<<< @/../examples/docs/python/vault.py#fido{python} [Python]

<<< @/../examples/docs/java/Vault.java#fido{java} [Java]

<<< @/../examples/docs/kotlin/Vault.kt#fido{kotlin} [Kotlin]

:::

## Enroll, restart, and decrypt

1. In an empty sample directory, run `fido-init DEVICE_PATH` instead of `init`.
2. Enter the authenticator's PIN in the terminal prompt, or leave it empty only
   when built-in UV is enrolled. Complete the token's verification/touch steps.
3. Exit the process, rediscover the device, and run `fido-read DEVICE_PATH` in the
   same directory.

Replace `DEVICE_PATH` with the exact discovered path. Quote it if it contains
spaces or shell characters. Use a UTF-8 terminal for PIN input. No PIN is passed
as a command-line argument or stored in the sample files.

Choose `FidoAuthentication.with_pin` / `withPin` with 1–63 UTF-8 bytes without
NUL, or `built_in_uv` / `builtInUv` for enrolled built-in verification. The C
ABI represents this choice with PIN bytes or an empty PIN. In a GUI, collect
the token PIN through your own UI and pass the authentication value to creation
and each protect/unprotect operation. Windows Hello and Secure Enclave use
system UI and reject nonempty external-authenticator PINs.

The vault's persistence and AAD flow is the same as
[Save and reopen application secrets](key-lifecycle.md). Expect
`Recovered setting OK`. Re-discovery matters because device paths can change.
Opening validates reference structure and device capabilities; the next data
operation checks whether that token can use the credential.

## Handle token failures

Keep the reference and ciphertext if the token is detached or verification is
cancelled. For `PIN_REQUIRED`, ask for the configured authenticator PIN. For
`PIN_INVALID`, show the failure and let the person decide whether to retry;
don't loop PIN attempts. `PIN_BLOCKED` requires the token's recovery procedure.

Losing or resetting the token can make existing data inaccessible. Another token
doesn't recover its credential. Cryptseal doesn't expose deletion or
general-purpose `SigningKey` signing for FIDO2 credentials.
See [Handle errors](../errors.md) and [Security model](../security.md).
