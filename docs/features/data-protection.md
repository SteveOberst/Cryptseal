# Data protection

Use `SecureKey` to protect binary records with AES-256-GCM and a platform or
external-authenticator key operation. Keep the opaque key reference and the
ciphertext; neither replaces the original credential or device.

Start with [Protect application data](../usage.md). For application integration,
choose a guide:

- [Save and reopen secrets](../guides/key-lifecycle.md): enroll once, save the reference,
  reopen it, and handle credential loss.
- [Associated data](../guides/associated-data.md): bind a record to its context
  and reject modified or misplaced ciphertext.
- [Choose a key provider](../guides/providers.md): select system authentication
  or a discovered authenticator through the same key API.
- [Manage native prompts](../guides/native-prompts.md): run interactive calls on
  a worker and handle cancellation.

For exact parameters and ownership, see the [Python](../reference/python.md),
[JVM](../reference/jvm.md), or [C++](../reference/cpp.md) reference. C
applications and binding authors can use the [C ABI](../reference/c.md).

See [Choose a security policy](../guides/choose-policy.md) for capability-driven
enrollment and unlock behavior. On Windows, requiring `HARDWARE_BACKED` or
`DEVICE_BOUND` selects the Windows Hello plus TPM path. A policy probe can
report `CANDIDATE` before the created key has been assessed.
