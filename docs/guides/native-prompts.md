# Manage native prompts

Run interactive key operations on a worker thread. Keep your application able
to receive a cancel or shutdown action while the system owns the prompt.
To unlock without user interaction, use the
[silent storage policy](../capabilities.md#silent-storage).

1. Probe the storage or signing policy before offering the action. Inspect
   `supportsForegroundHint()` and `supportsPromptCancellation()` on the JVM
   report to determine which prompt controls the mechanism accepts. C++ and
   Python expose `supports_foreground_hint()` and `supports_prompt_cancellation()`.
2. Create one `OperationOptions` for the worker call. In a Windows desktop app,
   pass the HWND of the application's own window if available. Keep the
   options reachable from your cancel action. Use a new options object for each
   retry or subsequent call.
3. If the person cancels or the application closes, call `cancel()` and wait
   for the worker to return before discarding the operation. Keep the reference
   and ciphertext on `CANCELLED` or `TIMED_OUT`.

Windows Hello accepts a request to cancel pending authentication. Windows
controls when the dialog closes. A deadline requests cancellation when the
native call reaches it. An operation already in a provider can finish after
the deadline. The JVM key's `close()` rejects new work and releases its native
handle after the active call exits. Cancel the options to interrupt the call.

Windows can attempt to activate the HWND before asking Hello to open the
prompt. Hello decides where to place its dialog, including in fullscreen.
When using GLFW, test that the dialog is reachable in both display modes.

## Storage authentication requests

Windows Hello controls whether each request presents a visible prompt and
whether it uses a PIN, face, or fingerprint. Count requests when planning the
setup flow and let users know it can require multiple confirmations.

| Storage mechanism | Create and first protect | Each unprotect |
| --- | --- | --- |
| Windows Hello | One enrollment request and two signing requests, including the enrollment check. | One signing request. |
| Windows Hello plus TPM | One enrollment request and three signing requests. Two signing requests verify the enrollment round trip. | One signing request. |
| macOS Secure Enclave (preview) | Key creation uses the native provider. Protection uses its public key. | One key agreement under the native verification policy. |
| Silent storage | No authentication UI. | No authentication UI. |

See [Native verification policy](../security.md#native-verification-policy)
and the [JVM operation options](../reference/jvm.md#configure-one-operation).
