# Protect application data

Encrypt a small application record and decrypt it with the original credential.
This entry guide uses Windows Hello or Secure Enclave. For interactive storage
on Linux, follow [Choose a key provider](guides/providers.md). For an unlock
without an authentication prompt, see
[Unlock a device-bound vault at startup](guides/choose-policy.md#unlock-a-device-bound-vault-at-startup).

## Before you begin

Complete [Setup](getting-started.md). Use a desktop session with Windows Hello
or enrolled Touch ID and check that the built-in probe reports `CANDIDATE`.
Creating a key, encrypting, or decrypting can open native authentication UI.
Use disposable data for the first run.

## Run a round trip

Each example encrypts bytes, closes its handle, reopens the original reference,
and checks the recovered value. C uses the low-level ABI; C++, Python, Java,
and Kotlin use the owning APIs:

::: code-group

<<< @/../examples/docs/c/roundtrip.c{c} [C]

<<< @/../examples/docs/cpp/roundtrip.cpp{cpp} [C++]

<<< @/../examples/docs/python/roundtrip.py{python} [Python]

<<< @/../examples/docs/java/ProtectData.java{java} [Java]

<<< @/../examples/docs/kotlin/Roundtrip.kt{kotlin} [Kotlin]

:::

The expected output is `Round trip OK`. The reference identifies the original
credential; it isn't a replacement for that credential. Associated data must
match byte for byte when decrypting.

This example keeps its reference and ciphertext in memory. To retain data across
application restarts, continue with
[Save and reopen application secrets](guides/key-lifecycle.md).
Review the [security boundaries](security.md#protection-and-responsibilities)
before choosing a required policy.
