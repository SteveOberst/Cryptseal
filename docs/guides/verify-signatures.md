# Verify signatures

Verify signatures using the expected public key and algorithm. The verifier
needs neither the original device nor an authentication dialog. Public keys
are DER SubjectPublicKeyInfo bytes; signatures use the format of the selected
[signing algorithm](../features/signing.md#platform-support).

## Trust the expected key

A valid signature proves consistency with the supplied public key. It does not
establish who owns that key or how it was protected. Pin the expected key or
obtain it through a trusted channel. Do not accept a replacement key from the
same untrusted message you are trying to verify.

Use a protocol-defined challenge or sequence number when replay matters.
Include the operation, application, and record identity in the bytes you sign.
A signature alone does not provide freshness or authorization for another task.

## Verify the message

Use the expected algorithm, trusted public key, original message, and received
signature. These excerpts are the `verify` branch of the complete signing
programs in `examples/docs`. The file helpers don't contact a credential:

::: code-group

<<< @/../examples/docs/c/signing.c#verify{c} [C]

<<< @/../examples/docs/cpp/signing.cpp#verify{cpp} [C++]

<<< @/../examples/docs/python/signing.py#verify{python} [Python]

<<< @/../examples/docs/java/Signing.java#verify{java} [Java]

<<< @/../examples/docs/kotlin/Signing.kt#verify{kotlin} [Kotlin]

:::

Run the program's `verify` command in a directory containing `public.der`,
`algorithm.txt`, `message.bin`, and `signature.bin`. Expect `Signature valid`.
No signing reference or authentication prompt is needed. The algorithm file is
sample metadata; an application must authenticate the key and algorithm together.

C returns `CS_INVALID_SIGNATURE` for a rejected signature. The owning APIs return
`false` for that status and raise an exception for other failures. Malformed keys,
unsupported algorithms, and input limits remain errors.

Verify that changing a message or signature byte fails. To create the sample
files, follow [Persist a signing credential](sign-data.md).
