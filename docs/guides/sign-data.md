# Persist a signing credential

Create a signing-only credential, reopen it in another process, and sign a
message for offline verification. Signing leaves the message readable.
It doesn't use your data-protection credential.

## Before you begin

Complete [Setup](../getting-started.md) and build the
[example programs](../development.md#run-the-documentation-examples).
Use an empty sample directory and disposable credentials. Windows Hello and
Secure Enclave implement signing. Linux's built-in backend and external FIDO2
tokens don't expose general-purpose signing through this API.

Check `cs_signing_probe_for_policy`, C++ `SigningKey::probe(policy)`, or
Python/JVM `SigningKey.probe(policy)` independently of the storage probe.
`CANDIDATE` permits an attempt; it doesn't guarantee enrollment succeeds.

## Create and save the credential

1. Run the signing program's `init` command in the empty directory.
2. Complete native verification when requested.
3. Retain `signing.ref`, `public.der`, and `algorithm.txt`.

The program saves the local reference, DER SubjectPublicKeyInfo public key,
and signature algorithm:

::: code-group

<<< @/../examples/docs/c/signing.c#enroll{c} [C]

<<< @/../examples/docs/cpp/signing.cpp#enroll{cpp} [C++]

<<< @/../examples/docs/python/signing.py#enroll{python} [Python]

<<< @/../examples/docs/java/Signing.java#enroll{java} [Java]

<<< @/../examples/docs/kotlin/Signing.kt#enroll{kotlin} [Kotlin]

:::

Expect `Signing credential saved`. Repeating `init` refuses to overwrite the
files. Apply the same persistence-failure handling as
[Save and reopen application secrets](key-lifecycle.md).

## Reopen and sign

Exit the enrollment process, then run `sign` from the same directory. The
program opens the saved reference and signs the exact application message:

::: code-group

<<< @/../examples/docs/c/signing.c#sign{c} [C]

<<< @/../examples/docs/cpp/signing.cpp#sign{cpp} [C++]

<<< @/../examples/docs/python/signing.py#sign{python} [Python]

<<< @/../examples/docs/java/Signing.java#sign{java} [Java]

<<< @/../examples/docs/kotlin/Signing.kt#sign{kotlin} [Kotlin]

:::

Expect `Message signed`, with `message.bin` and `signature.bin` saved separately.
Cancellation or an unavailable credential must leave the saved reference intact.
The sample refuses to overwrite an existing message or signature; use an atomic
record transaction when you store production signed records.

Include purpose, record identity, and a protocol-controlled challenge or sequence
number in your message format. A signature doesn't prevent replay on its own.

## Verify independently

Copy only the public key, algorithm, message, and signature into a separate
directory. Run `verify` there, without `signing.ref`. Expect `Signature valid`.
Changing a message or signature byte must fail. See
[Verify signatures](verify-signatures.md) for the trust requirements and code.

Signing follows the selected provider's authentication policy. The macOS
Secure Enclave implementation is a preview feature. See the
[security model](../security.md#public-signatures) for signature guarantees.
