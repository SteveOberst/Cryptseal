# Save and reopen application secrets

Use this guide to persist a configuration secret and decrypt it after restarting
your application. You save the credential reference before committing the
encrypted record. For the shorter in-memory example, see
[Protect application data](../usage.md).

## Before you begin

Complete [Setup](../getting-started.md) and build the
[example programs](../development.md#run-the-documentation-examples).
Use a separate empty directory for disposable files. The complete `vault`
programs are in `examples/docs`, with file helpers beside each language's source.
The excerpts use those helpers to read bounded files and create files exclusively.

These programs are single-writer examples with a 1 MiB sample-file limit. They
close files before continuing; they don't implement a crash-safe database
transaction or directory synchronization. Use your application's durable storage
transaction before reporting that production enrollment is committed.

## Enroll and save a record

1. Run the program's `init` command in the empty directory.
2. Confirm any native authentication prompts.
3. Check that `key.ref` and `record.cse` exist. Keep both files.

The program creates an independent credential with the `PERSISTENT_KEYS`
requirement, saves its reference, and then encrypts a record with stable
associated data:

::: code-group

<<< @/../examples/docs/c/vault.c#enroll{c} [C]

<<< @/../examples/docs/cpp/vault.cpp#enroll{cpp} [C++]

<<< @/../examples/docs/python/vault.py#enroll{python} [Python]

<<< @/../examples/docs/java/Vault.java#enroll{java} [Java]

<<< @/../examples/docs/kotlin/Vault.kt#enroll{kotlin} [Kotlin]

:::

Expect `Saved; run read in a separate process`. A repeated `init` fails instead
of overwriting either file. Exclusive creation also rejects a competing write
after the initial existence check.

If the reference write fails, don't commit ciphertext. A newly created credential
can remain unused; retain its exported reference while handling the error, or
delete the credential where supported. Enrollment isn't universally rollbackable.
If encryption is cancelled after `key.ref` is saved, keep that reference and offer
an explicit retry using it. Don't silently create another credential.

## Restart and decrypt

1. Exit the first process.
2. Run the same program's `read` command in the same directory.
3. Confirm native authentication when requested.

The program opens the exact saved reference with the same requirement. It checks
the ciphertext and associated data before using plaintext:

::: code-group

<<< @/../examples/docs/c/vault.c#reopen{c} [C]

<<< @/../examples/docs/cpp/vault.cpp#reopen{cpp} [C++]

<<< @/../examples/docs/python/vault.py#reopen{python} [Python]

<<< @/../examples/docs/java/Vault.java#reopen{java} [Java]

<<< @/../examples/docs/kotlin/Vault.kt#reopen{kotlin} [Kotlin]

:::

Expect `Recovered setting OK`. Opening a reference never creates a replacement
credential or upgrades its recorded backend. A stricter policy can reject a
legacy Windows Hello reference; retain it and handle that failure explicitly.
A capability report on an open handle is a snapshot; reopen to obtain another
key-specific assessment.

Before upgrading the SDK, use the target version to open a copy of the saved
reference and decrypt an existing record with its original policy and associated
data. Keep the original record and a working SDK build until you verify the
upgrade. See [Stored format compatibility](../security.md#stored-format-compatibility).

## Handle failure without losing state

Keep the reference and ciphertext when an operation is cancelled or temporarily
unavailable. If a record write fails, don't replace a previously committed record
with the partial file. Use a storage transaction or a temporary file followed by
your platform's durable commit procedure in a production application.

If the credential is missing or invalidated, follow your application's recovery
policy. Creating another key doesn't recover the old record. A backup of the two
files doesn't replace a TPM, Secure Enclave credential, or FIDO2 token.

Closing a handle releases local resources. It doesn't delete the credential.
Windows supports explicit deletion; the Secure Enclave and external FIDO2
backends don't expose deletion. See [Handle errors](../errors.md) and
[Credential loss and deletion](../security.md#credential-loss-and-deletion).
If Windows TPM deletion removes only one of its Hello and TPM credentials,
retain the original reference and retry deletion by reference. The C API is
[`cs_key_delete_reference`](../reference/c.md#check-delete-and-release); see
the C++, Python, and JVM references for their corresponding
`delete_reference` / `deleteReference` methods. Deletion by reference checks
credential identities and treats already-absent halves as complete.

## Verify the persistence flow

Confirm that a second process can decrypt. Then copy the sample directory and
change one ciphertext byte: `read` must fail. Removing `key.ref` must also fail
without creating another file. These checks exercise persistence and refusal;
the automated fixture doesn't establish hardware protection.

For record identifiers and format versions, see
[Bind records to their context](associated-data.md).
