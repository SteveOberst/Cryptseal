# Security model

Use this page when integrating Cryptseal to decide which security properties
your application requires and who supplies them. Cryptseal combines
authenticated encryption with a protected operation from Windows Hello,
Secure Enclave, or an explicitly selected FIDO2 authenticator. The resulting
protection depends on that provider's documented contract and the policy the
backend configures. See [Capabilities and policy](capabilities.md) for the
properties each implementation can establish.

## Protection and responsibilities

These responsibilities apply with the default policy and with additional
application requirements:

| Owner | Responsibility | Boundary |
| --- | --- | --- |
| Cryptseal | Configure the native key operation, validate its results, bind ciphertext to the original reference and context, perform authenticated encryption, enforce requested requirements, and propagate cancellation or failure. | An integration or cryptographic error in Cryptseal remains a library defect. Calling a native API alone doesn't discharge these responsibilities. |
| Operating system or authenticator | Protect the platform credential and apply the configured verification policy, including verification methods, retry limits, reuse, and invalidation. | These properties follow the provider's documented behavior and configuration. Cryptseal doesn't implement a replacement PIN or biometric verifier. |
| Integrating application | Choose a suitable backend and required policy, persist references and records, define recovery and protocol freshness, and handle returned plaintext securely. | Cryptseal doesn't control application copies, logs, UI, or storage after returning data. |

Cryptseal relies on the operating system, provider, authenticator, and host
process. Review the native contracts when selecting a backend; platform names
alone aren't interchangeable guarantees.

## Native verification policy

Storage with `SILENT_OPERATIONS` protects copied files through hardware and
device binding. A process with access to the same user's platform key can
request decryption without a human approval step. Choose the verified mode if
the application needs the platform to authorize use of the original credential.

For each protected decrypt or sign request, Cryptseal invokes the configured
native key operation. The provider determines what verification satisfies
that operation. Cryptseal doesn't add an authentication session or retain a
reusable unlock secret between independent calls.

`KeyProvider` selects where an operation runs; selecting or discovering one
doesn't authenticate anyone. `Authentication` supplies input for a single call,
not proof that verification succeeded. The native operation must succeed under
its configured policy. Unsupported operations don't switch to another provider.
See [Choose a key provider](guides/providers.md) for selection and PIN handling.

PIN entry, biometric selection, authentication reuse, and prompt behavior
belong to the provider's policy. A successful native operation means that the
provider accepted its configured policy. Cryptseal doesn't reinterpret that
result as a separate promise that a person typed a PIN immediately before
every call. Consult the provider documentation for those details:

| Backend | Configuration used by Cryptseal | Native contract |
| --- | --- | --- |
| Windows Hello, including the Hello/TPM storage path | Key Credential Manager `RequestSignAsync` on the original credential. Combined storage additionally uses the separate PCP/TPM key after inner authentication. | Microsoft defines the [protected signing operation](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestsignasync) and [Hello key protection and verification](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello). Windows selects PIN or biometric interaction; the backend doesn't expose a PIN-only restriction. |
| macOS Secure Enclave (preview) | Private-key access with `privateKeyUsage` and `biometryCurrentSet`; a separate `LAContext` per operation with Touch ID reuse duration set to zero. | Apple defines [current-biometry access control](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset) and the scope of [Touch ID authentication reuse](https://developer.apple.com/documentation/localauthentication/lacontext/touchidauthenticationallowablereuseduration). The backend requests those settings; macOS implements their semantics. |
| External FIDO2 | Mandatory credential UV, requested presence and UV for assertions, and verification of the signed assertion and required flags. A new device context is used per operation. | libfido2 documents [assertion verification options](https://developers.yubico.com/libfido2/Manuals/fido_assert_set_uv.html) and [assertion requests and PIN handling](https://developers.yubico.com/libfido2/Manuals/fido_dev_get_assert.html). The authenticator implements its verification policy; the application supplies PIN input where needed. |

`USER_VERIFICATION_REQUIRED` describes the configured native verification
policy. `FRESH_USER_VERIFICATION` represents an additional capability that no
backend establishes in its report. An unmet requirement for that bit fails;
its absence doesn't disable the provider's normal verification policy.

## Trust boundary

Cryptseal protects stored ciphertext and its reference after trustworthy key
enrollment and encryption. A typical attacker is a stealer that copies those
files and attempts to recover their contents elsewhere. For the Windows
Hello/TPM mechanism, recovery needs the original TPM key and the operation that
Windows Hello authorizes under its configured policy. That policy can use a
PIN, biometrics, or another method supported by Hello; Cryptseal doesn't impose
an additional PIN-only or fresh-PIN rule.

Trust the encryption environment, library, operating system and configured
native providers when enrolling and protecting data. Malicious software that
can intercept plaintext, replace this code or its providers, or capture
intermediate secrets during enrollment or encryption is outside this model.
Cryptseal doesn't attempt to make an already compromised encryption environment
trustworthy. The same applies to interception inside an authorized decryption
process. Merely running an unrelated program isn't itself a bypass; its ability
to observe or alter those trusted components is the relevant boundary.

The storage design addresses a process that can read application files and
invoke the library or native APIs. Reference and ciphertext bytes don't contain
the platform private key or the derived secret needed to decrypt. Skipping an
application UI check doesn't supply that secret: obtaining it depends on the
native protected operation and its verification policy.

Strict application identity binding isn't part of this model. Another
application can request an operation and, depending on the provider, trigger
an authentication prompt. If the person authorizes that request, the provider
can release its result to that caller. Account for misleading or unexpected
prompts; a recognizable credential label isn't proof of executable identity.
Cryptseal doesn't add cross-process isolation beyond the native provider.

Code inside the application and a compromised operating system are outside
this at-rest boundary. After decryption, your application controls its
plaintext. See [Memory and diagnostics](#memory-and-diagnostics).

## Optional security requirements

Pass your requirements to both creation and opening. Cryptseal returns a handle
only when its backend can establish every requested property, including any
supported assessment of the actual key. Otherwise it returns `SECURITY_POLICY`.
It doesn't retry with weaker requirements or select another backend silently.

Requirements are independent of defaults. They constrain acceptable keys;
setting a bit doesn't itself turn a software key into a hardware key. Reported
properties and unknown properties don't satisfy a requirement. TPM presence,
for example, isn't evidence that a particular key uses that TPM.

On Windows, `SILENT_OPERATIONS` selects a TPM key without user verification.
When a policy omits `SILENT_OPERATIONS`, requiring `HARDWARE_BACKED` or
`DEVICE_BOUND` selects the combined Hello/TPM mechanism. It creates a separate
key in the Microsoft Platform Crypto Provider and requires both Hello and TPM operations
for decryption. Failure doesn't fall back to the default Hello-only mechanism.
An existing Hello-only reference keeps its original properties; opening it with
stronger requirements rejects it rather than upgrading its data.

The hardware claim is local provider assurance under a trusted Windows
installation, not independent TPM attestation. External FIDO2 still lacks
trusted hardware provenance; reported backup flags don't prove host binding.

Secure Enclave classifies hardware protection and device binding from its
native key mechanism. macOS Secure Enclave support is a preview feature. See
[Platform capabilities](capabilities.md#mechanisms) and
[Verification status](capabilities.md#verification-status).

## Example: a Windows JSON secrets file

For hardware-bound storage with Windows Hello, create the key with
`HARDWARE_BACKED`, `DEVICE_BOUND`, and `USER_VERIFICATION_REQUIRED`. Use the
same policy when reopening it.
The Windows Hello/TPM mechanism creates two persistent private keys: a Hello
credential and a dedicated TPM decryption key. Its opaque reference contains
identities and public keys, not a PIN or data-encryption secret.

A random data-encryption key (DEK) encrypts the JSON bytes with AES-GCM. RSA-OAEP
under the TPM public key wraps the DEK. A verified, domain-separated Hello
signature derives another AES key, which encrypts that TPM-wrapped value.
Decryption first requires the Hello operation and verifies the inner AES-GCM
tag. Only then can the TPM recover the DEK. The outer AES-GCM check must also
succeed before Cryptseal returns plaintext.

This order makes both native operations necessary. The TPM key has no separate
Cryptseal PIN; Hello supplies verification. The TPM-wrapped input is protected
by Hello so that a process can't precompute that record's TPM unwrap from the
stored files alone before Hello authorization.

Copying the reference and encrypted file to another device doesn't copy the
original TPM key. Configuring the same PIN elsewhere doesn't reproduce either
private key. Files alone don't contain a password-derived AES key or an offline
PIN-guessing check. After a successful authorized operation, application memory
can contain the DEK and plaintext; this remains part of the stated process
boundary.

For a policy that omits `SILENT_OPERATIONS` and both hardware and device
requirements, Windows uses its Hello-only mechanism. The verified signature
directly derives the envelope key. That path also uses
Hello when saving a record. Its report doesn't establish TPM protection for the
specific Hello key. See [Windows mechanisms](capabilities.md#windows-hello).

For runnable persistence examples, see
[Save and reopen application secrets](guides/key-lifecycle.md).

## Cryptographic mechanisms

The C++ core constructs a versioned ciphertext envelope and uses AES-256-GCM
for payload encryption and authentication. Each operation generates a random
96-bit nonce. The authenticated context includes the envelope header and
caller-supplied associated data. A reference digest binds the envelope to the
selected reference. Authentication must succeed before the API returns
plaintext.

User verification (UV) is the mechanism's PIN, biometric, or other configured
verification step. Each backend supplies the envelope key differently:

| Mechanism | Key operation |
| --- | --- |
| Windows Hello data protection | A dedicated Key Credential Manager RSA-2048 credential signs a domain-separated random salt. Cryptseal verifies RSA PKCS#1 v1.5 with SHA-256 against the saved public key, then hashes the signature with SHA-256 for the envelope key. Both protection and decryption require that operation. |
| Windows Hello/TPM data protection | A dedicated TPM RSA-2048 key wraps a random 32-byte DEK using OAEP-SHA256. An independent, reference-bound Hello signature derives the AES-256-GCM key that protects this wrapped value. Decryption authenticates the inner layer before the TPM private operation, then authenticates the payload. |
| Silent TPM storage on Windows and Linux | A TPM RSA-2048 key wraps the DEK using OAEP-SHA256. The provider performs the private operation without requesting user verification. |
| macOS Secure Enclave | A device-local P-256 private key uses `privateKeyUsage` and `biometryCurrentSet` access control. Ephemeral P-256 key agreement and HKDF-SHA-256 derive a wrapping key for a random AES data key. Decryption performs the protected key agreement through a fresh `LAContext` with reuse set to zero. |
| External FIDO2 | libfido2 creates a non-discoverable credential with `hmac-secret` and mandatory credential UV. Each data operation obtains the 32-byte HMAC secret for the envelope salt and verifies the assertion's signature, user-presence flag, and user-verification flag. |

Native interaction and reuse follow the configured policies described in
[Native verification policy](#native-verification-policy). A fresh protocol
challenge serves the cryptographic protocol; it isn't a separate statement
about a person's most recent interaction.

Windows data protection uses a credential reserved for key derivation.
Its internal signatures are key material; Cryptseal does not expose them as
public message signatures. It checks the signature format rather than
assuming any future provider signing format is deterministic and compatible.

The external implementation validates credential and assertion signatures but
does not establish trusted hardware provenance through an attestation chain.
The RP identifier is `cryptseal.localhost`; this is an authenticator namespace,
not a network service contacted by the library.

### Local hardware assurance

For combined storage, Cryptseal explicitly creates a non-exportable RSA key in
`MS_PLATFORM_CRYPTO_PROVIDER`, verifies its persistent identity and policy, and
exercises its private OAEP operation. Microsoft documents the provider's
[TPM key protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm#platform-crypto-provider).
This claim assumes that Windows and its provider implementation are trusted.
Cryptseal intentionally relies on this local provider contract. It doesn't
verify an independent TPM attestation chain. A compromised Windows installation
or privileged replacement provider could therefore misrepresent the key's
hardware origin. Detecting that environment is outside the library's intended
protection, not an additional guarantee of `HARDWARE_BACKED`.
It doesn't prove a physical TPM model, exclude a virtual TPM or a compromised
hypervisor, or provide a remote verifier with independently trusted evidence.
Microsoft explains the stronger [TPM attestation boundary](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation).

Use references returned by your application's enrollment and retain the expected
identity. Opening compares the saved public keys with actual provider keys; it
doesn't independently attest the origin of an arbitrary externally constructed
reference. The library never imports a private TPM key during enrollment.
An intact encrypted record is bound to its original reference, so replacing
that reference cannot supply the private keys needed to recover it.

The extra TPM key strengthens storage recovery. It doesn't establish hardware
backing for the Hello signer or change the independent public-signing API.

## Public signatures

The signing API creates a separate credential from data-protection keys.
Windows uses a separate Key Credential Manager name; macOS creates an
independent Secure Enclave signing key. Do not use the encryption key's
internal derivation signatures as public signatures.

The verifier checks SHA-256 signatures over the exact message bytes, using
RSA PKCS#1 v1.5 or ECDSA P-256. A successful result establishes consistency
with the supplied public key. It does not attest hardware backing, identify
the signer, or prove a fresh human gesture. Distribute the expected public key
through a trusted channel, and define an application-specific message format
with a challenge or sequence number when replay matters.

Signing references are local credential state. Verification needs only the
public key, expected algorithm, message, and signature; it works independently
of the signing device. See [Signing](features/signing.md).

## Capability and gate checks

Requirements are fail-closed: a required property must be enforced, including
any supported key-specific assessment. A reported TPM, an unknown capability,
or a successful UI interaction does not satisfy a stronger requirement.

`checkGate`/`check_gate` tests a disposable operation rather than decrypting a
record. Windows matches the credential's public key in the Passport CNG
provider and attempts a real silent signature. macOS compares an authenticated
key agreement with a UI-disabled attempt. Success means that specific silent
attempt was refused. An inconclusive result, or even an observed refusal, doesn't change the capability report or replace the provider's native contract.

## Credential loss and deletion

Deletion, credential replacement, or a destructive Hello reset can invalidate
stored references. Microsoft distinguishes destructive and nondestructive
[Hello for Business PIN resets](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/pin-reset);
a PIN change isn't a universal statement that keys are lost. Clearing or
replacing the TPM makes the combined mechanism's original TPM key unavailable;
see [TPM clearing](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/initialize-and-configure-ownership-of-the-tpm).
Changes to biometric enrollment can invalidate the configured Secure Enclave
key. These are credential-lifecycle conditions, rather than ordinary process
or OS restarts.

The combined Windows mechanism needs both original keys. Losing either can make
the data unrecoverable. Reference and ciphertext backups don't provide an
independent recovery path. Cryptseal supplies no escrow or portable recovery
secret. Keep the original data until an explicit migration has been verified.

Closing a handle only releases process resources. Windows credential deletion
removes the selected system credential; the library cannot recover it.
For a combined pair, deletion can succeed for only one half. Keep its reference
and retry deletion by reference, which checks each surviving key's identity
without requiring a successful open of both halves. Confirmed absence is
already complete; a key with a different public identity isn't deleted.
Enrollment attempts rollback on failure. A failed cleanup reports an error;
process termination between native writes can leave orphaned credentials.
There is no transaction spanning the two providers and no automatic bulk
cleanup of similarly named credentials.

Linux TPM storage derives an owner-hierarchy primary key from the TPM.
The reference identifies that key and the individual enrollment. The backend
returns `UNSUPPORTED` for credential deletion. Discarding your copy of a
reference leaves other copies usable while the TPM hierarchy remains available.
Clearing or replacing the TPM makes the reference unusable. Any process with
access to the TPM device and owner hierarchy can use the derived key. Control
this access through the host's TPM device permissions.

macOS and external FIDO2 do not expose credential deletion through this API.
Discarding a reference removes your copy, but does not revoke other saved
copies or prove erasure from backups.

Encryption authenticates records; it does not prevent deletion or replay of an
older valid ciphertext. Application versioning or another trusted state source
must address rollback if your threat model requires it.

## Stored format compatibility

Credential references and ciphertext envelopes have their own format versions.
The C ABI version describes compatibility between a language binding and its
native library. Treat readability of stored records as a separate upgrade check.
Use the target SDK with the original credential, policy, and associated data to
verify an existing record before replacing the deployed SDK. For the procedure,
see [Restart and decrypt](guides/key-lifecycle.md#restart-and-decrypt).

## Memory and diagnostics

Cryptseal owns its internal handling of plaintext and key material.
The native core wipes its temporary secret buffers and owned output allocations
when they are released. C++ returns caller-owned vectors; Python, Java, and
Kotlin return caller-owned plaintext copies. After the API returns, their
storage, copies, display, logging, and lifetime
belong to the application. This includes any original plaintext JSON file.
Managed-runtime and provider copies are outside a complete erasure guarantee.
Plaintext and temporary symmetric key material enter
the application process during use; the protected platform credential is a
separate resource.

Keep plaintext, PINs, references, and signing material out of diagnostics.
Backend names, library statuses, native detail codes, OS versions, and
capability reports are sufficient for ordinary compatibility reports.
