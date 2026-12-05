# Platform capabilities

Use capability reports to decide what your application can offer and which
properties to require. A report describes one selected mechanism in one
environment; it is not a hardware inventory or a universal security certificate.

## Policy, preflight, and key report

All owning APIs use the same model for storage and signing:

1. Define a `KeyPolicy` containing your requirements.
2. Call `SecureKey.probe(policy, provider)` or `SigningKey.probe(policy, provider)`
   to obtain a `Preflight`. Omitting the provider selects system authentication.
   For explicit selection, see [Choose a key provider](guides/providers.md).
3. If `can_create()` / `canCreate()` is true, offer an enrollment attempt with
   that policy. `requires_key_assessment()` / `requiresKeyAssessment()` explains
   whether a requirement still needs assessment on the concrete key.
4. Create or open the key with the policy. Its `capabilities()` report describes
   the assessed key. A failed requirement prevents a handle from being returned.

Preflight is an assessment, not an authorization or a reservation. Availability
can change, authentication can be cancelled, and enrollment can fail. Device
discovery only lists selections; it doesn't establish their properties.
In C, use the policy-specific probes and inspect the raw report fields.

## Report fields

Python, JVM, and C++ `Capabilities` reports contain the same information as the
C `cs_capabilities` structure:

| Field | Meaning |
| --- | --- |
| `backend` | The mechanism used by this report. |
| `availability` | Whether the mechanism is unsupported, unavailable, or a candidate. |
| `reason` | The Cryptseal status explaining availability. |
| `enforced` | Properties implemented by the backend's scoped policy. |
| `reported` | Properties reported by system or authenticator APIs, without promotion to enforced policy. |
| `unavailable` | Properties known to be unavailable through this mechanism. |
| `native_detail` / `nativeDetail()` | An OS or authenticator diagnostic code where available, or zero. |

Known properties outside all three sets are **unknown**. Python and the JVM
expose them through `unknown()`. A property reported by an OS is not sufficient
to satisfy a requirement.

`SecureKey.probe(policy)` / C++ `SecureKey::probe(policy)` checks the built-in
encryption backend without authentication UI. Pass the same policy as enrollment;
in C use `cs_probe_for_policy`. Preflight can return `CANDIDATE` while
key-specific bits remain unknown. Enrollment and open assess those properties
on the actual key.
`SigningKey.probe()` / C++ `SigningKey::probe()` check signing
independently. General-purpose signing is unavailable on the external FIDO2
backend and the Linux built-in backend. External-device discovery and probing
are separate. A key's `capabilities()` report is a snapshot
from create or open; it does not continuously track device state.

## Availability

Availability values are shared by all bindings:

| Value | Name | Application behavior |
| --- | --- | --- |
| 0 | `UNSUPPORTED` | Do not offer this mechanism in this build or platform. |
| 1 | `UNAVAILABLE` | Explain `reason`; requirements or environment prevent use. |
| 2 | `CANDIDATE` | Offer an attempt under the requested policy. Enrollment can still fail. |

A successful probe returns a report even when its `reason` is not `OK`.
`Capabilities.satisfies(policy)` checks candidate availability and requires
every requested property in `enforced`. It performs no authentication and
doesn't guarantee that creation succeeds.

Pass your actual requirements to create and open. Those calls reject unmet
requirements with `SECURITY_POLICY`. Built-in key creation and opening recheck
the key-specific report before returning a handle. On Windows,
`NON_EXPORTABLE_KEY` can be established only after examining the actual key, so
the preflight report alone cannot settle that requirement.

### Policy decision

After availability and key-specific checks, Cryptseal permits a handle only
when the enforced properties cover every requirement. Reported, unknown, and
unavailable properties do not satisfy requirements.

Availability and ordinary native failures can reject the operation earlier.
Key-specific assessment does not permit arbitrary unknown properties: Windows
export policy is the implemented example. Reported-only evidence never becomes
sufficient by itself.

For a saved built-in reference, require user verification when opening it:

::: code-group

```c [C]
cs_key* key = NULL;
const uint32_t required = CS_USER_VERIFICATION_REQUIRED;
cs_status status = cs_key_open(reference.data, reference.size, required, &key);
if (status == CS_OK) {
    cs_capabilities report = {0};
    status = cs_key_capabilities(key, &report);
    /* Use the report only after checking status. */
}
cs_key_close(key);
```

```cpp [C++]
const cryptseal::KeyPolicy policy{
    cryptseal::Capability::USER_VERIFICATION_REQUIRED};
auto key = cryptseal::SecureKey::open(reference, policy);
const auto report = key.capabilities();
```

```python [Python]
from cryptseal import Capability, KeyPolicy, SecureKey

policy = KeyPolicy(Capability.USER_VERIFICATION_REQUIRED)
with SecureKey.open(reference, policy=policy) as key:
    print(key.capabilities())
```

```java [Java]
var policy = new io.github.steveoberst.cryptseal.KeyPolicy(java.util.Set.of(
        io.github.steveoberst.cryptseal.Capability.USER_VERIFICATION_REQUIRED));
try (var key = io.github.steveoberst.cryptseal.SecureKey.open(
        reference, policy)) {
    System.out.println(key.capabilities());
}
```

```kotlin [Kotlin]
val policy = io.github.steveoberst.cryptseal.KeyPolicy(setOf(
    io.github.steveoberst.cryptseal.Capability.USER_VERIFICATION_REQUIRED))
io.github.steveoberst.cryptseal.SecureKey.open(reference, policy).use { key ->
    println(key.capabilities())
}
```

:::

Here `reference` contains the exact bytes you saved at enrollment. A successful
open returns a key report; an unmet requirement raises `SECURITY_POLICY`.
Pass the same requirement to creation. Signing keys accept the same policy
types through their separate factories.

## Mechanisms

Backend identifiers have these meanings:

| Value | Name | Scope |
| --- | --- | --- |
| 0 | `NONE` | No mechanism selected or available for the requested operation. |
| 2 | `SECURE_ENCLAVE` | macOS preview: Secure Enclave key agreement for encryption and ECDSA for signing, with Touch ID policy. |
| 3 | `FIDO2` | An explicitly selected external libfido2 authenticator. |
| 4 | `WINDOWS_HELLO` | Windows Hello Key Credential Manager; used by encryption and signing. |
| 5 | `WINDOWS_HELLO_TPM` | Windows storage combines Hello verification with an additional TPM decryption key. |
| 6 | `WINDOWS_TPM` | Windows storage uses a TPM 2.0 key with no user verification. |
| 7 | `LINUX_TPM` | Linux TPM 2.0 storage with a device-bound owner-hierarchy primary key. |
| 8 | `SECURE_ENCLAVE_SILENT` | macOS preview uses Secure Enclave key agreement without user verification. |

### Silent storage

Require `SILENT_OPERATIONS` to select storage that can create, open, protect,
and unprotect without presenting authentication UI. Add `HARDWARE_BACKED`,
`DEVICE_BOUND`, and `NON_EXPORTABLE_KEY` to require those properties explicitly.
The library rejects policies that combine silent operations with user
verification or a specific verification method.

On Windows, the silent policy selects the Platform Crypto Provider. Enrollment
creates a per-user TPM 2.0 key and verifies its use before returning it. Opening
evaluates the saved key rather than enrolling a replacement. A provider that needs
interaction returns an error. On a system without a silent storage implementation,
the policy probe returns an unsupported or unavailable report. Probes never
enroll a key.

On macOS, the preview silent path uses a Secure Enclave key with private key
usage enabled and no biometric requirement. The stored reference contains
the wrapped key representation. The Secure Enclave must be available to
the host process and the device must be unlocked.

On Linux, this policy uses the TPM 2.0 resource-manager device at
`/dev/tpmrm0` through tpm2-tss. The library loads the TPM provider at runtime;
missing tpm2-tss libraries or a missing device make this backend unavailable
without preventing other backends from loading. Enrollment and opening verify
the name of a TPM owner-hierarchy primary key before enforcing hardware and
device binding. This is local provider evidence, not a TPM attestation. The
opaque reference is a bounded versioned identifier for that primary key; it
does not identify a separately deletable credential. Deleting the reference
cannot revoke copies of it, and the Linux backend returns `UNSUPPORTED` for
credential deletion. The Linux backend does not support gate checks.

`ENCRYPTION_WITHOUT_AUTHENTICATION` describes protection only.
`SILENT_OPERATIONS` also covers decryption and key setup. A synchronous silent
call can take time. In a desktop app, run it off the UI or render thread.

### Windows Hello

The Windows backend requires configured Windows Hello and the native Key
Credential Manager APIs. It requests verification for protection, decryption,
and message signing. `USER_VERIFICATION_REQUIRED` describes successful
Hello-protected signing through the configured native API. Windows owns the
verification methods, interaction, and reuse rules. See the
[native verification contracts](security.md#native-verification-policy).

For a matched key, Windows Cryptography Next Generation (CNG) export policy zero
establishes `NON_EXPORTABLE_KEY` as an OS policy. `DEVICE_BOUND` is reported from
the native mechanism's contract. Trusted Platform Module (TPM) 2 presence is
reported separately. Neither establishes that the particular key is protected
by the TPM. This default mechanism doesn't establish `HARDWARE_BACKED` or
`DEVICE_BOUND` as enforced. Opening its reference with either requirement
rejects it even when a TPM is present. `FRESH_USER_VERIFICATION` remains a
separate, unestablished property beyond the native policy.

For new storage, Windows first checks `SILENT_OPERATIONS`, which selects
`WINDOWS_TPM`. When a policy omits that bit, requiring `HARDWARE_BACKED` or
`DEVICE_BOUND` selects `WINDOWS_HELLO_TPM`. This mechanism uses TPM 2 and the
Microsoft Platform Crypto Provider alongside Hello. It creates a persistent RSA
decryption key with no custom PIN, verifies its identity and policy, and tests its private
operation. Only after successful pair assessment does it enforce hardware and
device binding. `NON_EXPORTABLE_KEY` additionally requires the checked Hello
key's export policy. Failure never retries the default Hello-only path.

Opening uses the saved backend identifier; it doesn't upgrade an existing
record or remove the TPM requirement when the caller uses the default policy.
The hardware claim covers local storage recovery under trusted Windows. It
doesn't attest the Hello signer or prove a physical TPM to a remote verifier.
See [Local hardware assurance](security.md#local-hardware-assurance).

### macOS (preview)

Secure Enclave storage and signing are preview features.

The backend requires an available Secure Enclave and enrolled Touch ID. It
configures device-local keys with private-key use and current-biometry access
control. Its report classifies hardware backing, device binding,
non-exportability, and verification policy as enforced by that mechanism.
Biometric availability is reported. Interaction and reuse follow Apple's
configured access-control and authentication-context settings; see
[Native verification policy](security.md#native-verification-policy).

The SDK offers public-key encryption without authentication, but decryption uses
a private-key operation. It does not expose a PIN fallback or credential
deletion. Changes to biometric enrollment can invalidate a reference.

### External FIDO2

The external backend requires `hmac-secret`, credential protection, and an
enrolled PIN or built-in verification. It requests mandatory verification and
checks signed assertions. Trusted hardware provenance and non-exportability
aren't established, so this backend can't satisfy a strict hardware requirement.
The authenticator implements its verification policy. Reported device binding
after enrollment describes
non-backup credential flags, not binding to the host computer.

On Linux, use the built-in TPM backend for silent storage or choose an external
FIDO2 provider for interactive storage. Cryptseal does not integrate a Linux
desktop biometric service.

## Implementation coverage

Use this table to distinguish an implemented operation from a strict policy
path and from completed platform testing:

| Backend | Native protection path | `HARDWARE_BACKED` and `DEVICE_BOUND` requirements |
| --- | --- | --- |
| Windows Hello | Default storage and independent signing use the native Hello operation. | Both remain unestablished for this mechanism. Existing references reject strict hardware/device requirements. |
| Windows Hello/TPM | New strict storage requires both Hello and a separate PCP/TPM key. | Both are enforced after concrete pair assessment under the local provider contract. This is separate from independent hardware attestation. |
| Windows TPM | Silent storage through a TPM 2.0 key in the Windows Platform Crypto Provider. | Both are enforced after concrete key assessment. |
| macOS Secure Enclave (preview) | Storage and signing configure Secure Enclave keys and native access control. | Hardware backing and device binding follow the native key mechanism. |
| External FIDO2 | Storage uses mandatory UV and verified assertions; physical-token tests are pending. | Trusted hardware provenance isn't implemented. Backup flags are reported and aren't proof of host-computer binding. Strict requirements are rejected. |
| Linux TPM | Silent storage through tpm2-tss and `/dev/tpmrm0`. | Both are enforced after TPM identity and key assessment. Control which local processes can access the TPM device. |

The requirements API rejects missing properties instead of enabling a missing
backend implementation. See [Verification status](#verification-status) for
the distinct test evidence.

## Property vocabulary

Python, JVM, and C++ `Capability` use these names. C uses the same names with
the `CS_` prefix; each mask is `1u << bit`:

| Bit | Name | Meaning within the selected mechanism |
| --- | --- | --- |
| 0 | `HARDWARE_BACKED` | Hardware protection of the key operation. |
| 1 | `DEVICE_BOUND` | Binding established by the mechanism; Windows Hello/TPM binds storage recovery to the original TPM instance. External backup flags alone don't establish host binding. |
| 2 | `NON_EXPORTABLE_KEY` | Policy that disallows exporting the underlying private key. |
| 3 | `USER_VERIFICATION_REQUIRED` | The regular operation requires the backend's verification policy. |
| 4 | `FRESH_USER_VERIFICATION` | An additional per-operation fresh-interaction property beyond native verification policy. No backend establishes it; requesting it fails. |
| 5 | `BIOMETRIC_AUTHENTICATION` | Biometric authentication capability. |
| 6 | `PIN_AUTHENTICATION` | PIN authentication capability. |
| 7 | `PERSISTENT_KEYS` | References can identify a key across handle and process lifetimes. |
| 8 | `ENCRYPTION_WITHOUT_AUTHENTICATION` | Protection can use public-key material without verification. |
| 9 | `DELETE_CREDENTIAL` | The backend exposes credential deletion. |
| 10 | `TPM_CREDENTIAL_REPORTED` | A TPM-credential indication from a native API; retained for legacy diagnostics. |
| 11 | `USER_VERIFICATION_REQUESTED` | The backend explicitly requests verification. |
| 12 | `TPM_2_PRESENT` | TPM 2 is present; this does not attest a key. |
| 13 | `SILENT_OPERATIONS` | Storage setup, open, encryption, and decryption require no UI or user verification. |

Requiring a property that is only reported or unknown fails the policy check,
subject to the Windows key-specific assessment described earlier. For example,
reported PIN support alone does not satisfy a required `PIN_AUTHENTICATION` bit.

## Verification status

Implementation and observed device behavior have different scopes:

| Area | Evidence in this development checkout |
| --- | --- |
| Windows 11 x64 | Real default Hello storage and independent signing passed through Python, JNI, and JNA. Combined Hello/TPM storage passed strict enrollment and persisted JSON decryption through Python, JNI, JNA, and an independently built C++ consumer, plus altered data, cancellation, and cleanup with either key half missing. An old Hello-only record remained readable and rejected stronger requirements. The native PCP profile passed separate-process private OAEP operation and exact-identity checks. A strict Hello/TPM record created before a Windows restart decrypted successfully after the restart using the Windows release wheel. |
| Silent Windows TPM | JNI enrolled two real TPM keys with the same label, opened both in a second JVM, and verified credential deletion. |
| Linux x64 | Ubuntu 24.04 WSL native builds, Python wheels, JNI/JNA loading, and simulated-backend round trips passed locally. The tpm2-tss integration recovered a protected key on its original swtpm instance and rejected the same reference on a second instance. |
| Fabric Loader | Fabric Loader discovered a nested SDK JAR and loaded its packaged JNI library through Knot. The harness runs without launching Minecraft. |
| JNA on Windows and Linux | Generated ABI layout, transport selection, JNI-free native loading, and simulated-backend checks passed locally. Real Windows Hello decryption and signing also passed through JNA. |
| Signing and offline verification | Real Windows Hello signatures passed cross-language verification through Python, JNI, and JNA; changed messages and signatures were rejected. Native fixtures and OpenSSL-generated RSA/P-256 vectors passed on Windows and Linux. |
| macOS ARM64 (preview) | macOS 15 ARM64 CI passed native Swift tests, software cryptography, simulated Secure Enclave/LocalAuthentication APIs beneath the complete production backend, JNI/JNA and language examples, plus native/JVM/wheel package audits. Simulated capability reports exercise policy behavior; they aren't hardware evidence. |
| External FIDO2 | Windows/Linux builds and discovery checks passed. Under Ubuntu WSL, virtual CTAP checks passed with real libfido2: policy-specific probes, PIN protocols, `hmac-secret`, credential protection, encrypted JSON, error cases, and credential persistence across authenticator/client process restarts. USB/HID transport, physical-token behavior, and hardware isolation remain unverified. |
| GitHub workflows and publication | The [CI workflow](https://github.com/SteveOberst/Cryptseal/actions/workflows/ci.yml) checks Windows, macOS, and Linux, including platform packages and separate SDK/JNA distributions. The [Release workflow](https://github.com/SteveOberst/Cryptseal/actions/workflows/release.yml) gates draft release preparation on those checks. |

See [Security model](security.md) for the scope of these guarantees and
[Build and test](development.md) for the checks that produce evidence.

## Signing policy

`SigningKey` uses the same capability fields and required-property checks as
`SecureKey`, but a separate probe and credential. Offline signature verification
makes no claim about the original device or user verification; it checks only
the supplied public key, algorithm, message, and signature. See
[Signing](features/signing.md).
