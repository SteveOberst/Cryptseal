# Test the macOS backend without Secure Enclave hardware

Use this setup to test Cryptseal's macOS integration on a Mac without an
accessible Secure Enclave or Touch ID sensor. The tests need macOS and Apple
CryptoKit. They don't emulate Apple firmware or require native authentication UI.

## Test compositions

`cryptseal.macos-swift` compiles the production Swift implementation. It checks
capsules, cryptographic vectors, context configuration, input validation and
native error mapping without creating native keys.

`cryptseal.macos-simulated` links the production C ABI, core, macOS C++ adapters,
Swift bridge, `NativeKeys.swift`, capsule code and verification code. The complete
production Swift source list is compiled unchanged. `SimulatedAppleAPI.swift`
adds test-module aliases for the used `SecureEnclave` and `LAContext` API surface.
The regular native adapter therefore executes its normal API calls against the
simulation. Software P-256 keys perform real ECDH and ECDSA; CryptoKit performs
HKDF and AES-GCM. Separate processes reopen saved references against the same
disposable software-key directory.

The integration suite checks these cases:

- Encryption and public-key export without a private operation.
- Successful decryption, signing, empty messages and offline verification.
- C and C++ examples, with Python through the owning API and raw ABI failure checks.
- Cancellation, authentication denial, lockout and unavailable biometrics.
- Invalidated keys, changed simulated device identity and missing key files.
- Rejection of a provider that incorrectly permits a silent private operation.
- Malformed capsules, modified ciphertext, wrong AAD and wrong references.
- Empty ABI outputs after failed decryption or signing.

The CI definition additionally compiles and runs the Python, Java and Kotlin
examples through this composition, with both JVM transports. Test registration
is mandatory on the macOS job. macOS Secure Enclave support is a preview feature.

## Run the tests

Configure and build the project on macOS with tests enabled, then run:

```shell
ctest --test-dir build/desktop -R 'cryptseal.macos-' --output-on-failure
```

CTest passes the exact simulated library and native example paths to
`tests/run_macos_simulated.py`. The launcher creates a fresh work directory,
stages an isolated Python package and refuses libraries without the fixture
marker. The state directory contains **software private keys** in `.simkey`
files, references, records and an operation log; use disposable data only. It stays under the
ignored build tree.
Git also ignores `.simkey` files, and the repository hygiene check rejects them.

## Control the software provider

The launcher sets these environment variables only for its child processes:

| Variable suffix after `CRYPTSEAL_TEST_MACOS_` | Meaning |
| --- | --- |
| `STATE` | Absolute directory containing software keys and `events.jsonl`. Required. |
| `AUTH` | `allow`, `cancel`, `system-cancel`, `deny`, `lockout`, `unavailable`, `not-enrolled`, `unknown`, or the deliberately insecure `silent-success`. |
| `AVAILABILITY` | `available`, `no-enclave`, `not-enrolled`, `lockout`, or `no-touch-id`. |
| `DEVICE` | Simulated device identity; changing it makes stored keys inaccessible. |
| `BIOMETRY_SET` | Simulated enrollment generation; changing it invalidates existing keys, including open handles. |
| `CREATE_ERROR` | `cancel` injects canceled key creation before storing a key. |

Each private operation logs its authorization result. The launcher checks that
denied operations never reach ECDH or signing, and that requested authentication
contexts retain zero reuse duration, a reason and the configured fallback title.

## Production and hardware boundary

Simulation selection happens at build time through test-only API aliases in a
separate library. No production Swift file or native adapter is omitted. The
simulation source requires its test compile definition; the
production provider has no environment selector. The test library isn't installed
or exported as an SDK. Sources JARs exclude the test directory, and package checks
reject the embedded fixture marker even if the library is renamed.

Simulated capability reports exercise policy plumbing. They don't establish
hardware backing, non-exportability or actual device binding. Device identity,
biometry generation and error outcomes are inputs to this model, not claims about
Apple's implementation. The API simulation covers the operations Cryptseal uses;
it doesn't execute the hardware-dependent internals of Apple's Secure Enclave
framework. Native reference decoding, native access-control enforcement, Touch ID
interaction and hardware isolation are outside this model.
