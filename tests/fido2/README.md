# Run the virtual FIDO2 integration test

Use this harness to test the native Cryptseal FIDO2 storage path on Linux or
Ubuntu WSL without a physical security key. It runs the production C ABI,
envelope encryption, FIDO2 backend, and system libfido2 against a separate
software CTAP authenticator process.

## Before you begin

Install these build dependencies:

- Python 3.10 or later.
- CMake 3.25 or later, Ninja, and a C++20 compiler.
- OpenSSL 3 development files, pkg-config, and libfido2 development files
  version 1.14 or later.
- Cargo with the Rust 1.100.1 toolchain. The runner selects this exact
  toolchain.

The software authenticator uses the MIT-licensed
[pqkey CTAP implementation at commit `1264adee`](https://github.com/rainzhang05/SoftwareAuthenticator/tree/1264adeec8df32d0d901ba0b9f223d52ed7de22c).
`authenticator/Cargo.lock` pins its transitive dependencies. The initial Cargo
build needs network access; later builds can use Cargo's cache.

## Run the checks

1. From the repository root in Linux, run:

   ```sh
   python3 tools/fido2/run_virtual.py
   ```

   If you use an isolated Cargo installation, pass its executable with `--cargo`.
   The runner inherits `CARGO_HOME` and `RUSTUP_HOME`.

2. Confirm that the runner prints `PASS initial`, `PASS reopen`, and
   `PASS other-device`, followed by the number of checks that passed.

3. Inspect `build/fido2-virtual/integration.log` for individual results. Each
   run stores its disposable software credential state and encrypted records
   in a separate `build/fido2-virtual/run-*` directory. These artifacts are
   ignored by Git.

To repeat the checks with the existing binaries, run:

```sh
python3 tools/fido2/run_virtual.py --skip-build
```

## Coverage

The test exercises these behaviors:

- Probe an authenticator before and after configuring its disposable PIN.
- Create a non-discoverable ES256 credential with `hmac-secret` and
  UV-required `credProtect`.
- Perform real libfido2 ClientPIN key agreement and PIN authentication,
  including an authenticator that advertises only PIN protocol 1.
- Verify that `hmac-secret` is deterministic for the same credential and
  salt, independent across credentials, and sensitive to the salt.
- Encrypt and decrypt a JSON record with authenticated context.
- Reopen the reference and decrypt after restarting both client and
  authenticator processes.
- Reject a wrong PIN, missing PIN, unknown credential, substituted public
  key, altered ciphertext, and wrong authenticated context.
- Reject authenticator responses with a tampered UV flag, invalid
  signatures, or missing required extensions.
- Map authenticator denial and timeout responses to cancellation.
- Reject a hardware-backing requirement for a software authenticator.
- Reject use of a copied reference with a different authenticator state.
- Discover an opaque C++ provider, probe it for storage and signing, and use
  the owning storage factories without backend-specific methods.
- Reopen the owning API's record after process restart and through the C ABI.
- Reject unsupported signing on a selected provider without system fallback.

Successful CTAP responses use pqkey's cryptographic operations and randomly
generated credential secrets. Negative cases inject protocol responses in the
test process. They do not replace Cryptseal checks or libfido2 verification.
The UV-flag tamper case also invalidates the response signature; it doesn't
model an authenticator producing a valid signature over a UV-clear response.

## Transport and security limits

The harness links the existing native object targets into a test executable.
GNU linker's `--wrap=fido_dev_new` installs the
[official libfido2 custom I/O and transport callbacks](https://developers.yubico.com/libfido2/Manuals/fido_dev_set_io_functions.html)
only in that executable. A second wrapper for `fido_dev_info_manifest` exposes
the software authenticator to production provider discovery. A private Unix
socket carries CTAP messages to the authenticator. Production builds have no
virtual-device switch or dependency
on this harness. Both test executables contain the distribution guard marker
`CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE`.

This composition works when the WSL kernel has no `CONFIG_UHID` support. It
tests the CTAP protocol and native storage integration; it doesn't test USB
discovery, HID framing, drivers, physical touch, biometric verification,
hardware key isolation, hardware attestation, or behavior across a real
machine reboot. Presence requests are automatically approved in the software
authenticator. Its disposable PIN tests the PIN protocol, not Windows Hello
or an operating-system login PIN.

Process restart verifies that Cryptseal doesn't depend on a live key handle
and that the authenticator persists its credential state. A physical security
key still needs device testing, including transport discovery and a
disconnect/reconnect cycle. FIDO2 credentials belong to the authenticator;
this test doesn't establish that an external security key is bound to the
host computer.
