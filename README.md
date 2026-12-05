# Cryptseal

[![Latest release](https://img.shields.io/github/v/release/SteveOberst/Cryptseal?include_prereleases&label=release)](https://github.com/SteveOberst/Cryptseal/releases)
[![Desktop platforms](https://img.shields.io/badge/platform-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS%20%28preview%29-0078D4)](https://SteveOberst.github.io/Cryptseal/capabilities.html)
[![MIT license](https://img.shields.io/github/license/SteveOberst/Cryptseal)](LICENSE)

**Native data protection and signing for desktop applications.**

Use **C, C++, Python, Java, or Kotlin** to protect application secrets and request
native verification through Windows Hello, macOS Secure Enclave with Touch ID,
or an external FIDO2 authenticator. Keep your application's UI and storage;
Cryptseal handles the protected key operations and authenticated encryption.

Cryptseal is beta software. **macOS and Secure Enclave support are a preview
feature.** Available operations and security guarantees depend on the selected
backend; see [platform capabilities](https://SteveOberst.github.io/Cryptseal/capabilities.html)
and the [security model](https://SteveOberst.github.io/Cryptseal/security.html).

**[Read the documentation →](https://SteveOberst.github.io/Cryptseal/)**

## Features

Cryptseal provides separate APIs for these tasks:

- **[Data protection](https://SteveOberst.github.io/Cryptseal/features/data-protection.html):**
  encrypt and decrypt application data with associated context, and reopen
  protected keys across processes. On supported devices, select user
  verification or silent hardware-backed storage.
- **[Signing](https://SteveOberst.github.io/Cryptseal/features/signing.html):**
  create independent signing credentials, export public keys, and verify
  signatures offline without an authentication prompt.
- **[Capability discovery and policy](https://SteveOberst.github.io/Cryptseal/capabilities.html):**
  probe before offering enrollment and require security properties when creating
  or opening a key.

## Get started

Follow [Setup](https://SteveOberst.github.io/Cryptseal/getting-started.html) to add
a pinned dependency through **CMake, a Python wheel, or Gradle**, then
[protect application data](https://SteveOberst.github.io/Cryptseal/usage.html)
or [sign a message](https://SteveOberst.github.io/Cryptseal/guides/sign-data.html).
Java and Kotlin require Java 21; Python requires 3.11 or later. Built packages
include the matching native libraries. The optional JNA module is a separate
dependency.

The repository includes [C++](examples/native.cpp), [Python](examples/example.py),
[Java](examples/CryptsealExample.java), and [Kotlin](examples/CryptsealExample.kt)
examples. The [documentation sources](docs/index.md) are maintained here;
see [Build and test](https://SteveOberst.github.io/Cryptseal/development.html)
for source builds and the local documentation preview.

## Project links

[Features and guides](https://SteveOberst.github.io/Cryptseal/features/)
· [Error handling](https://SteveOberst.github.io/Cryptseal/errors.html)
· [Report an issue](https://github.com/SteveOberst/Cryptseal/issues)
· [Releases](https://github.com/SteveOberst/Cryptseal/releases)
· [Third-party notices](THIRD_PARTY_NOTICES.md)

Licensed under [MIT](LICENSE).
