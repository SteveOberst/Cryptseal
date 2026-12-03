# Cryptseal

[![Beta status](https://img.shields.io/badge/status-beta-orange)](docs/capabilities.md#verification-status)
[![C++, JVM, and Python](https://img.shields.io/badge/API-C%2B%2B%20%C2%B7%20JVM%20%C2%B7%20Python-blue)](docs/index.md)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Native data protection for desktop applications, with Windows Hello, Touch ID,
or an external FIDO2 authenticator.**

Use **C++, Java, Kotlin, or Python** to encrypt binary application data and request
native verification when decrypting it. Keep your application's UI and storage;
Cryptseal handles the protected key operation and authenticated encryption.

**Beta status.** The first whole-library release is beta. macOS and Secure
Enclave support are a preview feature. Native verification follows the
selected provider's policy; see the
[security responsibilities](docs/security.md).
Hardware-backed and device-bound Windows policies select a Windows Hello plus
TPM path. Physical FIDO2-token behavior and strict physical-token provenance
remain unverified. Linux uses an
explicitly selected external authenticator; it has no built-in TPM or desktop
biometric backend. See [platform capabilities](docs/capabilities.md) before
choosing a policy.

**[Read the documentation →](docs/index.md)**

## Features

- **[Native verification](docs/capabilities.md#mechanisms):** Windows Hello,
  macOS Secure Enclave with Touch ID (preview), and explicit external FIDO2
  support through libfido2.
- **[Capability discovery](docs/capabilities.md):** probe without authentication
  UI, distinguish enforced, reported, unavailable, and unknown properties, and
  reject unmet requirements when creating or opening a key.
- **[Authenticated records](docs/usage.md):** protect binary data with associated
  context and reopen the same opaque key reference across processes.
- **[Digital signatures](docs/features/signing.md):** create independent signing
  credentials, export public keys, and verify messages without authentication UI.
- **[Language APIs](docs/index.md):** C++ RAII owners, Java/Kotlin through
  JNI or JNA, and typed Python bindings over a shared C ABI. The C++ API defines
  the generated Python and JVM model. The separate JNA module is generated
  directly from the C headers.

## Get started

Follow [Setup](docs/getting-started.md) to add a pinned GitHub Release dependency
with CMake or Gradle, or install a release wheel. Source builds are available
for local development. Then [protect application data](docs/usage.md).
Java and Kotlin require Java 21;
Python requires 3.11 or later. Built packages include the matching native
library.

The repository includes [C++](examples/native.cpp), [Python](examples/example.py),
[Java](examples/CryptsealExample.java), and [Kotlin](examples/CryptsealExample.kt)
examples, plus an [external-authenticator example](examples/fido.py).

## Browse the documentation locally

The documentation site uses VitePress and requires Node.js 22.12 or later.
From the repository root, install the locked dependencies and start the preview:

```shell
npm ci
npm run docs:dev
```

Open [the local documentation](http://127.0.0.1:5173/). The server rebuilds the
site as you edit the [documentation sources](docs/index.md).

Run `npm run docs:build` to check the static site. The documentation workflow
builds VitePress and deploys published beta and stable releases to GitHub Pages. See
[Build the documentation](docs/development.md#build-the-documentation) for
theme configuration and deployment details.

## Project links

[Features and guides](docs/features/index.md)
· [Error handling](docs/errors.md)
· [Security model](docs/security.md)
· [Build and test](docs/development.md)
· [Third-party notices](THIRD_PARTY_NOTICES.md)

Licensed under [MIT](LICENSE).
