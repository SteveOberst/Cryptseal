---
title: Introduction
---

# Cryptseal

![Cryptseal: Windows Hello, Secure Enclave, and FIDO2](/brand/cryptseal-banner.png)

Cryptseal protects private data for desktop applications. Choose silent
device-bound storage or unlock with native verification through Windows Hello,
Touch ID, or an external FIDO2 authenticator. Call the library from Python,
Java, Kotlin, or C++. Your application controls its UI and stores the encrypted
records.

Use the language APIs for owned keys, byte buffers, and typed reports. The
[C ABI](reference/c.md) is available for C applications and binding authors.

Start with [Setup](getting-started.md), then
[protect application data](usage.md). If you need signatures instead of
encryption, see [Signing](features/signing.md).

<div class="doc-cta">

[Setup](getting-started.md)

</div>

Cryptseal operates on buffers up to 64 MiB per message. It fits application
secrets and records; it doesn't expose large-file streaming or portable recovery.
See the [protection boundaries](security.md#protection-and-responsibilities).

## Choose your task

Choose a starting point for your application:

| Task | Start here |
| --- | --- |
| Encrypt and decrypt a record | [Protect application data](usage.md) |
| Unlock a device-bound record at startup | [Unlock a device-bound vault at startup](guides/choose-policy.md#unlock-a-device-bound-vault-at-startup) |
| Sign a message and verify it elsewhere | [Signing](features/signing.md) |
| Check whether a device meets your policy | [Capabilities and policy](capabilities.md) |
| Explore the supported workflows | [Features](features/index.md) |

## Platform mechanisms

Cryptseal implements these platform mechanisms:

| Platform | Data protection | Message signing |
| --- | --- | --- |
| Windows | Windows Hello, Hello plus TPM, or silent TPM storage | Windows Hello |
| macOS (preview) | Secure Enclave with Touch ID or silent Secure Enclave storage | Secure Enclave with Touch ID |
| Linux | External FIDO2 authenticator or silent TPM storage through tpm2-tss | No built-in signing backend |

External FIDO2 data protection is also available on Windows and macOS with a
libfido2-enabled build. Offline signature verification needs no authenticator.

These mechanisms have different requirements and guarantees. Probe before
offering enrollment, and pass required properties when creating or opening a
key. A successful availability check does not prove hardware backing or fresh
verification. See [platform capabilities](capabilities.md#mechanisms).

## Project status

The first whole-library release is beta. macOS and Secure Enclave support are
a preview feature. The default Windows Hello encryption path and
independent signing passed local device tests through Python, JNI, and JNA.
The strict Hello/TPM storage path also passed local enrollment, decryption,
cancellation, and partial-cleanup checks. A record created before a Windows
restart decrypted successfully after the restart using the Windows release
wheel. Physical FIDO2-token behavior remains unverified. See
[verification status](capabilities.md#verification-status) for the evidence and
remaining tests.
