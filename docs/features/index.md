# Features

Choose the operation your application needs, then follow its guide. Data
protection and signing use separate key types and references.

## Data protection

Encrypt byte buffers with authenticated encryption and reopen the same protected
credential across processes. Your application owns persistence and recovery.

Start with [Protect application data](../usage.md), then see
[Data protection](data-protection.md) for lifecycle and external-authenticator
guides.

## Signing

Create a signing-only credential, export its public key, and sign messages
through Windows Hello or Secure Enclave. Verify signatures offline without the
credential or an authentication prompt.

See [Signing](signing.md) for algorithms, availability, and the signing and
verification guides. General-purpose signing on external FIDO2 authenticators
is not exposed by this API.

## Capability discovery

Check availability before showing enrollment, distinguish enforced properties
from reported or unknown ones, and reject keys that cannot meet a required
policy. Encryption and signing have separate probes.

Start with [Choose a security policy](../guides/choose-policy.md), then see
[Capabilities and policy](../capabilities.md) and
[Handle errors](../errors.md).
