from cryptseal import (
    KeyProvider,
    KeyPolicy,
    SecureKey,
    SigningKey,
)
print(SecureKey.probe().capabilities)
for provider in KeyProvider.discover():
    print(provider.display_name(),
          SecureKey.probe(KeyPolicy(), provider).can_create(),
          SigningKey.probe(KeyPolicy(), provider).can_create())
