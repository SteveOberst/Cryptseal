"""Run init/read, or providers/provider-init/provider-read with a selection."""
from getpass import getpass
import sys
from cryptseal import (
    Capability,
    Authentication,
    KeyProvider,
    KeyPolicy,
    SecureKey,
)
from example_files import read, write_new, require_absent

REQUIRED = Capability.PERSISTENT_KEYS
AAD = b"settings:1:account-42"

# region provider
def selected_provider(index):
    providers = KeyProvider.discover()
    if not 0 <= index < len(providers):
        raise ValueError("Select an index from providers")
    return providers[index]  # Selection for this invocation, not an identity.

def create_key(provider, authentication):
    return SecureKey.create(label="My app", policy=KeyPolicy(REQUIRED),
                            provider=provider, authentication=authentication)

def open_key(provider, reference):
    return SecureKey.open(reference, policy=KeyPolicy(REQUIRED),
                          provider=provider)
# endregion provider

def main():
    mode = sys.argv[1]
    if mode == "providers":
        for index, provider in enumerate(KeyProvider.discover()):
            print(index, provider.display_name(),
                  SecureKey.probe(KeyPolicy(REQUIRED), provider).capabilities)
        return
    provider = (selected_provider(int(sys.argv[2]))
                if mode.startswith("provider-") else KeyProvider.system())
    authentication = Authentication.automatic()
    if "--pin" in sys.argv:
        if not provider.accepts_pin_input():
            raise ValueError("This provider uses system authentication UI")
        authentication = Authentication.pin(getpass("Authenticator PIN: ")
                                              .encode("utf-8"))
    if mode in ("init", "provider-init"):
        require_absent("key.ref", "record.cse")
        key = create_key(provider, authentication)
        # region enroll
        with key:
            write_new("key.ref", key.reference())
            ciphertext = key.protect(b"private setting", aad=AAD,
                                     authentication=authentication)
            write_new("record.cse", ciphertext)
        # endregion enroll
        print("Saved; run read in a separate process")
    elif mode in ("read", "provider-read"):
        reference = read("key.ref")
        key = open_key(provider, reference)
        # region reopen
        with key:
            plaintext = key.unprotect(read("record.cse"), aad=AAD,
                                       authentication=authentication)
        if plaintext != b"private setting":
            raise RuntimeError("Recovered bytes differ")
        print("Recovered setting OK")
        # endregion reopen
    else:
        raise ValueError("Use init/read/providers/provider-init/provider-read")

if __name__ == "__main__":
    main()
