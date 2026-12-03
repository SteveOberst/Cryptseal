"""Run init/read in separate processes; fido-init/fido-read also need a path."""
from getpass import getpass
import sys
from cryptseal import (
    Capability,
    FidoAuthentication,
    FidoDevice,
    KeyPolicy,
    SecureKey,
)
from example_files import read, write_new, require_absent

REQUIRED = Capability.PERSISTENT_KEYS
AAD = b"settings:1:account-42"

# region fido
def selected_device(path):
    # Rediscover: paths can change after reconnecting a token.
    for device in FidoDevice.discover():
        if device.path == path:
            return device
    raise RuntimeError("Selected authenticator is not attached")

def create_fido(path, authentication):
    return SecureKey.create_fido(selected_device(path), label="My app",
                                 policy=KeyPolicy(REQUIRED),
                                 authentication=authentication)

def open_fido(path, reference):
    return SecureKey.open_fido(selected_device(path), reference,
                               policy=KeyPolicy(REQUIRED))
# endregion fido

def main():
    mode = sys.argv[1]
    external = mode.startswith("fido-")
    pin = (getpass("Authenticator PIN (empty for built-in UV): ").encode()
           if external else b"")
    authentication = (FidoAuthentication.with_pin(pin) if pin else
                      FidoAuthentication.built_in_uv())
    if mode in ("init", "fido-init"):
        require_absent("key.ref", "record.cse")
        key = (create_fido(sys.argv[2], authentication) if external else
               SecureKey.create(label="My app", policy=KeyPolicy(REQUIRED)))
        # region enroll
        with key:
            write_new("key.ref", key.reference())
            ciphertext = key.protect(b"private setting", aad=AAD,
                                     authentication=authentication)
            write_new("record.cse", ciphertext)
        # endregion enroll
        print("Saved; run read in a separate process")
    elif mode in ("read", "fido-read"):
        reference = read("key.ref")
        key = (open_fido(sys.argv[2], reference) if external else
               SecureKey.open(reference, policy=KeyPolicy(REQUIRED)))
        # region reopen
        with key:
            plaintext = key.unprotect(read("record.cse"), aad=AAD,
                                       authentication=authentication)
        if plaintext != b"private setting":
            raise RuntimeError("Recovered bytes differ")
        print("Recovered setting OK")
        # endregion reopen
    else:
        raise ValueError("Use init/read/fido-init/fido-read [DEVICE_PATH]")

if __name__ == "__main__":
    main()
