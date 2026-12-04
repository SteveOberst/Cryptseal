"""Verify silent storage in separate processes using a disposable record."""

import argparse
from pathlib import Path

from cryptseal import Capability, CryptsealError, KeyPolicy, SecureKey, Status

POLICY = KeyPolicy(Capability.SILENT_OPERATIONS | Capability.HARDWARE_BACKED |
                   Capability.DEVICE_BOUND | Capability.NON_EXPORTABLE_KEY)
PAYLOAD = bytes(range(32))
AAD = b"cryptseal:test:silent-storage"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("probe", "create", "open", "delete"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    reference = args.directory / "storage.ref"
    record = args.directory / "record.cse"
    if args.command == "probe":
        print(SecureKey.probe(POLICY))
    elif args.command == "create":
        args.directory.mkdir(parents=True, exist_ok=False)
        with SecureKey.create(label="Silent storage test", policy=POLICY) as key:
            assert key.capabilities().satisfies(POLICY)
            assert key.capabilities().unavailable & Capability.USER_VERIFICATION_REQUIRED
            reference.write_bytes(key.reference())
            record.write_bytes(key.protect(PAYLOAD, aad=AAD))
        print("Created and encrypted without user verification")
    elif args.command == "open":
        with SecureKey.open(reference.read_bytes(), policy=POLICY) as key:
            assert key.unprotect(record.read_bytes(), aad=AAD) == PAYLOAD
        print("Reopened and decrypted without user verification")
    else:
        saved = reference.read_bytes()
        SecureKey.delete_reference(saved)
        SecureKey.delete_reference(saved)
        try:
            with SecureKey.open(saved, policy=POLICY):
                raise AssertionError("Deleted credential opened")
        except CryptsealError as error:
            assert error.status == Status.KEY_NOT_FOUND, error
        print("Deleted and confirmed absent")


if __name__ == "__main__":
    main()
