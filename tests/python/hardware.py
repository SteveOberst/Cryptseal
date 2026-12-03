"""Interactive SDK check. Use only disposable keys and new output filenames."""

import argparse
from pathlib import Path

from cryptseal import (
    Capability,
    CryptsealError,
    KeyPolicy,
    SecureKey,
    Status,
)


PAYLOAD = b"\x00Cryptseal\xff"
AAD = b"Cryptseal cross-binding test v1"
POLICY = Capability.USER_VERIFICATION_REQUIRED


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("probe", "create", "protect", "unprotect", "gate", "negative", "delete"))
    parser.add_argument("reference", type=Path, nargs="?")
    parser.add_argument("envelope", type=Path, nargs="?")
    args = parser.parse_args()
    if args.command == "probe":
        print(SecureKey.probe().capabilities)
        return
    if args.reference is None:
        parser.error("Supply a disposable reference path")
    if args.command == "negative":
        reference = args.reference.read_bytes()

        def expect(status, operation):
            try:
                result = operation()
            except CryptsealError as error:
                if error.status != status:
                    raise
            else:
                if isinstance(result, SecureKey):
                    result.close()
                raise AssertionError(f"Expected {status.name}")

        for required in (Capability.HARDWARE_BACKED, Capability.DEVICE_BOUND,
                         Capability.FRESH_USER_VERIFICATION):
            expect(Status.SECURITY_POLICY, lambda: SecureKey.open(
                reference, policy=KeyPolicy(required)))
        altered_public_key = reference[:-1] + bytes([reference[-1] ^ 1])
        expect(Status.WRONG_KEY, lambda: SecureKey.open(altered_public_key))
        legacy = reference[:4] + b"\x01" + reference[5:]
        expect(Status.WRONG_KEY, lambda: SecureKey.open(legacy))
        # Replace one character of the unique random suffix; opening must not create it.
        name_size = int.from_bytes(reference[6:8], "big")
        missing = bytearray(reference)
        last_name_byte = 8 + name_size - 1
        missing[last_name_byte] = ord("0") if missing[last_name_byte] != ord("0") else ord("1")
        expect(Status.KEY_NOT_FOUND, lambda: SecureKey.open(bytes(missing)))
        with SecureKey.open(reference) as key:
            if not key.capabilities().unknown() & Capability.HARDWARE_BACKED:
                raise AssertionError("Unknown hardware backing was incorrectly promoted")
        print("PASS: strict policy, exact identity, legacy rejection, and missing-key behavior")
        return
    if args.command == "create":
        with SecureKey.create(label="Cryptseal SDK test vault", policy=KeyPolicy(POLICY)) as key:
            try:
                with args.reference.open("xb") as output:
                    output.write(key.reference())
            except BaseException:
                key.delete()
                raise
            print(key.capabilities())
        return
    with SecureKey.open(args.reference.read_bytes(), policy=KeyPolicy(POLICY)) as key:
        print(key.capabilities())
        if args.command == "gate":
            key.check_gate()
        elif args.command == "delete":
            key.delete()
        else:
            if args.envelope is None:
                parser.error("Supply a disposable envelope path")
            if args.command == "protect":
                sealed = key.protect(PAYLOAD, aad=AAD)
                with args.envelope.open("xb") as output:
                    output.write(sealed)
            else:
                if key.unprotect(args.envelope.read_bytes(), aad=AAD) != PAYLOAD:
                    raise AssertionError("Cross-binding payload mismatch")
        print("PASS")


if __name__ == "__main__":
    main()
