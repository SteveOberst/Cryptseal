"""Interactive Windows Hello integration checks using disposable credentials.

Run each command in a separate process. Keep the directory to repeat open and
verify after signing out or rebooting; this script never restarts Windows.
Only delete commands remove credentials. No plaintext or signature bytes are printed.
"""

import argparse
from pathlib import Path
import sys

from cryptseal import (
    Capability,
    CryptsealError,
    KeyPolicy,
    SecureKey,
    SigningAlgorithm,
    SigningKey,
    SigningPublicKey,
    Status,
)


PAYLOAD = b'{"api_token":"disposable-test-secret"}\x00\xff'
AAD = b"Cryptseal Hello integration / JSON configuration"
MESSAGE = b"Cryptseal separate signing integration\x00\xff"
POLICY = Capability.USER_VERIFICATION_REQUIRED


def expect(status, operation):
    try:
        value = operation()
    except CryptsealError as error:
        if error.status != status:
            raise
    else:
        if isinstance(value, (SecureKey, SigningKey)):
            value.close()
        raise AssertionError(f"Expected {status.name}")


def save(path, data):
    with path.open("xb") as output:
        output.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "create", "protect", "open", "negative", "cancel-open", "sign-create", "sign",
        "check-sign", "verify", "cancel-sign", "isolation", "delete",
        "delete-storage", "delete-signing",
    ))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--strict", action="store_true",
                        help="Require TPM hardware/device binding and non-exportable keys")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("This integration test requires Windows Hello")
    directory = args.directory
    policy = POLICY
    if args.strict:
        policy |= Capability.HARDWARE_BACKED | Capability.DEVICE_BOUND | Capability.NON_EXPORTABLE_KEY
    reference = directory / "storage.ref"
    record = directory / "python.cse"
    signing_reference = directory / "signing.ref"
    signature = directory / "message.sig"
    public_key = directory / "signing-public.der"
    algorithm = directory / "algorithm.txt"

    if args.command == "create":
        directory.mkdir(parents=True, exist_ok=True)
        with SecureKey.create(label="Cryptseal storage test", policy=KeyPolicy(policy)) as key:
            try:
                save(reference, key.reference())
            except BaseException:
                key.delete()
                raise
            print(key.capabilities())
    elif args.command == "sign-create":
        with SigningKey.create(label="Cryptseal signing test", policy=KeyPolicy(POLICY)) as key:
            try:
                save(signing_reference, key.reference())
            except BaseException:
                key.delete()
                raise
            save(public_key, key.public_key().export_der())
            save(algorithm, str(int(key.algorithm())).encode("ascii"))
            print(key.capabilities())
    elif args.command == "verify":
        kind = SigningAlgorithm(int(algorithm.read_text(encoding="ascii")))
        encoded_key = public_key.read_bytes()
        for path in (signature, directory / "jni.sig", directory / "jna.sig"):
            if path != signature and not path.exists():
                continue
            encoded_signature = path.read_bytes()
            assert SigningPublicKey.from_der(kind, encoded_key).verify(MESSAGE, encoded_signature)
            assert not SigningPublicKey.from_der(kind, encoded_key).verify(MESSAGE + b"changed", encoded_signature)
            altered = encoded_signature[:-1] + bytes([encoded_signature[-1] ^ 1])
            assert not SigningPublicKey.from_der(kind, encoded_key).verify(MESSAGE, altered)
    elif args.command == "isolation":
        expect(Status.INVALID_REFERENCE, lambda: SigningKey.open(reference.read_bytes()))
        expect(Status.INVALID_REFERENCE, lambda: SecureKey.open(signing_reference.read_bytes()))
    elif args.command in ("sign", "check-sign", "cancel-sign"):
        with SigningKey.open(signing_reference.read_bytes(), policy=KeyPolicy(POLICY)) as key:
            if args.command == "cancel-sign":
                expect(Status.CANCELLED, lambda: key.sign(MESSAGE))
            else:
                encoded_signature = key.sign(MESSAGE)
                assert key.public_key().verify(MESSAGE, encoded_signature)
                if args.command == "sign":
                    save(signature, encoded_signature)
    elif args.command in ("delete", "delete-storage", "delete-signing"):
        records = ((reference, SecureKey), (signing_reference, SigningKey))
        if args.command == "delete-storage":
            records = records[:1]
        elif args.command == "delete-signing":
            records = records[1:]
        for path, factory in records:
            if factory is SecureKey:
                factory.delete_reference(path.read_bytes())
            else:
                with factory.open(path.read_bytes(), policy=KeyPolicy(POLICY)) as key:
                    key.delete()
            expect(Status.KEY_NOT_FOUND, lambda: factory.open(path.read_bytes()))
    else:
        with SecureKey.open(reference.read_bytes(), policy=KeyPolicy(policy)) as key:
            if args.command == "protect":
                save(record, key.protect(PAYLOAD, aad=AAD))
            elif args.command == "open":
                assert key.unprotect(record.read_bytes(), aad=AAD) == PAYLOAD
            elif args.command == "cancel-open":
                expect(Status.CANCELLED, lambda: key.unprotect(record.read_bytes(), aad=AAD))
            else:
                encrypted = record.read_bytes()
                expect(Status.INVALID_CIPHERTEXT, lambda: key.unprotect(encrypted, aad=AAD + b"changed"))
                altered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
                expect(Status.INVALID_CIPHERTEXT, lambda: key.unprotect(altered, aad=AAD))
    print(f"PASS: {args.command}; no plaintext or signature bytes printed")


if __name__ == "__main__":
    try:
        main()
    except CryptsealError as error:
        print(f"FAIL: {error.status.name}; native=0x{error.native_detail:08x}", file=sys.stderr)
        raise
