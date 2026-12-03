from pathlib import Path
import argparse

from cryptseal import (
    Capability,
    KeyPolicy,
    SecureKey,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a protected key and run a round trip.")
    parser.add_argument("reference", nargs="?", help="new reference file (created exclusively)")
    args = parser.parse_args()
    report = SecureKey.probe().capabilities
    print(report)
    if args.reference is None:
        return
    reference = Path(args.reference)
    policy = Capability.USER_VERIFICATION_REQUIRED
    data = b"\x00demo\xff"
    with SecureKey.create(label="Demo vault", policy=KeyPolicy(policy)) as key:
        try:
            with reference.open("xb") as file:
                file.write(key.reference())
        except BaseException:
            try:
                key.delete()
            except Exception:
                pass
            raise
        ciphertext = key.protect(data, aad=b"demo")
    with SecureKey.open(reference.read_bytes(), policy=KeyPolicy(policy)) as key:
        assert key.unprotect(ciphertext, aad=b"demo") == data
    print("Round trip OK")


if __name__ == "__main__":
    main()
