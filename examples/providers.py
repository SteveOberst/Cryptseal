"""Protect files with an explicitly selected Cryptseal provider."""

import argparse
from getpass import getpass
from pathlib import Path

from cryptseal import (
    Capability,
    Authentication,
    KeyProvider,
    KeyPolicy,
    SecureKey,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("list", "create", "protect", "unprotect"))
    parser.add_argument("--provider", type=int, help="An index printed by list")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--pin", action="store_true", help="Prompt for the authenticator PIN without echo")
    args = parser.parse_args()
    providers = KeyProvider.discover()
    if args.command == "list":
        for index, provider in enumerate(providers):
            print(index, provider.display_name(),
                  SecureKey.probe(KeyPolicy(), provider).capabilities)
        return
    if (args.provider is None or not 0 <= args.provider < len(providers)
            or args.reference is None):
        parser.error("Select --provider from list and supply --reference")
    provider = providers[args.provider]
    if args.pin and not provider.accepts_pin_input():
        parser.error("This provider uses system authentication UI")
    pin = getpass("Authenticator PIN: ").encode("utf-8") if args.pin else b""
    authentication = (Authentication.pin(pin) if args.pin else
                      Authentication.automatic())
    policy = Capability.USER_VERIFICATION_REQUIRED
    if args.command == "create":
        with SecureKey.create(label="Demo vault", provider=provider,
                              authentication=authentication,
                              policy=KeyPolicy(policy)) as key:
            with args.reference.open("xb") as file:
                file.write(key.reference())
        return
    if args.input is None or args.output is None:
        parser.error("Supply --input and --output")
    with SecureKey.open(args.reference.read_bytes(), provider=provider,
                        policy=KeyPolicy(policy)) as key:
        operation = key.protect if args.command == "protect" else key.unprotect
        result = operation(args.input.read_bytes(), authentication=authentication)
        with args.output.open("xb") as file:
            file.write(result)


if __name__ == "__main__":
    main()
