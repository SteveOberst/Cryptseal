"""Run from an installed Cryptseal package with an attached FIDO2 authenticator."""

import argparse
from getpass import getpass
from pathlib import Path

from cryptseal import (
    Capability,
    FidoAuthentication,
    FidoDevice,
    KeyPolicy,
    SecureKey,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("list", "create", "protect", "unprotect"))
    parser.add_argument("--device", help="The exact path printed by list")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--pin", action="store_true", help="Prompt for the authenticator PIN without echo")
    args = parser.parse_args()
    devices = FidoDevice.discover()
    if args.command == "list":
        for device in devices:
            print(device.path, SecureKey.probe_fido(device).capabilities)
        return
    device = next((device for device in devices if device.path == args.device), None)
    if device is None or args.reference is None:
        parser.error("Select --device from list and supply --reference")
    pin = getpass("Authenticator PIN: ").encode("utf-8") if args.pin else b""
    authentication = (FidoAuthentication.with_pin(pin) if pin else
                      FidoAuthentication.built_in_uv())
    policy = Capability.USER_VERIFICATION_REQUIRED
    if args.command == "create":
        with SecureKey.create_fido(device, label="Demo vault",
                                   authentication=authentication,
                                   policy=KeyPolicy(policy)) as key:
            with args.reference.open("xb") as file:
                file.write(key.reference())
        return
    if args.input is None or args.output is None:
        parser.error("Supply --input and --output")
    with SecureKey.open_fido(device, args.reference.read_bytes(), policy=KeyPolicy(policy)) as key:
        operation = key.protect if args.command == "protect" else key.unprotect
        result = operation(args.input.read_bytes(), authentication=authentication)
        with args.output.open("xb") as file:
            file.write(result)


if __name__ == "__main__":
    main()
