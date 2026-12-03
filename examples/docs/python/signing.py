import sys
from cryptseal import (
    SigningAlgorithm,
    SigningKey,
    SigningPublicKey,
)
from example_files import read, write_new, require_absent

def main():
    mode = sys.argv[1]
    if mode == "init":
        require_absent("signing.ref", "public.der", "algorithm.txt")
        # region enroll
        with SigningKey.create(label="My app signing") as key:
            write_new("signing.ref", key.reference())
            write_new("public.der", key.public_key().export_der())
            write_new("algorithm.txt", str(int(key.algorithm())).encode())
        # endregion enroll
        print("Signing credential saved")
    elif mode == "sign":
        require_absent("message.bin", "signature.bin")
        # region sign
        with SigningKey.open(read("signing.ref")) as key:
            message = b"approval:invoice-42:sequence-1"
            signature = key.sign(message)
            write_new("message.bin", message)
            write_new("signature.bin", signature)
        # endregion sign
        print("Message signed")
    elif mode == "verify":
        # region verify
        # public.der and algorithm.txt must arrive through a trusted channel.
        algorithm = SigningAlgorithm(int(read("algorithm.txt")))
        public_key = SigningPublicKey.from_der(algorithm, read("public.der"))
        valid = public_key.verify(read("message.bin"), read("signature.bin"))
        if not valid:
            raise RuntimeError("Signature rejected")
        print("Signature valid")
        # endregion verify
    else:
        raise ValueError("Use init/sign/verify")

if __name__ == "__main__":
    main()
