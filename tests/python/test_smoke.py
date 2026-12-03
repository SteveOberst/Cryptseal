import os
import unittest

from cryptseal import (
    Availability,
    Capability,
    Capabilities,
    CryptsealError,
    FidoAuthentication,
    FidoDevice,
    KeyPolicy,
    Preflight,
    SecureKey,
    SigningKey,
    SigningPublicKey,
    Status,
)


class NativeSmoke(unittest.TestCase):
    def test_preflight_distinguishes_candidate_and_enforced_policy(self):
        report = SecureKey.probe().capabilities
        assessed = Capabilities(report.backend, Availability.CANDIDATE, Status.OK,
                                Capability(0), Capability.HARDWARE_BACKED,
                                Capability(0), 0)
        policy = KeyPolicy(Capability.HARDWARE_BACKED)
        preflight = Preflight(policy, assessed)
        self.assertTrue(preflight.can_create())
        self.assertTrue(preflight.requires_key_assessment())
        self.assertFalse(assessed.satisfies(policy))
        unavailable = Capabilities(report.backend, Availability.UNAVAILABLE,
                                   Status.UNAVAILABLE, policy.required,
                                   Capability(0), Capability(0), 0)
        self.assertFalse(unavailable.satisfies(policy))
        self.assertFalse(Preflight(policy, unavailable).can_create())

    def test_fido_authentication_validation(self):
        for pin in (b"", b"bad\0pin", b"x" * 64):
            with self.subTest(pin_length=len(pin)), self.assertRaises(ValueError):
                FidoAuthentication.with_pin(pin)
        self.assertNotIn("123456", repr(FidoAuthentication.with_pin(b"123456")))

    def test_fido_discovery_and_policy_argument(self):
        devices = FidoDevice.discover()
        self.assertIsInstance(devices, list)
        self.assertTrue(all(isinstance(device, FidoDevice) for device in devices))
        self.assertTrue(all(device.path and isinstance(device.path, str) for device in devices))
        candidate = devices[0] if devices else FidoDevice("test-device")
        with self.assertRaises(ValueError):
            SecureKey.create_fido(candidate, policy=KeyPolicy(-1))
        with self.assertRaises(ValueError):
            SecureKey.open_fido(FidoDevice("bad\0path"), b"reference")

    def test_probe_and_error(self):
        report = SecureKey.probe().capabilities
        policy_report = SecureKey.probe(KeyPolicy(Capability.HARDWARE_BACKED)).capabilities
        self.assertIsInstance(policy_report, type(report))
        if report.availability != Availability.CANDIDATE:
            with self.assertRaises(CryptsealError) as raised:
                SecureKey.create()
            self.assertEqual(raised.exception.status, report.reason)

    @unittest.skipUnless(os.environ.get("CRYPTSEAL_TEST_FIXTURE") == "1", "requires test-only backend")
    def test_round_trip(self):
        with self.assertRaises(CryptsealError) as raised:
            SecureKey.create(policy=KeyPolicy(Capability.FRESH_USER_VERIFICATION))
        self.assertEqual(raised.exception.status, Status.SECURITY_POLICY)
        with self.assertRaises(CryptsealError) as raised:
            SecureKey.create(label="bad\nlabel")
        self.assertEqual(raised.exception.status, Status.INVALID_ARGUMENT)
        with self.assertRaises(CryptsealError) as raised:
            SecureKey.create(label="x" * 65)
        self.assertEqual(raised.exception.status, Status.LIMIT_EXCEEDED)
        data, aad = b"\x00demo\xff", b"\x00context"
        with SecureKey.create(label="Tresor für Tests") as key:
            reference = key.reference()
            ciphertext = key.protect(data, aad=aad)
            self.assertNotEqual(ciphertext, key.protect(data, aad=aad))
        with self.assertRaises(ValueError):
            key.reference()

        with SecureKey.open(reference) as key, SecureKey.create() as wrong:
            self.assertEqual(key.unprotect(ciphertext, aad=aad), data)
            self.assertEqual(key.unprotect(key.protect(b"")), b"")
            for operation, status in (
                (lambda: wrong.unprotect(ciphertext, aad=aad), Status.WRONG_KEY),
                (lambda: key.unprotect(ciphertext), Status.INVALID_CIPHERTEXT),
                (lambda: key.unprotect(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), aad=aad),
                 Status.INVALID_CIPHERTEXT),
                (key.check_gate, Status.INCONCLUSIVE),
                (key.delete, Status.UNSUPPORTED),
            ):
                with self.assertRaises(CryptsealError) as raised:
                    operation()
                self.assertEqual(raised.exception.status, status)
        key.close()
        self.assertFalse(key.is_open())

    @unittest.skipUnless(os.environ.get("CRYPTSEAL_TEST_FIXTURE") == "1", "requires test-only backend")
    def test_signing_and_purpose_isolation(self):
        self.assertEqual(SigningKey.probe().capabilities.availability, Availability.CANDIDATE)
        with SigningKey.create(label="Signing test") as key:
            self.assertTrue(key.is_open())
            reference, public_key = key.reference(), key.public_key()
            algorithm = key.algorithm()
            self.assertEqual(public_key.algorithm(), algorithm)
            self.assertEqual(SigningPublicKey.from_der(algorithm, public_key.export_der()), public_key)
            with self.assertRaises(CryptsealError):
                SigningPublicKey.from_der(algorithm, b"invalid DER")
            signature = key.sign(b"approval:42")
            self.assertTrue(public_key.verify(b"approval:42", signature))
            self.assertFalse(public_key.verify(b"approval:43", signature))
            self.assertFalse(public_key.verify(b"approval:42", signature[:-1]))
            self.assertTrue(public_key.verify(b"", key.sign(b"")))
        with self.assertRaises(ValueError):
            key.sign(b"closed")
        with SigningKey.open(reference) as reopened:
            self.assertTrue(public_key.verify(b"again", reopened.sign(b"again")))
        with self.assertRaises(CryptsealError):
            SecureKey.open(reference)
        with self.assertRaises(CryptsealError) as raised:
            SigningKey.delete_reference(reference)
        self.assertEqual(raised.exception.status, Status.UNSUPPORTED)
        with self.assertRaises(CryptsealError) as raised:
            SecureKey.delete_reference(reference)
        self.assertEqual(raised.exception.status, Status.INVALID_REFERENCE)
        with SecureKey.create() as storage:
            with self.assertRaises(CryptsealError) as raised:
                SigningKey.open(storage.reference())
            self.assertEqual(raised.exception.status, Status.INVALID_REFERENCE)
        with self.assertRaises(CryptsealError) as raised:
            SigningKey.create(policy=KeyPolicy(Capability.HARDWARE_BACKED))
        self.assertEqual(raised.exception.status, Status.SECURITY_POLICY)
