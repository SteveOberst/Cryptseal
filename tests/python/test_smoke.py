import os
import unittest
from unittest.mock import patch

from cryptseal import (
    Availability,
    Capability,
    Capabilities,
    CryptsealError,
    Authentication,
    KeyProvider,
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

    def test_authentication_validation(self):
        for pin in (b"", b"bad\0pin", b"x" * 64):
            with self.subTest(pin_length=len(pin)), self.assertRaises(ValueError):
                Authentication.pin(pin)
        self.assertNotIn("123456", repr(Authentication.pin(b"123456")))

    def test_provider_discovery_and_policy_argument(self):
        providers = KeyProvider.discover()
        self.assertIsInstance(providers, list)
        self.assertIsInstance(providers[0], KeyProvider)
        self.assertEqual(providers[0].display_name(), "System authentication")
        self.assertFalse(providers[0].accepts_pin_input())
        self.assertFalse(hasattr(providers[0], "path"))
        with self.assertRaises(ValueError):
            SecureKey.create(provider=providers[0], policy=KeyPolicy(-1))
        pin = Authentication.pin(b"123456")
        for key_type in (SecureKey, SigningKey):
            with self.assertRaises(CryptsealError) as raised:
                key_type.create(provider=KeyProvider.system(), authentication=pin)
            self.assertEqual(raised.exception.status, Status.INVALID_ARGUMENT)

    def test_selected_provider_never_falls_back_to_system_signing(self):
        # Replace discovery only; use the real public selection/factory path.
        with patch("cryptseal._api._fido_devices", return_value=["test-device"]):
            provider = KeyProvider.discover()[1]
        self.assertTrue(provider.accepts_pin_input())
        self.assertNotIn("test-device", repr(provider))
        self.assertFalse(SigningKey.probe(provider=provider).can_create())
        for operation in (lambda: SigningKey.create(provider=provider),
                          lambda: SigningKey.open(b"reference", provider=provider)):
            with self.assertRaises(CryptsealError) as raised:
                operation()
            self.assertEqual(raised.exception.status, Status.UNSUPPORTED)
        for key_type in (SecureKey, SigningKey):
            with self.assertRaises(CryptsealError) as raised:
                key_type.probe(KeyPolicy(Capability(1 << 31)), provider)
            self.assertEqual(raised.exception.status, Status.INVALID_ARGUMENT)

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
            with self.assertRaises(CryptsealError) as raised:
                key.sign(b"approval:42", authentication=Authentication.pin(b"123456"))
            self.assertEqual(raised.exception.status, Status.INVALID_ARGUMENT)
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
