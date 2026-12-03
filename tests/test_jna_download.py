"""Verify generator downloads remain pinned when a repository endpoint fails."""
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import generate_jna


class GeneratorDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.destination = Path(self.temporary.name) / generate_jna.JAR_NAME
        self.payload = b'pinned generator test bytes'
        self.enterContext(patch.object(generate_jna, 'DESTINATION', self.destination))
        digest = hashlib.sha256(self.payload).hexdigest()
        self.enterContext(patch.object(generate_jna, 'pinned_hash', return_value=digest))

    def test_primary_404_uses_the_second_central_endpoint(self):
        missing = urllib.error.HTTPError(generate_jna.JAR_URLS[0], 404,
                                         'Not Found', {}, None)
        with patch.object(generate_jna.urllib.request, 'urlopen',
                          side_effect=[missing, io.BytesIO(self.payload)]) as fetch:
            self.assertEqual(generate_jna.ensure_generator(), self.destination)
        self.assertEqual(fetch.call_args_list[0].args, (generate_jna.JAR_URLS[0],))
        self.assertEqual(fetch.call_args_list[1].args, (generate_jna.JAR_URLS[1],))
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertEqual(list(self.destination.parent.glob('*.part')), [])

    def test_corrupt_content_is_rejected_without_fallback_or_promotion(self):
        with patch.object(generate_jna.urllib.request, 'urlopen',
                          return_value=io.BytesIO(b'altered bytes')) as fetch:
            with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
                generate_jna.ensure_generator()
        fetch.assert_called_once()
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.destination.parent.glob('*.part')), [])

    def test_all_network_failures_identify_the_endpoints_and_leave_no_output(self):
        with patch.object(generate_jna.urllib.request, 'urlopen',
                          side_effect=[urllib.error.URLError('unavailable'),
                                       TimeoutError('timed out')]):
            with self.assertRaises(RuntimeError) as caught:
                generate_jna.ensure_generator()
        for url in generate_jna.JAR_URLS:
            self.assertIn(url, str(caught.exception))
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.destination.parent.glob('*.part')), [])

    def test_valid_cached_generator_needs_no_network(self):
        self.destination.write_bytes(self.payload)
        with patch.object(generate_jna.urllib.request, 'urlopen') as fetch:
            self.assertEqual(generate_jna.ensure_generator(), self.destination)
        fetch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
