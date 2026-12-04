"""Check export auditing on any host; native platform tools remain macOS-only."""
import importlib.util
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('macos_packages', Path(__file__).with_name('macos_packages.py'))
packages = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(packages)


class MacosExportAuditTests(unittest.TestCase):
    def test_native_tool_failures_preserve_the_diagnostic(self):
        error = subprocess.CalledProcessError(1, ['lipo'], output='unknown architecture flag')
        with patch.object(packages.subprocess, 'check_output', side_effect=error):
            with self.assertRaisesRegex(RuntimeError, 'unknown architecture flag'):
                packages.run('lipo', 'library.dylib', '-verify_arch', 'arm64')

    def test_simulation_is_rejected_before_native_package_tools_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'libcryptseal.dylib').write_bytes(b'CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE')
            with patch.object(packages, 'run', side_effect=AssertionError('Must reject before nm')):
                with self.assertRaisesRegex(RuntimeError, 'simulation in production package'):
                    packages.audit(directory)

    def test_feature_headers_supply_the_public_exports(self):
        exports = packages.required_exports()
        self.assertEqual(len(exports), 46)
        self.assertIn('_cs_probe_for_policy', exports)
        self.assertIn('_cs_key_delete_reference', exports)
        self.assertTrue({'_cs_abi_version', '_cs_protect', '_cs_fido_create',
                         '_cs_sign', '_cs_verify', '_cs_operation_create',
                         '_cs_operation_cancel', '_cs_operation_close',
                         '_cs_key_create_with_options', '_cs_protect_with_options',
                         '_cs_unprotect_with_options', '_cs_signing_key_create_with_options',
                         '_cs_sign_with_options'} <= exports)
        self.assertNotIn('_cs_mac_probe', exports)

    def test_export_audit_accepts_manifest_and_rejects_missing_function(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'libcryptseal.dylib').write_bytes(b'test')
            for missing in [False, True]:
                exports = packages.required_exports()
                if missing:
                    exports.remove('_cs_sign')

                def output(*arguments):
                    return '\n'.join(exports) if arguments[0] == 'nm' else ''

                with patch.object(packages, 'run', side_effect=output), patch('builtins.print'):
                    if missing:
                        with self.assertRaisesRegex(RuntimeError, '_cs_sign'):
                            packages.audit(directory)
                    else:
                        packages.audit(directory)


if __name__ == '__main__':
    unittest.main()
