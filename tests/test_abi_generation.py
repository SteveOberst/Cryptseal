"""Fail closed when the bounded binding extractor sees an unfamiliar contract."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from generate_abi_values import ROOT, contract, integer, outputs
from generate_jna import signatures, java_command
from unittest.mock import patch
from generate_api import outputs as api_outputs, generate
from cpp_api import load as cpp_contract, header_digest, normalized_type
from copy import deepcopy
import json


class AbiGenerationTests(unittest.TestCase):
    def test_clang_namespace_spelling_is_normalized(self):
        self.assertEqual(normalized_type('cryptseal::Capability'), 'Capability')
        self.assertEqual(normalized_type('const cryptseal::KeyPolicy &'), 'KeyPolicy')
        self.assertEqual(normalized_type('std::vector<cryptseal::KeyProvider>'), 'std::vector<KeyProvider>')
        self.assertEqual(normalized_type('other::cryptseal::Capability'), 'other::cryptseal::Capability')

    def test_jnaerator_jvm_can_be_selected_independently(self):
        with patch.dict('os.environ', {'CRYPTSEAL_JNAERATOR_JAVA': '/generator/java'}):
            self.assertEqual(java_command(), '/generator/java')
            self.assertEqual(java_command('/explicit/java'), '/explicit/java')

    def test_integer_contract(self):
        self.assertEqual(integer('(CS_LIMIT + 2u) * 1024u', {'CS_LIMIT': 64}), 67584)
        self.assertEqual(integer('1u << 12', {}), 4096)
        for expression in ['call()', 'unknown + 1', '1 / 2', '-1', '1 << 32']:
            with self.subTest(expression=expression), self.assertRaises((ValueError, SyntaxError)):
                integer(expression, {})

    def test_build_generation_is_reproducible(self):
        model = cpp_contract()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            generate(output, model)
            generate(output, model, check=True)
            for name, content in api_outputs(model).items():
                self.assertFalse(name.startswith(('python/src/', 'jvm/src/', 'tests/native/')))
                if name.endswith('.py'):
                    compile(content, name, 'exec')
            damaged = output/'python/cryptseal/_model.py'
            damaged.write_text('stale')
            with self.assertRaisesRegex(ValueError, 'Stale generated output'):
                generate(output, model, check=True)

    def test_new_cpp_methods_require_a_reviewed_language_mapping(self):
        model = deepcopy(cpp_contract())
        model['records']['SecureKey']['methods'].append({
            'name': 'unexpected_operation', 'return': 'void', 'static': False, 'parameters': []})
        with self.assertRaisesRegex(ValueError, r'Unmapped C\+\+ methods'):
            api_outputs(model)

    def test_changed_cpp_signature_is_not_silently_exposed(self):
        model = deepcopy(cpp_contract())
        method = next(m for m in model['records']['SigningKey']['methods'] if m['name'] == 'sign')
        method['parameters'][0]['type'] = 'std::string_view'
        with self.assertRaisesRegex(ValueError, r'changed C\+\+ signature'):
            api_outputs(model)

    def test_snapshot_digest_covers_cpp_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'cmake').mkdir()
            (root/'cmake/public-headers.txt').write_text('abi.h\n')
            (root/'include/cryptseal').mkdir(parents=True)
            (root/'include/cryptseal/abi.h').write_text('C ABI')
            cpp = root/'include/cryptseal/api.hpp'
            cpp.write_text('C++ API')
            before = header_digest(root)
            cpp.write_text('Changed C++ API')
            self.assertNotEqual(header_digest(root), before)

    def test_removed_generated_files_do_not_remain_in_builds(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            model = cpp_contract()
            generate(output, model)
            old = output/'jvm/java/Obsolete.java'
            old.parent.mkdir(parents=True, exist_ok=True)
            old.write_text('// obsolete generated class')
            manifest = output/'generated-files.json'
            names = json.loads(manifest.read_text()) + ['jvm/java/Obsolete.java']
            manifest.write_text(json.dumps(names))
            generate(output, model)
            self.assertFalse(old.exists())
            manifest.write_text(json.dumps(['../unrelated.txt']))
            with self.assertRaisesRegex(ValueError, 'Unsafe generated-file manifest'):
                generate(output, model)

    def test_unknown_field_type_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ['types/common.h', 'abi/signing.h']:
                path = root / 'include/cryptseal' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text((ROOT / 'include/cryptseal' / name).read_text().replace(
                    'uint32_t native_detail;', 'uint64_t native_detail;'))
            with self.assertRaisesRegex(ValueError, 'Unsupported capability field'):
                contract(root)

    def test_pointer_indirection_and_size_t(self):
        actual = signatures()
        self.assertEqual(actual['cs_key_create'], ('int', ['int', 'PointerByReference']))
        self.assertEqual(actual['cs_key_close'], ('void', ['Pointer']))
        self.assertEqual(actual['cs_sign'], ('int', ['Pointer', 'Pointer', 'long', 'cs_buffer']))
        self.assertEqual(actual['cs_signing_key_algorithm'], ('int', ['Pointer', 'IntByReference']))


if __name__ == '__main__':
    unittest.main()
