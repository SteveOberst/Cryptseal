"""Generate Python/JVM application APIs from the owning C++ API.

The C++ declarations define types, signatures, and defaults. Templates implement
the reviewed language mappings and ABI calls; unsupported changes fail closed.
JNAerator generates the separate JNA transport directly from the C ABI.
"""
import argparse
import json
from pathlib import Path
import re
import textwrap

import abi_transport
import cpp_api
from generate_abi_values import outputs as abi_outputs
from generation import DEFAULT_OUTPUT

ROOT = Path(__file__).resolve().parents[1]
JAVA = 'jvm/java/io/github/steveoberst/cryptseal/'
TEMPLATES = ROOT / 'tools/api_templates'
BANNER = 'Generated from the C++ API by tools/generate_api.py; do not edit.'
ALIASES = {'delete_credential': 'delete'}
PY_TYPES = {'std::string': 'str', 'std::string_view': 'str', 'std::uint32_t': 'int', 'std::uint64_t': 'int',
            'ByteView': 'bytes', 'ByteBuffer': 'bytes', 'void': 'None',
            'std::vector<KeyProvider>': 'list[KeyProvider]', 'bool': 'bool'}
JAVA_TYPES = {'std::string': 'String', 'std::string_view': 'String', 'std::uint32_t': 'int', 'std::uint64_t': 'long',
              'ByteView': 'byte[]', 'ByteBuffer': 'byte[]', 'void': 'void',
              'Capability': 'Set<Capability>', 'std::vector<KeyProvider>': 'java.util.List<KeyProvider>',
              'bool': 'boolean'}
DEFAULTS = {'KeyPolicy': ('KeyPolicy()', 'KeyPolicy.DEFAULT'),
            'Authentication': ('Authentication()', 'Authentication.automatic()'),
            'KeyProvider': ('KeyProvider()', 'KeyProvider.system()'),
            'OperationOptions': ('OperationOptions()', 'OperationOptions.DEFAULT'),
            'std::uint32_t': ('0', '0'), 'std::uint64_t': ('0', '0L'),
            'std::string_view': ('""', '""'), 'ByteView': ('b""', 'new byte[0]')}
VALUE_RECORDS = ('KeyPolicy', 'Capabilities', 'Preflight')


def language_type(name, language, known):
    mapping = PY_TYPES if language == 'py' else JAVA_TYPES
    if name in mapping: return mapping[name]
    if name in known: return name
    raise ValueError(f'Unsupported public C++ type: {name}')


def template(name, **tokens):
    text = (TEMPLATES/name).read_text(encoding='utf-8')
    for key, value in tokens.items(): text = text.replace('@'+key+'@', value)
    if re.search(r'@[A-Z_]+@', text): raise ValueError('Unresolved template token in '+name)
    return text


def method_bodies(name, language):
    file_name = name+'.'+language+'.methods' if language else name+'.methods'
    text = (TEMPLATES/file_name).read_text(encoding='utf-8')
    result = {}
    for match in re.finditer(r'^@@ ([^\n]+)\n(.*?)(?=^@@ |\Z)', text, re.S | re.M):
        spec, body = json.loads(match[1]), match[2].rstrip()
        if spec['name'] in result: raise ValueError('Duplicate method mapping: '+name)
        result[spec['name']] = (spec, body)
    return result


def render_methods(name, methods, language, known):
    mappings, result = method_bodies(name, language), []
    if mappings.keys() != {m['name'] for m in methods}:
        raise ValueError(f'Unmapped C++ methods: {name}: '+str(mappings.keys() ^ {m['name'] for m in methods}))
    for method in methods:
        spec, body = mappings[method['name']]
        actual = {'name': method['name'], 'return': method['return'], 'static': method['static'],
                  'types': [p['type'] for p in method['parameters']],
                  'defaults': [p['default'] for p in method['parameters']]}
        if spec != actual:
            raise ValueError(f'Review the language mapping for changed C++ signature: {name}::{method["name"]}')
        parameters = method['parameters']
        target = ALIASES.get(method['name'], method['name'])
        names = [p['name'] if language == 'py' else cpp_api.camel(p['name']) for p in parameters]
        for index, parameter in enumerate(names): body = body.replace('@arg'+str(index)+'@', parameter)
        if re.search(r'@arg\d+@', body): raise ValueError('Unresolved parameter in '+name+'::'+target)
        returned = language_type(method['return'], language, known)
        types = [language_type(p['type'], language, known) for p in parameters]
        if language == 'py':
            args = ['cls' if method['static'] else 'self']
            if method['static'] and method['return'] == name: returned = 'Self'
            keyword = False
            for index, (parameter, mapped) in enumerate(zip(parameters, types, strict=True)):
                if parameter['default'] and target != 'probe' and not keyword:
                    args.append('*'); keyword = True
                default = (' = '+DEFAULTS[parameter['type']][0]) if parameter['default'] else ''
                args.append(names[index]+': '+mapped+default)
            decoration = '    @classmethod\n' if method['static'] else ''
            result.append(decoration+'    def '+target+'('+', '.join(args)+') -> '+returned+':\n'+textwrap.indent(body, '        '))
        else:
            target = cpp_api.camel(target)
            prefix = 'public '+('static ' if method['static'] else '')+returned+' '+target
            args = ', '.join(t+' '+n for t,n in zip(types,names,strict=True))
            annotation = '    @Override\n' if target == 'close' else ''
            result.append(annotation+'    '+prefix+'('+args+') {\n'+textwrap.indent(body, '        ')+'\n    }')
            minimum = len(parameters)
            while minimum and parameters[minimum-1]['default']: minimum -= 1
            for count in range(minimum, len(parameters)):
                args = ', '.join(t+' '+n for t,n in zip(types[:count],names[:count],strict=True))
                call_args = names[:count]+[DEFAULTS[p['type']][1] for p in parameters[count:]]
                call = ('' if returned == 'void' else 'return ')+target+'('+', '.join(call_args)+');'
                result.append('    '+prefix+'('+args+') { '+call+' }')
            if target == 'create' and [p['type'] for p in parameters[:2]] == ['std::string_view', 'KeyPolicy']:
                result.append('    '+prefix+'(KeyPolicy policy) { return create("", policy); }')
    return '\n\n'.join(result)


def outputs(model=None):
    model = model or cpp_api.load()
    known = set(model['enums']) | set(model['records'])
    if set(model['enums']) != {'Status','Backend','Availability','Capability','SigningAlgorithm'}:
        raise ValueError('Review new or removed public C++ enums')
    records = {n:v for n,v in model['records'].items() if n != 'NativeError'}
    expected = {p.name.removesuffix('.py.in') for p in TEMPLATES.glob('*.py.in')}
    if records.keys() != expected:
        raise ValueError('Missing language mappings for C++ records: '+str(records.keys() ^ expected))
    error = model['records']['NativeError']
    if error['fields'] or {m['name'] for m in error['methods']} != {'status','native_detail'}:
        raise ValueError('Review changed C++ exception mapping')
    result = {}
    py = '# '+BANNER+'\nfrom __future__ import annotations\n\nfrom dataclasses import dataclass\nfrom enum import IntEnum, IntFlag\n\n'
    for name, members in model['enums'].items():
        base = 'IntFlag' if name == 'Capability' else 'IntEnum'
        py += f'class {name}({base}):\n'
        py += ''.join('    '+m['name']+' = '+str(m['value'])+'\n' for m in members)+'\n\n'
        if name not in ('Backend','Availability'):
            entries = ['    '+m['name']+'('+str(m['value'])+')' for m in members if name != 'Capability' or m['value'] != 0]
            if name == 'Status': entries.append('    UNKNOWN(-1)')
            result[JAVA+name+'.java'] = '// '+BANNER+'\n'+template(name+'.java.in', MEMBERS=',\n'.join(entries), FIELDS='')
    api = '# '+BANNER+'\nfrom __future__ import annotations\n\nimport ctypes as _ctypes\nfrom dataclasses import dataclass, field\nfrom typing import Self\n'
    api += 'from . import _abi_values as _values\nfrom ._model import (\n    '+', '.join([*model['enums'], *VALUE_RECORDS])+',\n)\nfrom ._runtime import (\n    _KeyHandle, _authentication, _bytes, _checked, _fido_devices,\n    _provider_path, _fail, _library, _policy, _report, _Report,\n)\n\n\n'
    for name, record in records.items():
        fields = record['fields']
        py_fields = '\n'.join('    '+f['name']+': '+language_type(f['type'],'py',known)+
                              (' = Capability(0)' if name == 'KeyPolicy' and f['name'] == 'required' else '') for f in fields)
        java_fields = ',\n    '.join(language_type(f['type'],'java',known)+' '+cpp_api.camel(f['name']) for f in fields)
        java_enums = {n.upper(): ',\n'.join('        '+m['name']+'('+str(m['value'])+')' for m in model['enums'][n])
                      for n in ('Backend','Availability')}
        result[JAVA+name+'.java'] = '// '+BANNER+'\n'+template(name+'.java.in', FIELDS=java_fields,
            METHODS=render_methods(name,record['methods'],'java',known), **java_enums)
        rendered = template(name+'.py.in', FIELDS=py_fields, METHODS=render_methods(name,record['methods'],'py',known))+'\n\n'
        if name in VALUE_RECORDS: py += rendered
        else: api += rendered
    result['python/cryptseal/_model.py'] = py.rstrip()+'\n'
    result['python/cryptseal/_api.py'] = api.rstrip()+'\n'
    result['python/cryptseal/_ctypes_api.py'] = abi_transport.ctypes_source()
    result['python/cryptseal/__init__.py'] = (
        '"""Protect desktop application data with platform-native user verification."""\n'
        '# '+BANNER+'\nfrom ._model import (\n    '+', '.join([*model['enums'], *VALUE_RECORDS])+',\n)\n'
        'from ._api import '+', '.join(n for n in records if n not in VALUE_RECORDS)+'\n'
        'from ._runtime import CryptsealError\n\n__all__ = '+repr([*model['enums'], *records, 'CryptsealError'])+'\n')
    methods = abi_transport.methods()
    def signature(method):
        return method['return']+' '+method['name']+'('+', '.join(t+' '+n for t,n in method['args'])+')'
    prefix = '// '+BANNER+'\npackage io.github.steveoberst.cryptseal'
    result[JAVA+'internal/NativeBindings.java'] = prefix+'.internal;\n\n/** Internal JNI/JNA transport contract. */\npublic interface NativeBindings {\n'+''.join('    '+signature(m)+';\n' for m in methods)+'}\n'
    declarations = '\n'.join('    static native '+signature(m)+';' for m in methods if m['name'] not in ('loaded','name'))
    result[JAVA+'Native.java'] = '// '+BANNER+'\n'+template('Native.java.in', DECLARATIONS=declarations)
    jni = prefix+';\n\nimport io.github.steveoberst.cryptseal.internal.NativeBindings;\n\nfinal class JniBindings implements NativeBindings {\n'
    for method in methods:
        args = ', '.join(n for _,n in method['args'])
        call = '"jni"' if method['name'] == 'name' else 'Native.'+method['name']+'('+args+')'
        jni += '    public '+signature(method)+' { '+('' if method['return']=='void' else 'return ')+call+'; }\n'
    result[JAVA+'JniBindings.java'] = jni+'}\n'
    jni_types = {'int': 'jint', 'long': 'jlong', 'boolean': 'jboolean', 'byte[]': 'jbyteArray',
                 'int[]': 'jintArray', 'String': 'jstring', 'String[]': 'jobjectArray', 'void': 'void'}
    entries = [{'name':'abiVersion', 'return':'int', 'args': []}]+[m for m in methods if m['name'] not in ('name','loaded')]
    bodies = method_bodies('jni', '')
    if bodies.keys() != {m['name'] for m in entries}:
        raise ValueError('JNI bridge omits C ABI transport methods')
    cpp = '// Generated from the C ABI by tools/generate_api.py; do not edit.\n#include "bindings_runtime.h"\n\nextern "C" {\n'
    for entry in entries:
        spec, body = bodies[entry['name']]
        if spec != {'name':entry['name'], 'return':entry['return'], 'types':[t for t,n in entry['args']]}:
            raise ValueError('Review changed JNI mapping: '+entry['name'])
        parameters = [('JNIEnv* env' if re.search(r'\benv\b',body) else 'JNIEnv*'), 'jclass']
        for index,(kind,name) in enumerate(entry['args']):
            argument = 'binding_argument_'+str(index)
            parameters.append(jni_types[kind]+' '+argument)
            body = body.replace('@arg'+str(index)+'@', argument)
        cpp += '\nJNIEXPORT '+jni_types[entry['return']]+' JNICALL Java_io_github_steveoberst_cryptseal_Native_'+entry['name']+'(\n    '+', '.join(parameters)+') {\n'+textwrap.indent(body,'    ')+'\n}\n'
    result['jni/bindings.cpp'] = cpp+'\n} // extern "C"\n'
    result.update(abi_outputs())
    for name in ('_runtime.py', '_native.py', 'py.typed'):
        result['python/cryptseal/'+name] = (ROOT/'python/src/cryptseal'/name).read_text(encoding='utf-8')
    return result


def generate(output_dir=DEFAULT_OUTPUT, model=None, check=False):
    stale = []
    root = Path(output_dir).resolve()
    model = model or cpp_api.load(cache=root/'cpp_api.json')
    generated = outputs(model)  # Validate every mapping before writing any file.
    manifest = root/'generated-files.json'
    previous = json.loads(manifest.read_text(encoding='utf-8')) if manifest.is_file() else []
    obsolete = []
    for name in previous:
        relative = Path(name)
        path = (root/relative).resolve()
        if (relative.is_absolute() or '..' in relative.parts or not relative.parts
                or relative.parts[0] not in {'python', 'jvm', 'jna', 'jni', 'native'}
                or not path.is_relative_to(root)):
            raise ValueError('Unsafe generated-file manifest entry: '+name)
        if name not in generated and path.is_file():
            obsolete.append(path)
    for name, content in generated.items():
        path = root/name
        if check:
            if not path.is_file() or path.read_text(encoding='utf-8') != content:
                stale.append(name)
        else:
            cpp_api.write_generated(path, content)
    if stale:
        raise ValueError('Stale generated output; run tools/generate_api.py:\n'+'\n'.join(stale))
    if check:
        if obsolete or previous != sorted(generated):
            raise ValueError('Stale generated-file manifest; run tools/generate_api.py')
    else:
        for path in obsolete:
            path.unlink()
        cpp_api.write_generated(manifest, json.dumps(sorted(generated), indent=2)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--output-dir', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--refresh-cpp', action='store_true', help='read C++ declarations with Clang, even if the snapshot is current')
    parser.add_argument('--clang', help='Clang executable (otherwise CRYPTSEAL_CLANG or auto-detection)')
    args = parser.parse_args()
    model = cpp_api.load(refresh=args.refresh_cpp, check=args.check, clang=args.clang,
                         cache=args.output_dir.resolve()/'cpp_api.json')
    generate(args.output_dir, model, args.check)


if __name__ == '__main__': main()
