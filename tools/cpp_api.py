"""Read the public C++ API with Clang and cache declarations under build/."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from generation import DEFAULT_OUTPUT

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = DEFAULT_OUTPUT / 'cpp_api.json'
SNAPSHOT_SCHEMA = 1


def write_generated(path, content):
    if path.is_file() and path.read_text(encoding='utf-8') == content:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         dir=path.parent, prefix='.'+path.name, suffix='.tmp',
                                         delete=False) as output:
            temporary = Path(output.name)
            output.write(content)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def header_digest(root=ROOT):
    manifest = (root / 'cmake/public-headers.txt').read_text(encoding='utf-8')
    digest = hashlib.sha256()
    names = {name for name in manifest.splitlines() if name and not name.startswith('#')}
    names.update(path.relative_to(root/'include/cryptseal').as_posix()
                 for path in (root/'include/cryptseal').rglob('*.hpp'))
    for name in sorted(names):
        digest.update(name.encode('utf-8') + b'\0')
        text = (root / 'include/cryptseal' / name).read_text(encoding='utf-8')
        digest.update(text.replace('\r\n', '\n').encode('utf-8') + b'\0')
    return digest.hexdigest()


def clang_command(override=None):
    selected = override or os.environ.get('CRYPTSEAL_CLANG') or shutil.which('clang++') or shutil.which('clang')
    if selected:
        return str(selected)
    if os.name == 'nt':
        vswhere = Path(os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) / 'Microsoft Visual Studio/Installer/vswhere.exe'
        if vswhere.is_file():
            found = subprocess.run([str(vswhere), '-latest', '-products', '*', '-find',
                                    'VC/Tools/Llvm/x64/bin/clang.exe'], check=True,
                                   capture_output=True, text=True).stdout.splitlines()
            if found:
                return found[0]
    raise RuntimeError('Clang is required after changing public headers. Install LLVM or set CRYPTSEAL_CLANG.')


def normalized_type(value):
    return re.sub(r'\bconst\s+|\s*&+$|(?<![\w:])cryptseal::', '', value).strip()


def empty_default(node):
    kind, children = node['kind'], node.get('inner', [])
    if kind == 'InitListExpr':
        return all(child['kind'] in ('CXXDefaultInitExpr', 'ImplicitValueInitExpr') for child in children)
    if kind == 'CXXConstructExpr':
        return not children and node.get('ctorType', {}).get('qualType', '').startswith('void ()')
    if kind in ('ExprWithCleanups', 'MaterializeTemporaryExpr', 'CXXBindTemporaryExpr', 'ImplicitCastExpr'):
        return len(children) == 1 and empty_default(children[0])
    return False


def parse_ast(text):
    decoder, position, declarations = json.JSONDecoder(), 0, []
    while position < len(text):
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            break
        node, position = decoder.raw_decode(text, position)
        if node.get('kind') == 'NamespaceDecl' and node.get('name') == 'cryptseal':
            declarations.extend(node.get('inner', []))
    enums, records = {}, {}
    for node in declarations:
        name, kind = node.get('name'), node.get('kind')
        if kind == 'EnumDecl':
            members = []
            for value in node.get('inner', []):
                if value.get('kind') == 'EnumConstantDecl':
                    expression, = value['inner']
                    members.append({'name': value['name'], 'value': int(expression['value'])})
            enums[name] = members
        elif kind == 'CXXRecordDecl' and node.get('completeDefinition'):
            fields, methods = [], []
            access = 'public' if node['tagUsed'] == 'struct' else 'private'
            for member in node.get('inner', []):
                if member.get('kind') == 'AccessSpecDecl':
                    access = member['access']
                if access != 'public' or member.get('isImplicit') or member.get('explicitlyDeleted'):
                    continue
                if member['kind'] == 'FieldDecl':
                    if name == 'KeyPolicy' and member['name'] == 'required':
                        initializer, = member.get('inner', [])
                        if initializer.get('referencedDecl', {}).get('name') != 'NONE':
                            raise ValueError('Review the language mapping for a changed KeyPolicy default')
                    fields.append({'name': member['name'], 'type': normalized_type(member['type']['qualType'])})
                elif member['kind'] == 'CXXMethodDecl':
                    if member['name'].startswith('operator'):
                        if member['name'] != 'operator=':
                            raise ValueError(f'Unsupported public operator: {name}::{member["name"]}')
                        continue  # C++ ownership maps to target-language handle ownership.
                    parameters = [{'name': parameter['name'],
                                   'type': normalized_type(parameter['type']['qualType']),
                                   'default': 'init' in parameter}
                                  for parameter in member.get('inner', []) if parameter['kind'] == 'ParmVarDecl']
                    for parameter in member.get('inner', []):
                        if parameter['kind'] == 'ParmVarDecl' and 'init' in parameter:
                            initializer, = [v for v in parameter['inner'] if not v['kind'].endswith('Attr')]
                            if not empty_default(initializer):
                                raise ValueError(f'Review nonempty C++ default argument: {name}::{member["name"]}')
                    methods.append({'name': member['name'],
                                    'return': normalized_type(member['type']['qualType'].split(' (', 1)[0]),
                                    'static': member.get('storageClass') == 'static', 'parameters': parameters})
            records[name] = {'fields': fields, 'methods': methods}
    if not enums or not records:
        raise ValueError('Clang returned no public Cryptseal declarations')
    return {'enums': enums, 'records': records}


def scan(clang=None):
    command = [clang_command(clang), '-std=c++20', '-x', 'c++', '-fsyntax-only',
               '-Wno-pragma-once-outside-header', '-I', str(ROOT / 'include'),
               '-Xclang', '-ast-dump=json', '-Xclang', '-ast-dump-filter=cryptseal',
               str(ROOT / 'include/cryptseal/cryptseal.hpp')]
    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8')
    if result.returncode:
        raise RuntimeError('Could not parse the public C++ API:\n' + result.stderr)
    return {'schema': SNAPSHOT_SCHEMA, 'header_sha256': header_digest(), **parse_ast(result.stdout)}


def load(*, refresh=False, check=False, clang=None, cache=SNAPSHOT):
    cache = Path(cache)
    existing = json.loads(cache.read_text(encoding='utf-8')) if cache.is_file() else None
    stale = (not existing or existing.get('schema') != SNAPSHOT_SCHEMA
             or existing.get('header_sha256') != header_digest())
    if check and stale:
        raise ValueError('C++ API snapshot is stale. Run python tools/generate_api.py --refresh-cpp.')
    if refresh or stale:
        current = scan(clang)
        if check:
            if current != existing:
                raise ValueError('C++ API snapshot differs from Clang. Run python tools/generate_api.py --refresh-cpp.')
        else:
            write_generated(cache, json.dumps(current, indent=2)+'\n')
        return current
    return existing


def camel(name):
    first, *rest = name.split('_')
    return first + ''.join(part.title() for part in rest)
