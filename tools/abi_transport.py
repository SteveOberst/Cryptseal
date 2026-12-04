"""Map the C ABI to the internal JVM transport (not the application API)."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
NAMES = {
    'cs_key_capabilities': 'report', 'cs_probe_for_policy': 'reportForPolicy',
    'cs_key_delete_reference': 'deleteReference', 'cs_fido_devices': 'fidoDevices',
    'cs_fido_probe_for_policy': 'fidoProbe', 'cs_fido_create': 'fidoCreate',
    'cs_fido_open': 'fidoOpen', 'cs_key_create_named': 'create', 'cs_key_open': 'open',
    'cs_key_reference': 'reference', 'cs_protect': 'protect', 'cs_unprotect': 'unprotect',
    'cs_protect_with_pin': 'protectWithPin', 'cs_unprotect_with_pin': 'unprotectWithPin',
    'cs_key_check_gate': 'checkGate', 'cs_key_delete': 'delete', 'cs_key_close': 'close',
    'cs_signing_key_capabilities': 'signingReport',
    'cs_signing_probe_for_policy': 'signingReportForPolicy',
    'cs_signing_key_delete_reference': 'signingDeleteReference',
    'cs_signing_public_key_validate': 'validateSigningPublicKey',
    'cs_signing_key_create': 'signingCreate', 'cs_signing_key_open': 'signingOpen',
    'cs_signing_key_algorithm': 'signingAlgorithm', 'cs_signing_key_reference': 'signingReference',
    'cs_signing_public_key': 'signingPublicKey', 'cs_sign': 'sign', 'cs_verify': 'verifySignature',
    'cs_signing_key_delete': 'signingDelete', 'cs_signing_key_close': 'signingClose',
    'cs_operation_create': 'operationCreate', 'cs_operation_cancel': 'operationCancel',
    'cs_operation_close': 'operationClose',
    'cs_key_create_with_options': 'createWithOptions',
    'cs_protect_with_options': 'protectWithOptions', 'cs_unprotect_with_options': 'unprotectWithOptions',
    'cs_signing_key_create_with_options': 'signingCreateWithOptions', 'cs_sign_with_options': 'signWithOptions',
}
OMITTED = {'cs_abi_version', 'cs_status_message', 'cs_last_native_detail', 'cs_buffer_free',
           'cs_probe', 'cs_key_create', 'cs_fido_probe', 'cs_signing_probe'}


def declarations():
    headers = '\n'.join((ROOT/'include/cryptseal'/p).read_text(encoding='utf-8')
                        for p in (ROOT/'cmake/public-headers.txt').read_text().splitlines() if p.endswith('.h'))
    headers = re.sub(r'/\*.*?\*/|//[^\n]*', '', headers, flags=re.S)
    result = {m[2]: (m[1].strip(), m[3].strip()) for m in re.finditer(
        r'CS_API\s+([^;]*?)\b(cs_\w+)\s*\(([^;]*?)\)\s*;', headers)}
    if result.keys() != NAMES.keys() | OMITTED:
        raise ValueError('Unmapped C ABI transport functions: '+str(result.keys() ^ (NAMES.keys() | OMITTED)))
    return result


def methods():
    functions = declarations()
    result = [{'return': 'String', 'name': 'name', 'args': []},
              {'return': 'boolean', 'name': 'loaded', 'args': []}]
    for symbol, name in NAMES.items():
        _, parameters = functions[symbol]
        args, returned = [], 'void'
        for parameter in parameters.split(','):
            match = re.fullmatch(r'\s*(.*?)\b(\w+)\s*', parameter)
            if not match:
                raise ValueError(f'Unsupported C parameter: {symbol}: {parameter}')
            kind, param = re.sub(r'\s+', '', match[1]), match[2]
            if kind == 'size_t':
                if not args or args[-1][0] != 'byte[]':
                    raise ValueError(f'Unexpected C length parameter: {symbol}: {parameter}')
                continue
            if param == 'out':
                returned = {'cs_capabilities*': 'int[]', 'cs_buffer*': 'byte[]',
                            'cs_key**': 'long', 'cs_signing_key**': 'long', 'cs_operation**': 'long',
                            'uint32_t*': 'int'}[kind]
                continue
            converted = {'constuint8_t*': 'byte[]', 'uint32_t': 'int', 'uint64_t': 'long',
                         'cs_operation*': 'long', 'constchar*': 'String',
                         'cs_key*': 'long', 'constcs_key*': 'long',
                         'cs_signing_key*': 'long', 'constcs_signing_key*': 'long'}[kind]
            renamed = {'key': 'handle', 'device_path': 'path', 'data': 'input', 'public_key': 'publicKey'}.get(param, param)
            args.append([converted, renamed])
        if symbol == 'cs_verify': returned = 'boolean'
        if symbol == 'cs_fido_devices': returned = 'String[]'
        result.append({'return': returned, 'name': name, 'args': args})
    return result


def ctypes_source():
    types = {'uint32_t': 'c.c_uint32', 'cs_status': 'c.c_uint32', 'size_t': 'c.c_size_t',
             'constchar*': 'c.c_char_p', 'constuint8_t*': 'c.c_char_p',
             'cs_key*': 'c.c_void_p', 'constcs_key*': 'c.c_void_p',
             'cs_signing_key*': 'c.c_void_p', 'constcs_signing_key*': 'c.c_void_p',
             'cs_key**': 'c.POINTER(c.c_void_p)', 'cs_signing_key**': 'c.POINTER(c.c_void_p)',
             'uint32_t*': 'c.POINTER(c.c_uint32)', 'cs_capabilities*': 'c.POINTER(Report)',
             'cs_buffer*': 'c.POINTER(Buffer)', 'void': 'None',
             'uint64_t': 'c.c_uint64', 'cs_operation*': 'c.c_void_p',
             'cs_operation**': 'c.POINTER(c.c_void_p)'}
    text = '# Generated from the C ABI by tools/generate_api.py; do not edit.\nimport ctypes as c\nfrom ._abi_values import CS_ABI_VERSION\n\n\ndef bind(lib, Report, Buffer):\n'
    for symbol,(returned,params) in declarations().items():
        args = []
        for parameter in params.split(',') if params != 'void' else ():
            match = re.fullmatch(r'\s*(.*?)\b(\w+)\s*', parameter)
            if not match: raise ValueError('Unsupported ctypes parameter: '+parameter)
            args.append(types[re.sub(r'\s+', '', match[1])])
        return_type = types[re.sub(r'\s+', '', returned)]
        text += f'    lib.{symbol}.restype = {return_type}\n'
        text += f'    lib.{symbol}.argtypes = [{", ".join(args)}]\n'
        if symbol == 'cs_abi_version':
            text += '    if lib.cs_abi_version() != CS_ABI_VERSION:\n        raise ImportError("Cryptseal ABI version mismatch")\n'
    return text
