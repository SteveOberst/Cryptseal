"""Exercise the real macOS composition with its isolated software key provider.

This never substitutes a provider in a production library. The selected dylib
must contain the fixture marker before it can be loaded in a child process.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MARKER = b'CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE'
PAYLOAD = b'{"secret":"simulated-only"}\x00\xff'
AAD = b'app:macos-simulation\x00v1'


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def expect(operation, expected):
    from cryptseal import (
        CryptsealError,
    )
    try:
        operation()
    except CryptsealError as error:
        check(error.status == expected, f'Expected {expected}, got {error.status}')
    else:
        raise AssertionError(f'Operation succeeded instead of {expected}')


def worker(action, work, expected):
    from cryptseal import (
        Availability,
        Backend,
        Capability,
        KeyPolicy,
        SecureKey,
        SigningAlgorithm,
        SigningKey,
        SigningPublicKey,
        Status,
    )
    required = Capability.HARDWARE_BACKED | Capability.DEVICE_BOUND | Capability.USER_VERIFICATION_REQUIRED
    storage = lambda: SecureKey.open((work / 'storage.ref').read_bytes(), policy=KeyPolicy(required))
    signing = lambda: SigningKey.open((work / 'signing.ref').read_bytes(), policy=KeyPolicy(required))
    expected = Status[expected] if expected else None
    if action == 'probe':
        for report in (SecureKey.probe(KeyPolicy(required)).capabilities, SigningKey.probe().capabilities):
            check(report.backend == Backend.SECURE_ENCLAVE, 'Wrong simulated backend')
            check(report.availability == Availability.CANDIDATE, 'Simulation not available')
            check(report.satisfies(KeyPolicy(required)), 'Requested properties missing in modeled report')
        check(SecureKey.probe(KeyPolicy(Capability.FRESH_USER_VERIFICATION)).capabilities.reason == Status.SECURITY_POLICY,
              'Simulation must not add an unsupported freshness guarantee')
        return
    if action == 'unavailable':
        for report in (SecureKey.probe().capabilities, SigningKey.probe().capabilities):
            check(report.availability == Availability.UNAVAILABLE, 'Expected unavailable probe')
            check(report.reason == expected, 'Expected typed native unavailable status')
        return
    if action == 'silent-init':
        policy = KeyPolicy((required & ~Capability.USER_VERIFICATION_REQUIRED)
                           | Capability.SILENT_OPERATIONS)
        with SecureKey.create(policy=policy) as key:
            check(key.capabilities().satisfies(policy), 'Silent key cannot satisfy policy')
            (work / 'silent.ref').write_bytes(key.reference())
            (work / 'silent.cse').write_bytes(key.protect(PAYLOAD, aad=AAD))
        return
    if action == 'silent-open':
        policy = KeyPolicy(Capability.SILENT_OPERATIONS | Capability.DEVICE_BOUND)
        with SecureKey.open((work / 'silent.ref').read_bytes(), policy=policy) as key:
            check(key.unprotect((work / 'silent.cse').read_bytes(), aad=AAD) == PAYLOAD,
                  'Reopened silent payload differs')
        expect(lambda: SecureKey.open((work / 'storage.ref').read_bytes(), policy=policy),
               Status.SECURITY_POLICY)
        expect(lambda: SecureKey.delete_reference((work / 'silent.ref').read_bytes()),
               Status.UNSUPPORTED)
        return
    if action == 'create-error':
        expect(lambda: SecureKey.create(policy=KeyPolicy(required)), expected)
        expect(lambda: SigningKey.create(policy=KeyPolicy(required)), expected)
        return
    if action == 'init':
        with SecureKey.create(label='Simulierter Tresor', policy=KeyPolicy(required)) as key:
            (work / 'storage.ref').write_bytes(key.reference())
            (work / 'record.cse').write_bytes(key.protect(PAYLOAD, aad=AAD))
        with SigningKey.create(label='Simulated signing', policy=KeyPolicy(required)) as key:
            check(key.algorithm() == SigningAlgorithm.ECDSA_P256_SHA256, 'Expected macOS P-256 signing')
            (work / 'signing.ref').write_bytes(key.reference())
            (work / 'public.der').write_bytes(key.public_key().export_der())
        return
    if action == 'open':
        expect(lambda: storage().close(), expected)
        expect(lambda: signing().close(), expected)
        return
    if action == 'decrypt':
        with storage() as key:
            operation = lambda: key.unprotect((work / 'record.cse').read_bytes(), aad=AAD)
            if expected:
                expect(operation, expected)
            else:
                check(operation() == PAYLOAD, 'Persisted payload differs')
        return
    if action == 'sign':
        with signing() as key:
            if expected:
                expect(lambda: key.sign(PAYLOAD), expected)
            else:
                signature = key.sign(PAYLOAD)
                (work / 'signature.bin').write_bytes(signature)
                check(key.public_key().verify(PAYLOAD, signature), 'Bad signature')
                check(not key.public_key().verify(PAYLOAD + b'x', signature),
                      'Changed message verified')
                check(key.public_key().verify(b'', key.sign(b'')),
                      'Empty message signature failed')
        return
    if action == 'verify':
        check(SigningPublicKey.from_der(SigningAlgorithm.ECDSA_P256_SHA256, (work / 'public.der').read_bytes()).verify(PAYLOAD, (work / 'signature.bin').read_bytes()), 'Offline verification failed')
        return
    if action == 'gate':
        with storage() as key:
            key.check_gate()
            os.environ['CRYPTSEAL_TEST_MACOS_AUTH'] = 'silent-success'
            expect(key.check_gate, Status.SECURITY_POLICY)
        return
    if action == 'invalidate-open':
        with storage() as key, signing() as signer:
            os.environ['CRYPTSEAL_TEST_MACOS_BIOMETRY_SET'] = 'changed-after-open'
            expect(lambda: key.unprotect((work / 'record.cse').read_bytes(), aad=AAD),
                   Status.KEY_INACCESSIBLE)
            expect(lambda: signer.sign(PAYLOAD), Status.KEY_INACCESSIBLE)
        return
    if action == 'negative':
        with storage() as key, SecureKey.create() as wrong:
            record = (work / 'record.cse').read_bytes()
            expect(lambda: key.unprotect(record, aad=AAD + b'x'), Status.INVALID_CIPHERTEXT)
            changed = record[:-1] + bytes([record[-1] ^ 1])
            expect(lambda: key.unprotect(changed, aad=AAD), Status.INVALID_CIPHERTEXT)
            expect(lambda: wrong.unprotect(record, aad=AAD), Status.WRONG_KEY)
            check(key.unprotect(key.protect(b'')) == b'', 'Empty record failed')
            expect(key.delete, Status.UNSUPPORTED)
        expect(lambda: SigningKey.open((work / 'storage.ref').read_bytes()), Status.INVALID_REFERENCE)
        expect(lambda: SecureKey.open((work / 'signing.ref').read_bytes()), Status.INVALID_REFERENCE)
        return
    if action == 'malformed':
        # Mac capsule starts after the CSE1 backend, reference digest and nonce.
        record = bytearray((work / 'record.cse').read_bytes())
        record[5 + 32 + 12] = 0  # Invalid X9.63 point, before private-key access.
        with storage() as key:
            expect(lambda: key.unprotect(bytes(record), aad=AAD), Status.INVALID_CIPHERTEXT)
        return
    if action == 'raw-denied':
        from cryptseal._native import Buffer, library
        lib = library()
        reference = (work / 'storage.ref').read_bytes()
        handle = ctypes.c_void_p()
        check(lib.cs_key_open(reference, len(reference), int(required), ctypes.byref(handle)) == Status.OK,
              'Raw ABI open failed')
        output = Buffer(1, 123)
        try:
            record = (work / 'record.cse').read_bytes()
            result = lib.cs_unprotect(handle, record, len(record), AAD, len(AAD), ctypes.byref(output))
            check(result == expected, 'Raw ABI returned wrong failure')
            check(not output.data and output.size == 0, 'Failure exposed an output buffer')
        finally:
            lib.cs_key_close(handle)
        signing_reference = (work / 'signing.ref').read_bytes()
        check(lib.cs_signing_key_open(signing_reference, len(signing_reference), int(required),
                                      ctypes.byref(handle)) == Status.OK, 'Raw signing open failed')
        output = Buffer(1, 123)
        try:
            result = lib.cs_sign(handle, PAYLOAD, len(PAYLOAD), ctypes.byref(output))
            check(result == expected, 'Raw signing returned wrong failure')
            check(not output.data and output.size == 0, 'Failed signing exposed output')
        finally:
            lib.cs_signing_key_close(handle)
        return
    raise ValueError(f'Unknown worker action: {action}')


def events(state):
    path = state / 'events.jsonl'
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def private_events(rows):
    return [row for row in rows if row['operation'].startswith('private-')]


def stage_library(library, work):
    if MARKER not in library.read_bytes():
        raise ValueError('Refusing to load a library without the test-fixture marker')
    package = work / 'python-sdk' / 'cryptseal'
    sys.path.insert(0, str(ROOT/'tools'))
    from generate_api import generate
    generated = ROOT/'build/generated'
    generate(generated)
    shutil.copytree(generated / 'python/cryptseal', package,
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    shutil.copyfile(library, package / 'libcryptseal.dylib')
    return package.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path)
    parser.add_argument('--native-bin', type=Path)
    parser.add_argument('--jar', type=Path)
    parser.add_argument('--kotlin-compiler-dir', type=Path)
    parser.add_argument('--jna-classpath')
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--worker', help=argparse.SUPPRESS)
    parser.add_argument('--expected', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker, args.work, args.expected)
        return
    if sys.platform != 'darwin':
        parser.error('This suite requires macOS and real Apple CryptoKit')
    if not args.library:
        parser.error('--library is required')
    if args.jar and not args.kotlin_compiler_dir:
        parser.error('--jar requires --kotlin-compiler-dir')
    args.work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run-', dir=args.work.resolve()))
    package = stage_library(args.library.resolve(), work)
    state = work / 'device'
    env = {k: v for k, v in os.environ.items() if not k.startswith('CRYPTSEAL_TEST_MACOS_')}
    env.update(PYTHONPATH=str(package), PYTHONDONTWRITEBYTECODE='1',
               CRYPTSEAL_TEST_MACOS_STATE=str(state))

    def run(action, expected=None, no_private=False, no_auth=False, **settings):
        child_env = dict(env)
        child_env.update({'CRYPTSEAL_TEST_MACOS_' + key: value for key, value in settings.items()})
        event_state = Path(child_env['CRYPTSEAL_TEST_MACOS_STATE'])
        before = len(events(event_state))
        command = [sys.executable, str(Path(__file__).resolve()), '--worker', action, '--work', str(work)]
        if expected:
            command += ['--expected', expected]
        result = subprocess.run(command, env=child_env, text=True, capture_output=True, timeout=30)
        check(result.returncode == 0, f'{action} {settings}\n{result.stdout}{result.stderr}')
        added = events(event_state)[before:]
        if no_private:
            check(not private_events(added), f'Private operation after denial in {action}')
        if no_auth:
            check(not [row for row in added if row['operation'].endswith('-auth')],
                  f'Unexpected authentication in {action}')
        print(f'PASS {action} {settings}', flush=True)

    run('probe', no_auth=True)
    for availability, status in [('no-enclave', 'SECURE_ENCLAVE_MISSING'),
                                 ('not-enrolled', 'BIOMETRY_NOT_ENROLLED'),
                                 ('lockout', 'AUTHENTICATOR_LOCKED'),
                                 ('no-touch-id', 'UNAVAILABLE')]:
        run('unavailable', status, AVAILABILITY=availability, no_auth=True)
    run('init', no_private=True, no_auth=True)
    check(len(list(state.glob('*.simkey'))) == 2, 'Expected two persistent software keys')
    run('silent-init', AVAILABILITY='not-enrolled', no_auth=True)
    run('silent-open', AVAILABILITY='not-enrolled', BIOMETRY_SET='set-b', no_auth=True)
    run('decrypt')
    run('sign')
    run('verify', no_private=True, no_auth=True)
    run('gate')
    run('negative')
    run('malformed', no_private=True)
    run('invalidate-open', no_private=True)
    for mode, status in [('cancel', 'CANCELLED'), ('system-cancel', 'CANCELLED'),
                         ('deny', 'AUTH_FAILED'), ('lockout', 'AUTHENTICATOR_LOCKED'),
                         ('unavailable', 'UNAVAILABLE'), ('not-enrolled', 'BIOMETRY_NOT_ENROLLED'),
                         ('unknown', 'KEY_INACCESSIBLE')]:
        run('decrypt', status, AUTH=mode, no_private=True)
        run('sign', status, AUTH=mode, no_private=True)
    run('raw-denied', 'CANCELLED', AUTH='cancel', no_private=True)
    run('open', 'SECURITY_POLICY', AUTH='silent-success')
    run('open', 'KEY_INACCESSIBLE', DEVICE='device-b', no_private=True, no_auth=True)
    run('open', 'KEY_INACCESSIBLE', BIOMETRY_SET='set-b', no_private=True, no_auth=True)
    count = len(list(state.glob('*.simkey')))
    run('create-error', 'CANCELLED', CREATE_ERROR='cancel', no_private=True, no_auth=True)
    check(len(list(state.glob('*.simkey'))) == count, 'Canceled creation left a key')
    check(private_events(events(state)), 'No real software private operations were observed')
    operations = {event['operation'] for event in events(state)}
    check({'api-can-evaluate-policy', 'api-create-agreement', 'api-load-agreement',
           'api-create-signing', 'api-load-signing', 'private-agreement', 'private-sign'} <= operations,
          'The native adapter did not exercise every required simulated Apple API')
    for event in events(state):
        if 'silent' in event:
            check(event['reuse'] == 0 and event['fallback'] == '' and event['reason'],
                  f'Unexpected authentication context: {event}')

    # Missing key files must fail without falling back or creating replacements.
    empty_state = work / 'missing-keys'
    saved = env['CRYPTSEAL_TEST_MACOS_STATE']
    env['CRYPTSEAL_TEST_MACOS_STATE'] = str(empty_state)
    run('open', 'KEY_INACCESSIBLE', no_private=True)
    check(not list(empty_state.glob('*.simkey')), 'Open recreated missing keys')
    env['CRYPTSEAL_TEST_MACOS_STATE'] = saved

    if args.native_bin or args.jar:
        command = [sys.executable, str(ROOT / 'tests/run_doc_examples.py'),
                   '--work', str(work / 'examples'), '--fixture-library', str(args.library.resolve()),
                   '--python-package', str(package)]
        if args.native_bin:
            command += ['--native-bin', str(args.native_bin.resolve())]
        if args.jar:
            command += ['--jar', str(args.jar.resolve()),
                        '--kotlin-compiler-dir', str(args.kotlin_compiler_dir.resolve())]
        if args.jna_classpath:
            command += ['--jna-classpath', args.jna_classpath]
        subprocess.run(command, env=env, check=True, timeout=120)
    print(f'PASS macOS simulated integration; software-only state: {work}', flush=True)


if __name__ == '__main__':
    main()
