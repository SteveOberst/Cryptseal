# Build and test

Use this guide to change Cryptseal, build its native and language packages, and
run local verification. Commands run from the repository root. The
[capability status](capabilities.md#verification-status) distinguishes completed
local checks from workflow definitions and pending hardware tests.

## Prepare the toolchain

All source builds need CMake 3.25+, a C++20 compiler, Python, and Clang for API
generation. Clang parses the public headers; your native compiler can remain
MSVC or GCC. The desktop presets use Ninja. JVM builds also need JDK 21 with
`JAVA_HOME` set. The Gradle wrapper pins its distribution and checksum.

In CLion on Windows, select the **Visual Studio** toolchain for the CMake
profile under **Settings > Build, Execution, Deployment > CMake**. The toolchain
must include the Windows SDK and C++/WinRT headers. MinGW cannot build the
Windows Hello backend; its headers also produce misleading unresolved-symbol
diagnostics for these sources. Reload CMake after changing the toolchain.

Prepare the platform dependencies for the mechanism you build.

| Platform | Toolchain and dependencies |
| --- | --- |
| Windows x64 | An x64 Visual Studio developer shell with MSVC or compatible clang-cl, Windows SDK, and C++/WinRT headers. Development builds use SDK 10.0.26100. MinGW is rejected. External FIDO2 additionally needs the official Windows libfido2 SDK. |
| macOS ARM64 | Xcode Command Line Tools with Swift, CryptoKit, Security, and LocalAuthentication. External FIDO2 needs libfido2 and pkg-config. Secure Enclave support is preview. |
| Linux x64 | A C++20 compiler, OpenSSL 3 development files, pkg-config, and patchelf. External FIDO2 needs libfido2 1.14+ development files. Silent TPM storage needs tpm2-tss 3.2+ development files. |

See [Linux glibc compatibility](guides/linux-glibc-compatibility.md) for the
release build baseline and ELF audit. To test device-bound storage against an
installed SDK, use the [JVM hardware acceptance flow](guides/hardware-acceptance.md).

On Ubuntu, install the base native build dependencies:

```shell
sudo apt-get update
sudo apt-get install libssl-dev pkg-config ninja-build patchelf clang
```

For Linux TPM storage, install `libtss2-dev`. Install `swtpm` to run the TPM
integration test. Before configuring the default build on Linux, provide
libfido2 1.14 or later. The [release build](guides/linux-glibc-compatibility.md)
compiles its pinned libfido2 version on Ubuntu 22.04. To build without external
FIDO2, configure with `-DCRYPTSEAL_WITH_FIDO2=OFF`.

On macOS, install the external dependencies used by the runner definition:

```shell
brew install libfido2 pkg-config ninja
```

On Windows, the external SDK is libfido2 1.17.0. Verify its downloaded archive
against `tools/libfido2-windows.sha256`, extract it, and set
`CRYPTSEAL_FIDO2_ROOT` to its `libfido2-1.17.0-win` directory when configuring
CMake. The CI definition contains the download URL and verification command.
For Python wheel builds, pass the same directory through
`-C cmake.define.CRYPTSEAL_FIDO2_ROOT=FIDO2_SDK_DIRECTORY`, replacing
`FIDO2_SDK_DIRECTORY` with that path and quoting paths containing spaces.

## Build the native library

Each directory under `modules` owns its CMake targets. The shared `cryptseal`
target composes the core, selected platform, crypto adapter, and FIDO2 adapter
from private object libraries. The optional JNI bridge owns its target under
`jvm/src/main/cpp`. Common compiler rules and installation logic live under
`cmake`; test fixtures reuse the core and crypto targets with a simulated
platform and FIDO2 stub instead of linking a production authenticator backend.

Implementing modules keep sources and private headers under `src`. The small
backend contracts used across modules live under
`modules/core/include/cryptseal/internal` and are available only through the
`cryptseal_backend_contract` build target. They aren't installed. The header-only
C++ API has no implementation directory; its `detail/native.hpp` header is part
of its installed implementation.

The core's operation objects own references, session leases, policy decisions,
and envelope construction. The C ABI layer owns pointer/size checks, output
initialization, allocation transfer, and exception translation. Backends own
platform protocols and authentication. JNI depends on the public C contract
and its own marshalling helpers, rather than core headers.

Application APIs sit above that native contract. C++ uses header-based RAII
owners through `cryptseal::cpp`; Python uses managed key objects over its private
ctypes bridge; Java and Kotlin share owning Java classes over JNI or JNA.
Internal transport types aren't the application API. There is no shared SDK
session to open or close: the persistent resources are individual keys.

`KeyProvider` holds an opaque selection, not a credential, device connection,
or authenticated session. Both key types accept it through the same factories.
The wrappers translate that selection to the appropriate ABI calls; unsupported
operations fail without switching providers. `Authentication` supplies input
for one operation. Keys and references don't retain that input. The C ABI and
generated raw JNA mappings keep their explicit transport operations.

Use `desktop` for a native C ABI build or `desktop-jvm` to include JNI. On
Windows, execute these commands from the developer shell:

```shell
cmake --preset desktop-jvm
cmake --build --preset desktop-jvm
ctest --preset desktop-jvm
```

CTest runs discovery, simulated-backend encryption, and offline RSA/P-256
verification tests. Windows and Linux also run simulated signing tests;
Windows adds the WinRT runtime concurrency test. These tests don't enroll real
credentials or establish hardware authentication behavior.

The relevant CMake options are:

| Option | Default | Effect |
| --- | --- | --- |
| `CRYPTSEAL_BUILD_JVM` | `OFF` | Adds the JNI bridge and JVM install component. |
| `CRYPTSEAL_BUILD_EXAMPLES` | `OFF` | Builds the C example. Desktop presets enable it. |
| `CRYPTSEAL_WITH_FIDO2` | `ON` | Enables the external backend when its dependencies are configured. On Windows, an empty SDK root leaves that backend disabled. |
| `CRYPTSEAL_FIDO2_ROOT` | Empty | Selects the official Windows external SDK root. |
| `BUILD_TESTING` | `ON` for top-level builds | Builds native tests and hardware utilities. Defaults to `OFF` when embedded as a subproject; wheel builds also set it to `OFF`. |
| `CMAKE_OSX_DEPLOYMENT_TARGET` | `12.0` on macOS | Sets the native source deployment target. Does not certify compatibility of bundled dependencies with older macOS releases. |

Pass option overrides when configuring, such as
`cmake --preset desktop-jvm -DCRYPTSEAL_WITH_FIDO2=OFF`.

## Stage and build packages

Install the native SDK and JVM resources into separate prefixes:

```shell
cmake --install build/desktop-jvm --component native --prefix build/installed
cmake --install build/desktop-jvm --component jvm --prefix build/jvm-natives
```

Build both JVM modules with the wrapper:

```shell
bash jvm/gradlew -p jvm check assemble :jna:writeRuntimeClasspath
```

Use `jvm\gradlew.bat` instead of `bash jvm/gradlew` on Windows. The main JAR
embeds resources under `META-INF/cryptseal/OS-ARCH`; the optional JNA module
depends on that SDK.
Gradle also builds sources and Javadoc JARs.

`:jna:generateBindings` runs pinned JNAerator 0.12 against the canonical
feature headers listed in `cmake/public-headers.txt` before Java compilation,
source packaging, and Javadoc generation. Generated sources belong in
`jvm/jna/build/generated/java`.
Update the header and rebuild; do not edit or commit generated files. The
generator download is checked against `tools/jnaerator.sha256`. Set
`-PcryptsealPython=python3` if `python` is unavailable. JNA is version locked in
`jvm/jna/gradle.lockfile`.

On macOS ARM64, JNAerator 0.12's internal BridJ runtime requires an x64 JVM
under Rosetta. Install an x64 JDK and set `CRYPTSEAL_JNAERATOR_JAVA` to its
`bin/java` executable for generation. Keep `JAVA_HOME` on your ARM64 JDK for
the SDK build and runtime tests. CI configures this separate generator JVM;
the resulting SDK libraries remain ARM64.

To compare a fresh generation with the build output, run:

```shell
python tools/generate_jna.py --check
```

To build a Python wheel, run this command from the repository root:

```shell
python -m pip wheel . --no-deps --wheel-dir dist
```

On macOS, set `MACOSX_DEPLOYMENT_TARGET=12.0` for the wheel build. On Windows,
add the [libfido2 SDK option](#prepare-the-toolchain) if you need external FIDO2.
If you build without FIDO2 on Linux or macOS, pass
`-C cmake.define.CRYPTSEAL_WITH_FIDO2=OFF` to pip. Check that `dist` contains the
wheel before running the language package checks.

Unix package staging copies selected native dependencies, flattens SONAME
symlinks, and rewrites sibling-library search paths. Linux still relies on
compatible system libc and libudev; the Ubuntu wheel is not a manylinux
certification. macOS hosts can impose additional signing and library-validation
requirements. See `THIRD_PARTY_NOTICES.md` for bundled components.

## Check the language packages

Use fresh staging directories for these checks. After building a wheel, install
it into an isolated target and stage the test-only native library:

```shell
python -m pip install --no-index --find-links dist --no-deps \
  --target build/installed-python cryptseal
cmake --install build/desktop-jvm --component test-fixture \
  --prefix build/jvm-fixture
```

In PowerShell, enter each command on one line. Run the package checker:

```shell
python tests/run_binding_checks.py \
  --jar jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar \
  --python-package build/installed-python \
  --fixture build/jvm-fixture --work build/binding-checks
```

The checker runs Java and Python against the production package and the
isolated simulated backend. To check JNA too, add `--jna-classpath` with the
contents of `jvm/jna/build/runtime-classpath.txt`. This mode also loads the
wheel's JNI-free native library and checks transport selection. JNA's native
dispatch emits diagnostics under `-Xcheck:jni`; assess the actual exit status
and failure output.

Confirm that the checker exits successfully. The fixture exists only for tests;
never copy it into a production package.

Run the release-tooling checks independently:

```shell
python -m unittest discover -s tests -p 'test_*.py' -v
```

### Load the SDK through Fabric Loader

After [staging and building the JVM package](#stage-and-build-packages), run the
Fabric smoke test with the SDK JAR that contains your platform's JNI library.

```shell
version=$(tr -d '\r\n' < version.txt)
bash jvm/gradlew -p tests/fabric-loader run \
  "-PsdkJar=$PWD/jvm/build/libs/cryptseal-$version.jar"
```

Expect `PASS` after Fabric Loader discovers the nested SDK JAR and Cryptseal
loads the JNI library. The harness covers nested discovery and native loading
with a test game provider.

## Verify real authentication

Use a local desktop session, disposable data, and new reference filenames.
The `cryptseal-hardware` executable provides `probe`, `create`, `protect`,
`unprotect`, `gate`, and `delete` commands; invoke it without arguments for its
usage line. Windows names the executable `cryptseal-hardware.exe`.

To check data-protection behavior on a real device:

1. Probe without a dialog and record the report and OS build.
2. Create a disposable reference.
3. Protect the utility's sample payload.
4. Decrypt it from a separate process and confirm the utility prints `OK`.
5. Repeat decryption and cancel deliberately. Confirm an error and no plaintext
   result, including after a prior successful authentication.
6. Run `gate` and record whether silent access was refused or inconclusive.
   Record the observed provider behavior; see
   [Native verification policy](security.md#native-verification-policy).
7. Repeat after a restart and with damaged data, a wrong reference, and an
   unavailable authenticator. Record outcomes separately from build tests.
8. Delete disposable Windows credentials when finished. On macOS, discard all
   disposable references and ciphertext copies.

These steps exercise `SecureKey`, not the independent `SigningKey` API. Record
real signing-credential tests separately from encryption and software fixtures.

For Python/JVM interoperability, `tests/python/hardware.py` and
`tests/jvm/Hardware.java` share sample bytes and associated data. Run each with
its documented command-line arguments. External-token tests additionally need
an attached authenticator and its verification factor.

### Test Windows Hello storage and signing

Install the Python package built from this checkout, then use a new directory
for disposable records. Run these commands separately and approve Hello when
prompted:

```shell
python tests/python/hello.py create build/hello-test
python tests/python/hello.py protect build/hello-test
python tests/python/hello.py open build/hello-test
python tests/python/hello.py sign-create build/hello-test
python tests/python/hello.py sign build/hello-test
python tests/python/hello.py verify build/hello-test
python tests/python/hello.py isolation build/hello-test
python tests/python/hello.py negative build/hello-test
```

Confirm that each command prints `PASS`. The negative command requests two
Hello approvals, then checks rejection of altered authenticated context and
ciphertext. Offline verification checks the original signature and rejects a
changed message or signature. Neither test prints plaintext or signature bytes.

Run the cancellation cases separately and deliberately cancel their dialogs:

```shell
python tests/python/hello.py cancel-open build/hello-test
python tests/python/hello.py cancel-sign build/hello-test
```

Each command must report `PASS` after receiving `CANCELLED`. The
`tests/jvm/Hello.java` utility opens the same records with JNI or JNA, signs
with the independent signing credential, and verifies the Python signature.
Its commands are `open`, `sign`, and `verify`, followed by the record directory.
Compile it against the built JVM module and select the transport with
`-Dcryptseal.binding=jni` or `-Dcryptseal.binding=jna`; JNA also needs its module
and runtime dependency on the classpath.

To check reboot persistence, keep the same record directory. After a normal
Windows restart, run `python tests/python/hello.py open build/hello-test` and
`python tests/python/hello.py check-sign build/hello-test` from new processes.
The signing check verifies a new signature without replacing the saved one.
A process restart alone doesn't establish behavior across an OS restart.
Windows defines the [Hello credential's local-machine scope](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello-login).
If the original credential is missing or its public key changes, opening must
fail rather than create a replacement that cannot decrypt the saved record.

When finished, run `python tests/python/hello.py delete build/hello-test` to
delete the two disposable credentials and verify that their references no
longer open. Deleting a credential makes its test records unrecoverable.

For combined Hello/TPM storage, use a separate directory and require the strict
policy throughout the test:

```shell
python tests/python/hello.py create build/hello-tpm-test --strict
python tests/python/hello.py protect build/hello-tpm-test --strict
python tests/python/hello.py open build/hello-tpm-test --strict
python tests/python/hello.py negative build/hello-tpm-test --strict
python tests/python/hello.py cancel-open build/hello-tpm-test --strict
```

Confirm successful enrollment and opening report `WINDOWS_HELLO_TPM` with the
required properties enforced. Confirm both enrollment signing operations,
protection, decryption, and the two negative-case prompts. Deliberately cancel
only `cancel-open`; it must report `PASS` after `CANCELLED`. The independent
signing credential isn't part of this combined storage mechanism.

For JNI and JNA, append `--strict` to `Hello open build/hello-tpm-test`.
Its `delete-reference` command tests cleanup without requiring both keys to
open. Python `delete-storage` provides the same cleanup check. Keep the
reference after a cleanup failure; retrying it must not create another key.

The UI-free `cryptseal-windows-tpm-test` utility supports `create`, `reopen`,
and `delete`, followed by a fresh native reference filename. It checks the exact
PCP profile, including a real private OAEP operation in a separate process.
It is a disposable-key diagnostic and isn't registered as an unattended CTest.
The regular `cryptseal.tpm-composition` test instead links software-only native
key stores to the production capsule implementation and real AEAD. It checks
inner authentication before record-dependent TPM unwrap, key-identity binding,
partial deletion, rollback, and error handling. It supplies no hardware proof.

### Test FIDO2 without a physical token

On Linux or Ubuntu WSL, use the [virtual CTAP integration harness](https://github.com/SteveOberst/Cryptseal/tree/main/tests/fido2).
It exercises the production native storage path and real libfido2 protocol
processing against a separate software authenticator. The harness covers PIN
authentication, `hmac-secret`, credential protection, encrypted JSON, error
handling, and persisted credentials across process restarts. It doesn't establish
USB/HID compatibility, physical user interaction, or hardware isolation.
The Linux CI definition runs the same harness with its pinned Rust toolchain
and uploads the result log. Its software credential state isn't a CI artifact.

### Test Linux TPM storage with swtpm

With `libtss2-dev` and `swtpm` installed, build the `desktop` preset and run the
Linux TPM test.

```shell
ctest --preset desktop -R '^cryptseal\.linux-tpm-integration$' --no-tests=error
```

The test enrolls on one simulated TPM and verifies that a second instance
rejects the saved reference. It uses temporary simulator state and checks the
production storage adapter through tpm2-tss.

## Package a distribution

CI builds and tests the full and compact JNI libraries on Windows x64, macOS
ARM64, and Linux x64. The distribution check verifies the three platform
libraries in each SDK JAR and compares the JVM class files.

CI runs native tests, builds wheels, and runs JNI/JNA, generated-layout, and
macOS package checks. Select a single platform for a focused manual run or use
`all` to assemble the combined release distribution.

On macOS, CTest includes the production Swift capsule and crypto bridge with
software P-256 recipients, malformed capsules, authentication-context settings,
and native error mapping. A Security.framework RSA fixture also exercises
signing, owning APIs and every language example. These tests avoid Keychain
enrollment and native authentication prompts. They don't validate Secure
Enclave isolation or physical Touch ID. The runner must register the Swift,
simulated macOS, signing, C++ and documentation tests; missing registration fails CI.

The separate `cryptseal.macos-simulated` suite links the real C ABI, core,
macOS C++ adapters and every production Swift source, including `NativeKeys.swift`.
Test-only aliases emulate the used Secure Enclave and authentication-context APIs
with persistent software P-256 keys. The native adapter runs unchanged against
those APIs. The suite exercises storage, signing,
cross-process reopen, cancellation, denied authorization, invalidated or missing
keys, tampering and empty failure outputs. The CI definition also runs the language
examples through this composition with JNI and JNA. No native authentication UI
is involved.

Run the macOS suites from a configured build directory:

```shell
ctest --test-dir build/desktop -R 'cryptseal.macos-' --output-on-failure
```

The simulated provider exists only in a separate test library. Production has no
runtime switch or software fallback. Its capability reports model the macOS
contract for tests; they aren't hardware evidence. See the
[simulation test setup](https://github.com/SteveOberst/Cryptseal/blob/main/modules/macos/tests/README.md)
for controls, artifacts, and test scope.

Pull requests run CI directly. Main pushes enter through `release.yml`, which
calls the same CI workflow and uses its tested artifacts in that run. This
avoids building every platform twice for the same main push. Manual CI runs
remain available for a focused platform or the release-upload recovery path.

For `releaseJars`, stage native libraries for all three platforms for both SDK
variants. The task builds the full SDK, compact SDK, and JNA JARs, along with
sources and Javadocs for the full SDK and JNA. `package_release.py package-jvm`
adds Ivy descriptors and checksums for GitHub Releases. The JNA descriptor
depends on the matching base SDK and the JNA runtime version from the committed
Gradle lockfile. No Cryptseal package is published to Maven Central.

### Build a compact JNI JAR

Set up the native toolchain and JDK 21 for your platform. To build and stage
native files for a local compact SDK, run the following commands. On Windows,
use the Visual Studio developer shell and run each command on one line.

```shell
cmake -S . -B build/compact-native -DCMAKE_BUILD_TYPE=Release \
  -DCRYPTSEAL_BUILD_JVM=ON -DCRYPTSEAL_WITH_FIDO2=OFF -DBUILD_TESTING=OFF
cmake --build build/compact-native --config Release --parallel
cmake --install build/compact-native --config Release --component jvm \
  --prefix build/jvm-compact-natives
bash jvm/gradlew -p jvm compactJar
```

On Windows, run `jvm\gradlew.bat -p jvm compactJar` for the Gradle step.
Check that `jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@-compact.jar` exists.
The local JAR contains the native libraries staged in `build/jvm-compact-natives`.
CI stages all three platforms to produce the release artifact.

### Generate the language APIs

The handwritten C++ API in `include/cryptseal/*.hpp` defines public types,
signatures, and defaults. `tools/generate_api.py` generates the Python and JVM
application APIs from Clang's view of those declarations. CMake configuration
and Gradle Java compilation run the generator automatically. Language templates
in `tools/api_templates` implement ownership, byte conversion, exceptions, and
calls to the native ABI. Unsupported signature changes fail the build.

Generation maps the declared API; it doesn't translate arbitrary C++ method
bodies into Python or Java. Cryptographic operations and security-policy
decisions stay in the shared native core. Review the language mappings alongside
changes to public C++ behavior, including value helpers and lifecycle semantics.

Generated sources and the AST cache stay outside Git. The default CLI output is
`build/generated`: `python/cryptseal` contains a complete Python package,
`jvm/java` and `jna/java` contain managed sources, and `jni` contains native
bridge sources. CMake uses its binary directory's `generated` subdirectory;
Gradle uses `jvm/build/generated/sdk`. The cache at
`build/generated/cpp_api.json` includes a digest of the C and C++ headers.
Clang is required on a clean source checkout; matching caches avoid repeat
parsing. To regenerate and verify the disposable output, run:

```shell
python tools/generate_api.py --refresh-cpp
python tools/generate_api.py --refresh-cpp --check
```

Install Clang or set `CRYPTSEAL_CLANG` to its executable.
Edit C++ declarations and the relevant language mappings, then regenerate;
don't edit generated SDK files. Generation validates all mappings before writing
outputs. Internal JNI declarations and bridge functions derive from the C ABI.
The separate JNA module runs JNAerator directly on the C headers.

CI also resolves the documented Gradle dependencies against the packaged release
assets, then runs the consumer once through JNI and once through JNA. To repeat
that check locally after packaging the JVM assets, run:

```shell
python tests/run_dependency_checks.py --assets build/packages \
  --work build/dependency-consumer
```

Pass `--native-sdk build/installed` to also compile and run the FetchContent
example against an installed SDK. Only the download location changes for the
local check; the dependency coordinates and Ivy descriptors are the release
versions. No test uploads or publishes artifacts.

The release workflow calls CI, prepares a release-please draft, and verifies
artifact versions, source commits, and checksums before uploading. The upload
helper skips byte-identical assets and rejects conflicting bytes. The manual
resume inputs are `resume_tag` and `artifact_run_id`; both are required together
and identify either a successful standalone CI run or a completed Release run
whose checked artifacts match the tag's main-branch commit. This also supports
retrying an upload that failed after CI succeeded in the same Release run.
Published-release uploads are rejected. Maven Central and PyPI upload jobs are
not configured.

Before staging, run `python tools/check_repo_hygiene.py`. After staging, use
`python tools/check_repo_hygiene.py --staged` to inspect the exact index. The
check rejects local/build/credential files and unapproved binaries, checks
common secret patterns without printing their values, and verifies wrapper
and action pins. These checks complement review; they aren't a complete
secret-detection guarantee. The Gradle wrapper JAR and approved docs PNGs are
intentional committed assets. Brand concepts remain local under `design`.

Release checks inspect ZIP, wheel, JAR, and nested archives. They reject
local credential/debug files, duplicate archive members, symlinks, and the
test-fixture binary marker even if that library is renamed `cryptseal.dll`.
Only production native installations belong in release staging directories.

## Build the documentation

The documentation uses VitePress and requires Node.js 22.12 or later. From the
repository root, install the locked dependencies and start the development
server:

```shell
npm ci
npm run docs:dev
```

Open `http://127.0.0.1:5173/`. To check the static site and preview the build,
run:

```shell
npm run docs:build
npm run docs:preview
```

Confirm that the build succeeds without dead-link errors. The output is
`build/vitepress/site`; the static preview is `http://127.0.0.1:4173/`.

Navigation, metadata, search, the logo, and the repository link are configured
in `docs/.vitepress/config.mts`. The theme extension and shared styles live in
`docs/.vitepress/theme`; public assets live in `docs/public`.

Use VitePress `code-group` containers for language or shell alternatives. Check
both color themes and a narrow viewport before changing shared theme rules.

Native formatting follows `.clang-format`; documentation examples use an
80-column override in `examples/docs/.clang-format`.

## Run the documentation examples

The sources under `examples/docs` are embedded directly in the guides using
[VitePress snippet imports](https://vitepress.dev/guide/markdown#import-code-snippets).
Keep multilingual tabs in this order: C, C++, Python, Java, Kotlin. C examples
use the ABI; other languages use the owning APIs. The source files and their
adjacent file helpers are the runnable examples, rather than copied code in the
Markdown pages.

Build native examples with the `desktop` or `desktop-jvm` preset. The
`doc-programs` directory in that build contains production programs named
`cryptseal-docs-c-vault`, `cryptseal-docs-cpp-vault`, and the corresponding
`probe`, `roundtrip`, `policy`, and `signing` programs. Append `.exe` on Windows.
Only `probe` is guaranteed not to open authentication UI.

To prepare JVM examples, compile Java from the repository root:

```shell
javac -cp jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar \
  -d build/doc-java examples/docs/java/*.java
```

Kotlin uses the same JAR and JDK 21. With a Kotlin 2.0.21+ compiler on your path,
compile each program together with its file helper, for example:

```shell
kotlinc -jvm-target 21 \
  -cp jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar \
  examples/docs/kotlin/ExampleFiles.kt examples/docs/kotlin/Vault.kt \
  -include-runtime -d build/doc-vault-kotlin.jar
```

Create an empty `build/example-vault` directory and change to it. Run the
commands for your language to enroll and reopen in separate processes:

::: code-group

```shell [C]
../desktop/doc-programs/cryptseal-docs-c-vault init
../desktop/doc-programs/cryptseal-docs-c-vault read
```

```shell [C++]
../desktop/doc-programs/cryptseal-docs-cpp-vault init
../desktop/doc-programs/cryptseal-docs-cpp-vault read
```

```shell [Python]
python ../../examples/docs/python/vault.py init
python ../../examples/docs/python/vault.py read
```

```shell [Java]
sdk_jar=../../jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar
java -cp "../doc-java:$sdk_jar" Vault init
java -cp "../doc-java:$sdk_jar" Vault read
```

```shell [Kotlin]
sdk_jar=../../jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar
java -cp "../doc-vault-kotlin.jar:$sdk_jar" VaultKt init
java -cp "../doc-vault-kotlin.jar:$sdk_jar" VaultKt read
```

:::

On Windows, use `;` instead of `:` in JVM classpaths and append `.exe` to native
program paths. Use your active Python environment. For signing, run the matching
`signing` program with `init`, `sign`, then `verify`. Java uses class `Signing`;
Kotlin uses `SigningKt` after compiling `Signing.kt` with its file helper.
Probe class names are `Probe` and `ProbeKt`. `fido-init DEVICE_PATH` and
`fido-read DEVICE_PATH` select a discovered token in the vault; quote the path.

### Check the examples without hardware prompts

CTest builds a separate `cryptseal-fixture` library and programs whose names
start with `cryptseal-docs-fixture-`. It executes C/C++ examples against that
composition. The fixture exists under `BUILD_TESTING` even without a JVM; JNI
is added only when requested. It is installed only with the explicitly selected,
default-excluded `test-fixture` component. It isn't a production fallback.

CI compiles Java and Kotlin and executes Python, JNI, and JNA examples against
isolated fixture copies. It checks separate-process reopen, cross-language
storage interoperability, rejected overwrites, missing references, modified
ciphertext, persistent signing, and offline verification without a signing
reference. The macOS signing fixture uses disposable software RSA keys through
Security.framework; it doesn't create Secure Enclave keys. Hardware tests remain
separate from this coverage.

To run the same checks locally after staging the Python package and fixture:

```shell
bash jvm/gradlew -p jvm documentationToolchain
python tests/run_doc_examples.py \
  --jar jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar \
  --python-package build/installed-python --fixture build/jvm-fixture \
  --kotlin-compiler-dir GRADLE_LIB_DIRECTORY --work build/doc-examples
```

Replace `GRADLE_LIB_DIRECTORY` with the directory written to
`jvm/build/documentation-toolchain.txt`. The checker uses the Kotlin compiler
bundled with the pinned Gradle distribution; it doesn't need another Kotlin
download. Add `--jna-classpath` with the content of
`jvm/jna/build/runtime-classpath.txt` to check JNA.
These commands use disposable fixture credentials and don't open native UI.

### Check contracts and rendered documentation

The public C headers are the numeric contract. `generate_api.py` also derives
mechanical Python/JVM values, field mappings, and compiler assertions from
those headers. The owning APIs derive from the C++ declarations. Build commands
run generation automatically. Python packaging needs Clang, but doesn't need
Java or JNAerator.

JNAerator generation checks every function signature, pointer indirection,
`size_t` mapping, and structure field order. An unfamiliar generated form fails
the build. The JNI and JNA transports retain separate implementations of their
marshalling responsibilities.

Run the documentation checks from the repository root:

```shell
python tools/generate_api.py --refresh-cpp
python tools/generate_api.py --check
python tools/generate_abi_values.py --check
python tools/check_docs.py
npm run docs:build
python tools/check_docs.py --site build/vitepress/site
```

Version placeholders resolve from `version.txt`. The documentation workflow also
checks the rendered Pages base path, local links, assets, and heading anchors.
Header and example changes trigger the relevant documentation checks.

### Deploy to GitHub Pages

The documentation workflow in `.github/workflows/docs.yml` uses Node.js 24 and
`npm ci`. Pull requests that change the documentation or its toolchain build a
review artifact. Publishing a beta or stable SDK release builds and deploys the
site from that release's source. Draft releases don't deploy documentation.

Manual and reusable workflow runs can build a selected `source_ref`. To deploy,
they require `deploy=true` and a published `release_tag`. The workflow
checks that the source commit and `version.txt` match that release before
uploading the Pages artifact.

Google Search Console verification files in `docs/public/google*.html` are
copied from `main` into deployments of the released site. The workflow validates
each filename and its matching verification text, then copies the bytes unchanged.
This keeps ownership verification available independently of the SDK release.

The workflow sets `CRYPTSEAL_DOCS_BASE` to the repository path, `/Cryptseal/`,
so links, search, the logo, and the favicon work under the GitHub Pages project
URL. Local builds default to `/`. In the repository's **Settings > Pages**, set
**Build and deployment > Source** to **GitHub Actions**. The deploy job uses the
`github-pages` environment.
