# Setup

Add the library for your language, then probe the device before offering
enrollment. A probe doesn't create a credential or display authentication UI.
Kotlin uses the generated Java API.

## Before you begin

Use C11, C++20, Python 3.11+, or JDK 21. Native release packages target Windows
x64, Linux x64, and macOS ARM64. macOS and Secure Enclave support are a preview
feature. Release dependencies become available when the matching version is
published; use a source build while developing an unreleased version.

The examples pin this documentation's release, `@CRYPTSEAL_VERSION@`. Keep the
version pinned in your application instead of resolving a moving latest tag.

## Add the native dependency

Use CMake 3.25+ and add this after your existing `project(...)` declaration:

<<< @/../examples/dependency/native/CMakeLists.txt#dependency{cmake}

FetchContent extracts the compiled SDK; it doesn't build Cryptseal from source.
Link your existing target to the appropriate interface:

::: code-group

```cmake [C]
target_link_libraries(my_app PRIVATE cryptseal::cryptseal)
```

```cmake [C++]
target_link_libraries(my_app PRIVATE cryptseal::cpp)
```

:::

Replace `my_app` with your target. Distribute the matching SDK shared libraries
with your application. On Windows, copy the SDK's `bin` directory beside the
executable. The [complete CMake example](https://github.com/SteveOberst/Cryptseal/tree/main/examples/dependency/native)
does this automatically. For other native targets, see
[Build and test](development.md).

## Add the Python dependency

Download the matching wheel from the [release assets](https://github.com/SteveOberst/Cryptseal/releases).
For example, download the
[Windows x64 wheel](https://github.com/SteveOberst/Cryptseal/releases/download/v@CRYPTSEAL_VERSION@/cryptseal-@CRYPTSEAL_PYTHON_VERSION@-py3-none-win_amd64.whl)
and run this command in the download directory:

```shell
python -m pip install cryptseal-@CRYPTSEAL_PYTHON_VERSION@-py3-none-win_amd64.whl
```

You can also pass the wheel's download URL directly to `python -m pip install`.
The download link pins the documentation's release.

Linux x64 uses the `linux_x86_64` wheel built on Ubuntu 22.04 and checked against
glibc 2.35. macOS ARM64 uses
`macosx_12_0_arm64`. The wheel includes its matching native library.
No separate Python package registry is required. Build from source when the
prebuilt Linux wheel doesn't match your distribution's system-library versions.

## Add the JVM dependency

The JVM SDK and optional JNA module are separate release artifacts. Gradle
resolves them directly from GitHub Releases through repository-owned Ivy
metadata. Cryptseal doesn't require publication to Maven Central or JitPack.

Add this repository configuration to `settings.gradle.kts`:

<<< @/../examples/dependency/jvm/settings.gradle.kts#repository{kotlin}

Then add the base SDK in `build.gradle.kts`:

<<< @/../examples/dependency/jvm/build.gradle.kts#dependency{kotlin}

These are Gradle Kotlin DSL settings for both Java and Kotlin applications.
Maven Central supplies third-party dependencies such as JNA; the exclusive
repository rule resolves only the two Cryptseal modules from GitHub Releases.
The SDK JAR includes the platform libraries and uses JNI without a JNA dependency.

The SDK packages Windows x64, Linux x64, and macOS ARM64 (preview). On macOS
x64, Linux ARM64, and Windows ARM64 it reports an unsupported target when run
on a JVM of that architecture. Call `Cryptseal.loadStatus()` to check loading
before offering a vault mode. See the [JVM reference](reference/jvm.md#exceptions-and-transport-internals).

### Embed the compact JNI SDK

Choose the compact SDK for a Java or Kotlin application that uses JNI and the
built-in system providers. It includes Windows x64, Linux x64, and macOS ARM64
(preview) libraries. It omits the external FIDO2 backend and its dependencies.

Check that your [release's assets](https://github.com/SteveOberst/Cryptseal/releases/tag/v@CRYPTSEAL_VERSION@)
include `cryptseal-@CRYPTSEAL_VERSION@-compact.jar`. Add the `compact` classifier
to the SDK dependency in `build.gradle.kts`:

```kotlin
dependencies {
    implementation("io.github.steveoberst:cryptseal:@CRYPTSEAL_VERSION@:compact")
}
```

Bundle a single SDK JAR with your application. Use the full SDK for external
FIDO2 credentials or JNA. You can try the compact SDK with the Gradle example
by passing `-PcryptsealCompact=true`. After switching packages, call
`Cryptseal.loadStatus()` and probe the policy your application uses.

### Select JNA or JNI

To use JNA, add the separate module instead of the base dependency:

```kotlin
dependencies {
    implementation("io.github.steveoberst:cryptseal-jna:@CRYPTSEAL_VERSION@")
}
```

Its metadata brings the matching base SDK and locked JNA runtime transitively.
The JNA JAR contains the generated C-ABI mappings and adapter; it doesn't merge
the public SDK or the JNA runtime. Both transports expose the same generated
application API.

The `cryptseal.binding` system property selects `auto` (default), `jni`, or
`jna`, for example `-Dcryptseal.binding=jna`. Auto chooses JNA when its adapter
is present and JNI otherwise. Selection is fixed for the class loader; loading
errors don't silently switch transports. `Cryptseal.binding()` reports the
choice. The [complete Gradle example](https://github.com/SteveOberst/Cryptseal/tree/main/examples/dependency/jvm)
can run with either dependency.

## Build from source

For local development, follow [Build and test](development.md). CMake builds
the native SDK and invokes API generation; Gradle builds the generated JVM SDK
and the separate JNA module. Python wheels use the same generator during the
native build. Source builds require Clang to parse the public C++ API; installing
a release dependency doesn't. Build commands generate bindings automatically.

## Check compatibility

Run the probe for your language. C calls the ABI; the other examples use the
owning application APIs:

::: code-group

<<< @/../examples/docs/c/probe.c{c} [C]

<<< @/../examples/docs/cpp/probe.cpp{cpp} [C++]

<<< @/../examples/docs/python/probe.py{python} [Python]

<<< @/../examples/docs/java/Probe.java{java} [Java]

<<< @/../examples/docs/kotlin/Probe.kt{kotlin} [Kotlin]

:::

Expect an availability assessment and capability evidence, plus provider choices
(transport paths in C). `CANDIDATE` means you can attempt enrollment. The native
provider still checks authentication and key-specific properties. On Linux, the
default policy reports `UNSUPPORTED`. Select a [FIDO2 provider](guides/providers.md)
for interactive storage or probe with a [silent TPM policy](capabilities.md#silent-storage).
The macOS default policy needs Secure Enclave and enrolled Touch ID.

Confirm that the SDK loads and the probe returns a report before adding
enrollment UI. Continue with [Protect application data](usage.md) or
[Choose a policy](guides/choose-policy.md).
