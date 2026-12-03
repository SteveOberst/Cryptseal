# Third-party components

Cryptseal uses system cryptographic APIs on Windows and macOS. Its Linux backend uses OpenSSL 3. External FIDO2 support uses libfido2 and its dependencies. Packaged native builds include the corresponding runtime libraries and these license texts. The exact linked versions depend on the build environment.

| Component | Source | License text |
| --- | --- | --- |
| libfido2 | <https://github.com/Yubico/libfido2> | `third_party/licenses/libfido2.txt` |
| libcbor | <https://github.com/PJK/libcbor> | `third_party/licenses/libcbor.txt` |
| OpenSSL 3, Unix builds | <https://www.openssl.org/> | `third_party/licenses/OpenSSL.txt` |
| LibreSSL 4.1.0, official libfido2 1.17.0 Windows SDK | <https://www.libressl.org/> | `third_party/licenses/LibreSSL.txt` |
| zlib | <https://zlib.net/> | `third_party/licenses/zlib.txt` |
| JNA 5.18.1, separate optional JVM dependency | <https://github.com/java-native-access/jna> | JNA JAR entries `META-INF/AL2.0` and `META-INF/LGPL2.1` |

The official Windows SDK archive is pinned by `tools/libfido2-windows.sha256`. Redistributable Windows runtime components remain subject to Microsoft's terms. Linux relies on the operating system's C runtime and libudev; the package does not bundle them.

JNAerator 0.12 is build-time tooling downloaded and verified through `tools/jnaerator.sha256`. The generator JAR is not included in the SDK artifacts. The optional `cryptseal-jna` module declares JNA as a separate dependency in the release Ivy descriptor instead of copying its classes into Cryptseal's JAR. The build obtains the JNA runtime from Maven Central.
