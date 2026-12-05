# Fabric Loader smoke test

This test checks that Fabric Loader's Knot class loader can load the Cryptseal
SDK and read its packaged native resource. It doesn't start Minecraft or fetch
game files. The test uses Fabric Loader 0.16.10's actual `ModDiscoverer` and
`KnotClassLoader`. A fake game provider supplies a game directory without
launching Minecraft. The fixture creates a Fabric mod JAR with the SDK under
`META-INF/jars/cryptseal-sdk.jar`. `ModDiscoverer` discovers and extracts the
nested mod. Knot loads the SDK, and the SDK extracts and loads the packaged
JNI library. The test compares the extracted bytes with the original resource.

Build the JVM JAR with the host's JNI library staged as described in
[Build and test](../../docs/development.md). Run the test from the repository root.

```powershell
$version = (Get-Content version.txt).Trim()
$sdk = (Resolve-Path "jvm/build/libs/cryptseal-$version.jar").Path
./jvm/gradlew.bat -p tests/fabric-loader run "-PsdkJar=$sdk"
```

Gradle downloads the pinned Fabric Loader and its runtime dependencies on the
first run. The test prints a `PASS` line after the SDK loads the native library.
