# Fabric Loader smoke test

This test checks that Fabric Loader's Knot class loader can load the Cryptseal
SDK and read its packaged native resource. It doesn't start Minecraft or fetch
game files. The test uses Fabric Loader 0.16.10's actual `ModDiscoverer` and
`KnotClassLoader`. A fake game provider supplies a game directory without
launching Minecraft. The fixture creates a Fabric mod JAR with the SDK under
`META-INF/jars/cryptseal-sdk.jar`; `ModDiscoverer` discovers and extracts that
nested mod. The SDK copy replaces native entries with a small invalid fixture.
The expected load error proves that Knot can read resources from the extracted
nested SDK JAR and that the SDK reports the link failure.

Run the test from the repository root after building the JVM JAR:

```powershell
./jvm/gradlew.bat -p jvm --offline jar
$sdk = (Get-ChildItem jvm/build/libs/cryptseal-*.jar | Select-Object -First 1).FullName
./jvm/gradlew.bat -p tests/fabric-loader run "-PsdkJar=$sdk"
```

Gradle downloads the pinned Fabric Loader and its runtime dependencies on the
first run. The test prints a `PASS` line after Knot loads SDK classes, reads the
native resource, and verifies the extracted bytes.
