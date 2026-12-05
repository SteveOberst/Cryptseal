# Verify Linux glibc compatibility

The Linux compatibility job builds the SDK, JNI library, and Python wheel on
Ubuntu 22.04, whose glibc baseline is 2.35. It builds libfido2 1.17.0 from its
checksum-pinned release archive because the Ubuntu 22.04 package is older than
Cryptseal's supported minimum. The wheel keeps the existing `linux_x86_64` tag;
this build does not claim manylinux compliance.

The job stages the native SDK and JNI files, extracts the wheel and JVM JAR, and
checks each packaged ELF object's required glibc symbol versions. It also uses
`ldd` to inspect the resolved system dependency closure. A failure means a
packaged object requires a newer glibc version than 2.35, or a required dynamic
dependency could not be resolved on the baseline runner.

To audit staged packages on Linux, run:

```sh
python tools/check_linux_elf.py --max-glibc 2.35 --include-system-dependencies \
  build/installed build/jvm-natives/META-INF/cryptseal/linux-x86_64 \
  build/installed-python/cryptseal
```

Install `binutils` for `readelf` and `ldd` before running the audit. The script
accepts files, directories, or a mixture of both. It checks version requirements
recorded by ELF objects, not the versions those objects define for consumers.
