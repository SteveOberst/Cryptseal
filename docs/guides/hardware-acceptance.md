# Run the JVM hardware acceptance flow

Use this acceptance flow on a system where the silent hardware policy is
available. Use Java 21 and a JNI-enabled Cryptseal JAR from `0.1.0-beta.2` or
later. The flow probes
without UI, creates two keys under the same display label, and opens both from a
second Java process. It checks that one enrollment rejects the other's record.
It requires `SILENT_OPERATIONS`, `HARDWARE_BACKED`,
`DEVICE_BOUND`, and `NON_EXPORTABLE_KEY` for both created and reopened keys.

Choose a new private directory. The tool writes opaque key references, encrypted
records, and random 32-byte payload and associated-data test values there. Keep
the directory to repeat the open step or to investigate a failure.

Run the acceptance script from the repository root:

```sh
python tests/run_hardware_acceptance.py \
  --jar jvm/build/libs/cryptseal-@CRYPTSEAL_VERSION@.jar \
  --directory ACCEPTANCE_DIRECTORY
```

Replace the JAR path if your JNI-enabled build is stored elsewhere. Replace
`ACCEPTANCE_DIRECTORY` with a private directory path that doesn't exist yet.
The script reports system and JVM details, runs a preflight without opening
authentication UI, and starts separate Java processes for enrollment and reopen.
If strict preflight is unavailable, it stops before creating the directory or a key.

The flow retains credentials by default. On Windows, pass
`--cleanup-windows` to attempt credential deletion after reopen and verify that
the references no longer open. Other platforms retain the credentials and
references; the tool does not report unsupported deletion as success.

To check persistence across a normal system restart, retain the first run's
directory. After restarting, run only the open step with the same SDK JAR.

```sh
java -Dcryptseal.binding=jni -cp SDK_JAR tests/jvm/HardwareAcceptance.java \
  open ACCEPTANCE_DIRECTORY
```

Replace `SDK_JAR` with the JNI-enabled JAR path and `ACCEPTANCE_DIRECTORY` with
the retained directory. The test reports if both keys can decrypt their records.
