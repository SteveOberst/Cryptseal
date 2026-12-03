import io.github.steveoberst.cryptseal.*;
import java.util.Arrays;
import java.util.Set;

class Vault {
    private static final KeyPolicy POLICY =
        new KeyPolicy(Set.of(Capability.PERSISTENT_KEYS));

    // #region fido
    static FidoDevice selectedDevice(String path) {
        return FidoDevice.discover()
            .stream()
            .filter(device -> device.path().equals(path))
            .findFirst()
            .orElseThrow(() -> new IllegalStateException("Token absent"));
    }
    static SecureKey createFido(String path,
                                FidoAuthentication authentication) {
        return SecureKey.createFido(selectedDevice(path), "My app", POLICY,
                                    authentication);
    }
    static SecureKey openFido(String path, byte[] reference) {
        return SecureKey.openFido(selectedDevice(path), reference, POLICY);
    }
    // #endregion fido

    public static void main(String[] args) throws Exception {
        var mode = args[0];
        boolean external = mode.startsWith("fido-");
        byte[] pin = external ? ExampleFiles.pin() : new byte[0];
        var authentication = pin.length == 0 ? FidoAuthentication.builtInUv()
            : FidoAuthentication.withPin(pin);
        var aad = ExampleFiles.bytes("settings:1:account-42");
        try {
            if (mode.equals("init") || mode.equals("fido-init")) {
                ExampleFiles.absent("key.ref", "record.cse");
                var created = external ? createFido(args[1], authentication)
                                       : SecureKey.create("My app", POLICY);
                // #region enroll
                try (var key = created) {
                    ExampleFiles.writeNew("key.ref", key.reference());
                    var data = ExampleFiles.bytes("private setting");
                    ExampleFiles.writeNew("record.cse",
                        key.protect(data, aad, authentication));
                }
                // #endregion enroll
                System.out.println("Saved; run read in a separate process");
            } else if (mode.equals("read") || mode.equals("fido-read")) {
                var reference = ExampleFiles.read("key.ref");
                var opened = external ? openFido(args[1], reference)
                                      : SecureKey.open(reference, POLICY);
                // #region reopen
                try (var key = opened) {
                    var data = key.unprotect(ExampleFiles.read("record.cse"),
                                             aad, authentication);
                    if (!Arrays.equals(data,
                                       ExampleFiles.bytes("private setting")))
                        throw new IllegalStateException(
                            "Recovered bytes differ");
                }
                System.out.println("Recovered setting OK");
                // #endregion reopen
            } else
                throw new IllegalArgumentException("Unknown command");
        } finally {
            Arrays.fill(pin, (byte)0);
        }
    }
}
