import io.github.steveoberst.cryptseal.*;
import java.util.Arrays;
import java.util.Set;

class Vault {
    private static final KeyPolicy POLICY =
        new KeyPolicy(Set.of(Capability.PERSISTENT_KEYS));

    // #region provider
    static KeyProvider selectedProvider(String index) {
        // Selection for this invocation, not a persistent identity.
        return KeyProvider.discover().get(Integer.parseInt(index));
    }
    static SecureKey createKey(KeyProvider provider,
                               Authentication authentication) {
        return SecureKey.create("My app", POLICY, provider, authentication);
    }
    static SecureKey openKey(KeyProvider provider, byte[] reference) {
        return SecureKey.open(reference, POLICY, provider);
    }
    // #endregion provider

    public static void main(String[] args) throws Exception {
        var mode = args[0];
        if (mode.equals("providers")) {
            var providers = KeyProvider.discover();
            for (int i = 0; i < providers.size(); ++i) {
                var provider = providers.get(i);
                System.out.println(i + ": " + provider.displayName() + " "
                    + SecureKey.probe(POLICY, provider).capabilities());
            }
            return;
        }
        var provider = mode.startsWith("provider-")
            ? selectedProvider(args[1]) : KeyProvider.system();
        byte[] pin = new byte[0];
        var authentication = Authentication.automatic();
        if (Arrays.asList(args).contains("--pin")) {
            if (!provider.acceptsPinInput())
                throw new IllegalArgumentException(
                    "This provider uses system authentication UI");
            pin = ExampleFiles.pin();
            authentication = Authentication.pin(pin);
        }
        var aad = ExampleFiles.bytes("settings:1:account-42");
        try {
            if (mode.equals("init") || mode.equals("provider-init")) {
                ExampleFiles.absent("key.ref", "record.cse");
                var created = createKey(provider, authentication);
                // #region enroll
                try (var key = created) {
                    ExampleFiles.writeNew("key.ref", key.reference());
                    var data = ExampleFiles.bytes("private setting");
                    ExampleFiles.writeNew("record.cse",
                        key.protect(data, aad, authentication));
                }
                // #endregion enroll
                System.out.println("Saved; run read in a separate process");
            } else if (mode.equals("read") || mode.equals("provider-read")) {
                var reference = ExampleFiles.read("key.ref");
                var opened = openKey(provider, reference);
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
