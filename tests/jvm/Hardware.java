import io.github.steveoberst.cryptseal.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Set;

/** Interactive SDK check. Uses disposable keys and exclusive output creation. */
class Hardware {
    private static final byte[] PAYLOAD = "\0Cryptseal\u00ff".getBytes(StandardCharsets.ISO_8859_1);
    private static final byte[] AAD = "Cryptseal cross-binding test v1".getBytes(StandardCharsets.UTF_8);
    private static final KeyPolicy POLICY = new KeyPolicy(Set.of(Capability.USER_VERIFICATION_REQUIRED));

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("probe")) {
            System.out.println(SecureKey.probe().capabilities());
            return;
        }
        if (args.length < 2) throw new IllegalArgumentException("COMMAND REFERENCE [ENVELOPE]");
        var path = Path.of(args[1]);
        if (args[0].equals("create")) {
            try (var key = SecureKey.create("Cryptseal SDK test vault", POLICY)) {
                try { Files.write(path, key.reference(), StandardOpenOption.CREATE_NEW); }
                catch (Exception error) { key.delete(); throw error; }
                System.out.println(key.capabilities());
            }
            return;
        }
        try (var key = SecureKey.open(Files.readAllBytes(path), POLICY)) {
            System.out.println(key.capabilities());
            switch (args[0]) {
                case "gate" -> key.checkGate();
                case "delete" -> key.delete();
                case "protect" -> Files.write(Path.of(args[2]), key.protect(PAYLOAD, AAD), StandardOpenOption.CREATE_NEW);
                case "unprotect" -> {
                    if (!Arrays.equals(PAYLOAD, key.unprotect(Files.readAllBytes(Path.of(args[2])), AAD)))
                        throw new AssertionError("Cross-binding payload mismatch");
                }
                default -> throw new IllegalArgumentException("Unknown command");
            }
            System.out.println("PASS");
        }
    }
}
