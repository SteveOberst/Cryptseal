import io.github.steveoberst.cryptseal.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Set;

/** Interactive interoperability checks for the disposable tests/python/hello.py records. */
class Hello {
    private static final byte[] PAYLOAD =
            "{\"api_token\":\"disposable-test-secret\"}\0\u00ff".getBytes(StandardCharsets.ISO_8859_1);
    private static final byte[] AAD =
            "Cryptseal Hello integration / JSON configuration".getBytes(StandardCharsets.UTF_8);
    private static final byte[] MESSAGE =
            "Cryptseal separate signing integration\0\u00ff".getBytes(StandardCharsets.ISO_8859_1);
    private static final KeyPolicy POLICY = new KeyPolicy(Set.of(Capability.USER_VERIFICATION_REQUIRED));

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && !(args.length == 3 && args[2].equals("--strict")))
            throw new IllegalArgumentException("{open|sign|verify|delete-reference} DIRECTORY [--strict]");
        var directory = Path.of(args[1]);
        var storagePolicy = args.length == 3 ? new KeyPolicy(Set.of(Capability.USER_VERIFICATION_REQUIRED,
                Capability.HARDWARE_BACKED, Capability.DEVICE_BOUND, Capability.NON_EXPORTABLE_KEY)) : POLICY;
        switch (args[0]) {
            case "open" -> {
                try (var key = SecureKey.open(Files.readAllBytes(directory.resolve("storage.ref")), storagePolicy)) {
                    if (!Arrays.equals(PAYLOAD, key.unprotect(Files.readAllBytes(directory.resolve("python.cse")), AAD)))
                        throw new AssertionError("Cross-language JSON mismatch");
                }
            }
            case "delete-reference" -> SecureKey.deleteReference(Files.readAllBytes(directory.resolve("storage.ref")));
            case "sign" -> {
                try (var key = SigningKey.open(Files.readAllBytes(directory.resolve("signing.ref")), POLICY)) {
                    byte[] signature = key.sign(MESSAGE);
                    if (!key.publicKey().verify(MESSAGE, signature))
                        throw new AssertionError("Native Hello signature failed verification");
                    Files.write(directory.resolve(Cryptseal.binding() + ".sig"), signature, StandardOpenOption.CREATE_NEW);
                }
            }
            case "verify" -> {
                var code = Integer.parseInt(Files.readString(directory.resolve("algorithm.txt")));
                var algorithm = Arrays.stream(SigningAlgorithm.values()).filter(value -> value.code() == code)
                        .findFirst().orElseThrow();
                var publicKey = SigningPublicKey.fromDer(algorithm,
                        Files.readAllBytes(directory.resolve("signing-public.der")));
                byte[] signature = Files.readAllBytes(directory.resolve("message.sig"));
                if (!publicKey.verify(MESSAGE, signature))
                    throw new AssertionError("Cross-language signature verification failed");
                byte[] altered = MESSAGE.clone();
                altered[0] ^= 1;
                if (publicKey.verify(altered, signature))
                    throw new AssertionError("Changed message accepted");
            }
            default -> throw new IllegalArgumentException("Unknown command");
        }
        System.out.println("PASS: " + Cryptseal.binding() + " " + args[0] + "; no plaintext or signature bytes printed");
    }
}
