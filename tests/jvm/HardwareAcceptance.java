import io.github.steveoberst.cryptseal.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Non-interactive strict-policy acceptance flow. Run in separate create/open JVMs. */
public final class HardwareAcceptance {
    private static final KeyPolicy POLICY = new KeyPolicy(Set.of(
        Capability.SILENT_OPERATIONS,
        Capability.HARDWARE_BACKED,
        Capability.DEVICE_BOUND,
        Capability.NON_EXPORTABLE_KEY));
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int PAYLOAD_BYTES = 32;
    private static final int AAD_BYTES = 32;

    private HardwareAcceptance() {}

    public static void main(String[] args) throws Exception {
        if (Runtime.version().feature() != 21)
            throw new IllegalStateException("This acceptance tool requires Java 21");
        if (args.length == 0) usage();
        switch (args[0]) {
            case "probe" -> probe();
            case "create", "open", "cleanup" -> {
                if (args.length != 2) usage();
                Path directory = Path.of(args[1]).toAbsolutePath().normalize();
                switch (args[0]) {
                    case "create" -> create(directory);
                    case "open" -> open(directory);
                    case "cleanup" -> cleanup(directory);
                    default -> throw new AssertionError("Unreachable command");
                }
            }
            default -> usage();
        }
    }

    private static Preflight strictPreflight() {
        return SecureKey.probe(POLICY, KeyProvider.system());
    }

    private static void probe() {
        System.out.println("java.version=" + Runtime.version());
        System.out.println("os.name=" + System.getProperty("os.name"));
        System.out.println("os.version=" + System.getProperty("os.version"));
        System.out.println("os.arch=" + System.getProperty("os.arch"));
        System.out.println("binding=" + Cryptseal.binding());
        if (!"jni".equals(Cryptseal.binding()))
            throw new IllegalStateException("Expected the JNI binding for hardware acceptance");
        Preflight result = strictPreflight();
        System.out.println("strict.preflight=" + result.capabilities());
        if (!result.canCreate()) {
            System.out.println("ACCEPTANCE_UNAVAILABLE: strict silent hardware policy is not a candidate");
            System.exit(3);
        }
        System.out.println("strict.assessment=ready; create will verify the resulting key");
    }

    private static void create(Path directory) throws IOException {
        if (!Files.isDirectory(directory))
            throw new IllegalArgumentException("Create the acceptance directory before enrollment");
        requireCandidate();
        byte[] payload = randomBytes(PAYLOAD_BYTES);
        byte[] aad = randomBytes(AAD_BYTES);
        String label = "Cryptseal acceptance " + UUID.randomUUID();
        writeDurably(directory.resolve("payload.bin"), payload);
        writeDurably(directory.resolve("aad.bin"), aad);
        createKey(directory, "alpha", label, payload, aad);
        createKey(directory, "beta", label, payload, aad);
        System.out.println("Created two strictly verified keys under the same label.");
        System.out.println("Durable references and random test records: " + directory);
    }

    private static void createKey(Path directory, String id, String label,
                                  byte[] payload, byte[] aad) throws IOException {
        byte[] reference = null;
        try (SecureKey key = SecureKey.create(label, POLICY, KeyProvider.system(),
                                               Authentication.automatic())) {
            requireStrictKey(key.capabilities(), id);
            reference = key.reference();
            writeDurably(directory.resolve(id + ".ref"), reference);
            writeDurably(directory.resolve(id + ".record"), key.protect(payload, aad));
            System.out.println(id + ".key=" + key.capabilities());
        } catch (IOException | RuntimeException | Error failure) {
            if (reference != null && isWindows()) {
                try {
                    SecureKey.deleteReference(reference);
                    System.err.println(id + ".cleanup=best-effort delete succeeded after create failure");
                } catch (RuntimeException cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                    System.err.println(id + ".cleanup=failed; retain any saved reference for recovery");
                }
            }
            throw failure;
        }
    }

    private static void open(Path directory) throws IOException {
        requireCandidate();
        byte[] payload = Files.readAllBytes(directory.resolve("payload.bin"));
        byte[] aad = Files.readAllBytes(directory.resolve("aad.bin"));
        if (payload.length != PAYLOAD_BYTES || aad.length != AAD_BYTES)
            throw new AssertionError("Expected separate random 32-byte payload and AAD");
        byte[] otherRecord = Files.readAllBytes(directory.resolve("beta.record"));
        for (String id : new String[]{"alpha", "beta"}) {
            byte[] reference = Files.readAllBytes(directory.resolve(id + ".ref"));
            byte[] record = Files.readAllBytes(directory.resolve(id + ".record"));
            try (SecureKey key = SecureKey.open(reference, POLICY, KeyProvider.system())) {
                requireStrictKey(key.capabilities(), id);
                if (!Arrays.equals(payload, key.unprotect(record, aad)))
                    throw new AssertionError(id + " did not recover its process-persistent record");
                if (id.equals("alpha")) {
                    try {
                        key.unprotect(otherRecord, aad);
                        throw new AssertionError("Two enrollments reused the same identity");
                    } catch (CryptsealException error) {
                        if (error.status() != Status.WRONG_KEY) throw error;
                    }
                }
                System.out.println(id + ".reopen=verified; " + key.capabilities());
            }
        }
        System.out.println("PASS: both references reopened and the first rejected the second record.");
    }

    private static void cleanup(Path directory) throws IOException {
        if (!isWindows()) {
            System.out.println("cleanup=unsupported by this platform; references retained");
            return;
        }
        for (String id : new String[]{"alpha", "beta"}) {
            byte[] reference = Files.readAllBytes(directory.resolve(id + ".ref"));
            try (SecureKey key = SecureKey.open(reference, POLICY, KeyProvider.system())) {
                if (!key.capabilities().enforced().contains(Capability.DELETE_CREDENTIAL))
                    throw new IllegalStateException("Windows backend did not enforce credential deletion");
            }
            SecureKey.deleteReference(reference);
            try (SecureKey reopened = SecureKey.open(reference, POLICY, KeyProvider.system())) {
                throw new AssertionError(id + " opened after its Windows credential was deleted: "
                    + reopened.isOpen());
            } catch (CryptsealException error) {
                if (error.status() != Status.KEY_NOT_FOUND) throw error;
            }
            System.out.println(id + ".cleanup=deleted and absence verified");
        }
        System.out.println("Windows credentials deleted; durable test files remain in " + directory);
    }

    private static void requireCandidate() {
        Preflight result = strictPreflight();
        if (!result.canCreate()) {
            System.err.println("Strict silent hardware policy unavailable: " + result.capabilities());
            throw new IllegalStateException("Refusing enrollment because preflight is not a candidate");
        }
    }

    private static void requireStrictKey(Capabilities capabilities, String id) {
        if (!capabilities.satisfies(POLICY))
            throw new SecurityException(id + " key did not enforce all required capabilities: " + capabilities);
    }

    private static byte[] randomBytes(int count) {
        byte[] value = new byte[count];
        RANDOM.nextBytes(value);
        return value;
    }

    private static void writeDurably(Path path, byte[] bytes) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.CREATE_NEW,
                                                     StandardOpenOption.WRITE)) {
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) channel.write(buffer);
            channel.force(true);
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    private static void usage() {
        throw new IllegalArgumentException(
            "Usage: HardwareAcceptance {probe|create|open|cleanup} [DIRECTORY]");
    }
}
