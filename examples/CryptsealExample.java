import io.github.steveoberst.cryptseal.*;
import io.github.steveoberst.cryptseal.Capability;
import io.github.steveoberst.cryptseal.Cryptseal;
import io.github.steveoberst.cryptseal.KeyPolicy;
import io.github.steveoberst.cryptseal.SecureKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Set;

class CryptsealExample {
    public static void main(String[] args) throws Exception {
        if (args.length > 1) throw new IllegalArgumentException("At most one reference filename is allowed");
        String referenceName = args.length == 0 ? null : args[0];
        System.out.println(SecureKey.probe().capabilities());
        if (referenceName == null) return;
        var path = Path.of(referenceName);
        var policy = new KeyPolicy(Set.of(Capability.USER_VERIFICATION_REQUIRED));
        byte[] plaintext = {0, 1, 2, (byte) 255};
        byte[] ciphertext;
        try (var key = SecureKey.create("Demo vault", policy)) {
            try {
                Files.write(path, key.reference(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            } catch (Exception failure) {
                try { key.delete(); } catch (Exception ignored) { /* Preserve the reference write failure. */ }
                throw failure;
            }
            ciphertext = key.protect(plaintext);
        }
        try (var key = SecureKey.open(Files.readAllBytes(path), policy)) {
            if (!Arrays.equals(plaintext, key.unprotect(ciphertext))) throw new IllegalStateException("Round trip failed");
        }
        System.out.println("Round trip OK");
    }
}
