import io.github.steveoberst.cryptseal.*;
import io.github.steveoberst.cryptseal.KeyPolicy;
import io.github.steveoberst.cryptseal.SecureKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

class ProtectData {
    public static void main(String[] args) {
        byte[] data = "private setting".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "settings:1".getBytes(StandardCharsets.UTF_8);
        byte[] reference;
        byte[] ciphertext;
        try (var key = SecureKey.create("My app", KeyPolicy.DEFAULT)) {
            reference = key.reference();
            ciphertext = key.protect(data, aad);
        }
        try (var key = SecureKey.open(reference)) {
            if (!Arrays.equals(data, key.unprotect(ciphertext, aad))) {
                throw new AssertionError("Recovered bytes differ");
            }
        }
        System.out.println("Round trip OK");
    }
}
