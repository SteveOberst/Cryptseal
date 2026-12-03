import io.github.steveoberst.cryptseal.*;
import java.nio.charset.StandardCharsets;

class Signing {
    public static void main(String[] args) throws Exception {
        switch (args[0]) {
        case "init" -> {
            ExampleFiles.absent("signing.ref", "public.der", "algorithm.txt");
            // #region enroll
            try (var key =
                     SigningKey.create("My app signing", KeyPolicy.DEFAULT)) {
                ExampleFiles.writeNew("signing.ref", key.reference());
                ExampleFiles.writeNew("public.der",
                                      key.publicKey().exportDer());
                ExampleFiles.writeNew("algorithm.txt",
                                      ExampleFiles.bytes(Integer.toString(
                                          key.algorithm().code())));
            }
            // #endregion enroll
            System.out.println("Signing credential saved");
        }
        case "sign" -> {
            ExampleFiles.absent("message.bin", "signature.bin");
            // #region sign
            try (var key = SigningKey.open(ExampleFiles.read("signing.ref"))) {
                var message =
                    ExampleFiles.bytes("approval:invoice-42:sequence-1");
                var signature = key.sign(message);
                ExampleFiles.writeNew("message.bin", message);
                ExampleFiles.writeNew("signature.bin", signature);
            }
            // #endregion sign
            System.out.println("Message signed");
        }
        case "verify" -> {
            // #region verify
            // Authenticate the public key and algorithm before trusting them.
            int code = Integer.parseInt(new String(
                ExampleFiles.read("algorithm.txt"), StandardCharsets.UTF_8));
            var algorithm = java.util.Arrays.stream(SigningAlgorithm.values())
                                .filter(value -> value.code() == code)
                                .findFirst()
                                .orElseThrow();
            var publicKey = SigningPublicKey.fromDer(
                algorithm, ExampleFiles.read("public.der"));
            boolean valid = publicKey.verify(
                ExampleFiles.read("message.bin"),
                ExampleFiles.read("signature.bin"));
            if (!valid)
                throw new IllegalStateException("Signature rejected");
            System.out.println("Signature valid");
            // #endregion verify
        }
        default -> throw new IllegalArgumentException("Use init/sign/verify");
        }
    }
}
