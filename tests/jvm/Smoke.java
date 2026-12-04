import io.github.steveoberst.cryptseal.*;
import java.util.Arrays;
import java.util.Set;

class Smoke {
    private static void expect(Status status, Runnable call) {
        try { call.run(); }
        catch (CryptsealException error) {
            if (error.status() == status && error.code() == status.code()) return;
            throw error;
        }
        throw new AssertionError("Expected " + status);
    }

    private static void signing() {
        if (SigningKey.probe().capabilities().availability() != Capabilities.Availability.CANDIDATE)
            throw new AssertionError("Test fixture must provide signing on every platform");
        byte[] reference;
        SigningPublicKey publicKey;
        var algorithm = io.github.steveoberst.cryptseal.SigningAlgorithm.RSA_PKCS1_SHA256;
        try (var key = SigningKey.create()) {
            reference = key.reference();
            publicKey = key.publicKey();
            algorithm = key.algorithm();
            if (publicKey.algorithm() != algorithm) throw new AssertionError("Public key algorithm");
            if (!SigningPublicKey.fromDer(algorithm, publicKey.exportDer()).equals(publicKey))
                throw new AssertionError("Public key serialization");
            byte[] copy = publicKey.exportDer();
            copy[0] ^= 1;
            if (Arrays.equals(copy, publicKey.exportDer())) throw new AssertionError("Mutable public key");
            var selected = algorithm;
            expect(Status.INVALID_ARGUMENT, () -> SigningPublicKey.fromDer(selected, new byte[]{1}));
            byte[] data = {0, 1, -1};
            byte[] signature = key.sign(data);
            if (!publicKey.verify(data, signature))
                throw new AssertionError("Signing round trip");
            if (publicKey.verify(new byte[]{1}, signature))
                throw new AssertionError("Changed message verified");
            if (!publicKey.verify(new byte[0], key.sign(new byte[0])))
                throw new AssertionError("Empty signing round trip");
        }
        try (var key = SigningKey.open(reference)) {
            if (!publicKey.equals(key.publicKey())) throw new AssertionError("Signing key identity");
        }
        expect(Status.INVALID_REFERENCE, () -> SecureKey.open(reference).close());
        expect(Status.INVALID_REFERENCE, () -> SecureKey.deleteReference(reference));
        expect(Status.UNSUPPORTED, () -> SigningKey.deleteReference(reference));
        try (var storage = SecureKey.create()) {
            expect(Status.INVALID_REFERENCE, () -> SigningKey.open(storage.reference()).close());
        }
    }

    private static void operationOptions() {
        var canceled = OperationOptions.create();
        canceled.cancel();
        expect(Status.CANCELLED, () -> SecureKey.create("",
                KeyPolicy.DEFAULT, KeyProvider.system(), Authentication.automatic(), canceled));
        expect(Status.INVALID_ARGUMENT, () -> SecureKey.create("",
                KeyPolicy.DEFAULT, KeyProvider.system(), Authentication.automatic(), canceled));
        try (var key = SecureKey.create()) {
            var input = new byte[] {1, 2, 3};
            var aad = new byte[0];
            var encrypted = key.protect(input, aad, Authentication.automatic(),
                    OperationOptions.create());
            var output = key.unprotect(encrypted, aad, Authentication.automatic(),
                    OperationOptions.create());
            if (!Arrays.equals(input, output)) throw new AssertionError("Operation context round trip");
        }
    }

    public static void main(String[] args) throws InterruptedException {
        String selection = System.getProperty("cryptseal.binding", "auto");
        String expectedBinding = System.getProperty("cryptseal.test.binding", selection);
        if (!expectedBinding.equals("auto") && !expectedBinding.equals(Cryptseal.binding()))
            throw new AssertionError("Unexpected Java transport: " + Cryptseal.binding());
        System.out.println("Java transport: " + Cryptseal.binding());
        var report = SecureKey.probe().capabilities();
        var policyReport = SecureKey.probe(new KeyPolicy(Set.of(Capability.HARDWARE_BACKED))).capabilities();
        if (policyReport == null) throw new AssertionError("Policy probe returned no report");
        System.out.println(report);
        var providers = KeyProvider.discover();
        if (providers.isEmpty() || providers.getFirst() != KeyProvider.system())
            throw new AssertionError("System provider missing");
        if (KeyProvider.system().acceptsPinInput())
            throw new AssertionError("System provider must not collect platform PINs");
        var authentication = Authentication.pin(new byte[]{1, 2, 3, 4});
        expect(Status.INVALID_ARGUMENT, () -> SecureKey.create("", KeyPolicy.DEFAULT,
                KeyProvider.system(), authentication).close());
        expect(Status.INVALID_ARGUMENT, () -> SigningKey.create("", KeyPolicy.DEFAULT,
                KeyProvider.system(), authentication).close());
        boolean rejectedNullProvider = false;
        try { SecureKey.create("", KeyPolicy.DEFAULT, null, Authentication.automatic()); }
        catch (NullPointerException expected) { rejectedNullProvider = true; }
        if (!rejectedNullProvider) throw new AssertionError("Expected null provider rejection");
        boolean rejectedNullPolicy = false;
        try { SecureKey.create("", null, KeyProvider.system(), Authentication.automatic()); }
        catch (NullPointerException expected) { rejectedNullPolicy = true; }
        if (!rejectedNullPolicy) throw new AssertionError("Expected null policy rejection");
        if (args.length == 0) {
            if (report.availability() != Capabilities.Availability.CANDIDATE) {
                expect(report.reason(), () -> SecureKey.create().close());
            }
            return;
        }
        signing();
        operationOptions();
        expect(Status.SECURITY_POLICY, () -> SecureKey.create(
                new KeyPolicy(Set.of(Capability.FRESH_USER_VERIFICATION))).close());
        expect(Status.INVALID_ARGUMENT, () -> SecureKey.create("bad\nlabel", KeyPolicy.DEFAULT).close());
        expect(Status.LIMIT_EXCEEDED, () -> SecureKey.create("x".repeat(65), KeyPolicy.DEFAULT).close());
        byte[] binary = {0, 100, -1};
        byte[] aad = {2, 0};
        byte[] reference;
        byte[] ciphertext;
        try (var key = SecureKey.create("Demo vault", KeyPolicy.DEFAULT)) {
            reference = key.reference();
            ciphertext = key.protect(binary, aad);
            if (Arrays.equals(ciphertext, key.protect(binary, aad))) throw new AssertionError("Repeated ciphertext");
        }
        var key = SecureKey.open(reference);
        try (key; var other = SecureKey.create()) {
            if (!Arrays.equals(binary, key.unprotect(ciphertext, aad))) throw new AssertionError("Binary round trip");
            if (key.unprotect(key.protect(new byte[0])).length != 0) throw new AssertionError("Empty round trip");
            expect(Status.WRONG_KEY, () -> other.unprotect(ciphertext, aad));
            expect(Status.INVALID_CIPHERTEXT, () -> key.unprotect(ciphertext));
            ciphertext[ciphertext.length - 1] ^= 1;
            expect(Status.INVALID_CIPHERTEXT, () -> key.unprotect(ciphertext, aad));
            expect(Status.INCONCLUSIVE, key::checkGate);
            expect(Status.UNSUPPORTED, key::delete);
        }
        key.close();
        if (key.isOpen()) throw new AssertionError("Closed key still open");
        try { key.reference(); }
        catch (IllegalStateException closed) { return; }
        throw new AssertionError("Expected closed key");
    }
}
