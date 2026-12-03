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
        var devices = FidoDevice.discover();
        if (devices.stream().anyMatch(device -> device.path().isEmpty()))
            throw new AssertionError("Empty FIDO2 device path");
        boolean rejectedNullDevice = false;
        try { SecureKey.createFido(null, "", KeyPolicy.DEFAULT, FidoAuthentication.builtInUv()); }
        catch (NullPointerException expected) { rejectedNullDevice = true; }
        if (!rejectedNullDevice) throw new AssertionError("Expected null FIDO2 device rejection");
        boolean rejectedNullPolicy = false;
        try { SecureKey.createFido(new FidoDevice("test-device"), "",
                null, FidoAuthentication.builtInUv()); }
        catch (NullPointerException expected) { rejectedNullPolicy = true; }
        if (!rejectedNullPolicy) throw new AssertionError("Expected null FIDO2 policy rejection");
        boolean rejectedNulPath = false;
        try { SecureKey.createFido(new FidoDevice("bad\0path"), "",
                KeyPolicy.DEFAULT, FidoAuthentication.builtInUv()); }
        catch (CryptsealException expected) {
            rejectedNulPath = expected.status() == Status.INVALID_ARGUMENT;
        }
        if (!rejectedNulPath) throw new AssertionError("Expected NUL FIDO2 path rejection");
        if (args.length == 0) {
            if (report.availability() != Capabilities.Availability.CANDIDATE) {
                expect(report.reason(), () -> SecureKey.create().close());
            }
            return;
        }
        signing();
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
