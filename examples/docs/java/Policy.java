import io.github.steveoberst.cryptseal.*;
import java.util.Set;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

class Policy {
    public static void main(String[] args) throws Exception {
        var policy = new KeyPolicy(Set.of(
            Capability.HARDWARE_BACKED,
            Capability.DEVICE_BOUND,
            Capability.USER_VERIFICATION_REQUIRED));
        var preflight = SecureKey.probe(policy);
        var report = preflight.capabilities();
        if (!preflight.canCreate()) {
            System.out.println("Unavailable: " + report.reason());
            return;
        }
        var path = Path.of("policy.ref");
        if (Files.exists(path))
            throw new IllegalStateException("Use a new policy.ref filename");
        try (var key = SecureKey.create("Policy example", policy)) {
            Files.write(path, key.reference(), StandardOpenOption.CREATE_NEW);
            System.out.println("Enrollment succeeded: " + key.capabilities());
        } catch (CryptsealException error) {
            if (error.status() == Status.CANCELLED)
                System.out.println("Cancelled; preserve existing state");
            else if (error.status() == Status.SECURITY_POLICY)
                System.out.println(
                    "Requirement wasn't established; keep policy");
            else
                throw error;
        }
    }
}
