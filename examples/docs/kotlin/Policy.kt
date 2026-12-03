import io.github.steveoberst.cryptseal.*
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

fun main() {
    val policy = KeyPolicy(setOf(
        Capability.HARDWARE_BACKED,
        Capability.DEVICE_BOUND,
        Capability.USER_VERIFICATION_REQUIRED
    ))
    val preflight = SecureKey.probe(policy)
    val report = preflight.capabilities()
    if (!preflight.canCreate()) {
        println("Unavailable: " + report.reason())
        return
    }
    val path = Path.of("policy.ref")
    check(!Files.exists(path)) { "Use a new policy.ref filename" }
    try {
        SecureKey.create("Policy example", policy).use { key ->
            Files.write(path, key.reference(), StandardOpenOption.CREATE_NEW)
            println("Enrollment succeeded: " + key.capabilities())
        }
    } catch (error: CryptsealException) {
        when (error.status()) {
            Status.CANCELLED -> println("Cancelled; preserve existing state")
            Status.SECURITY_POLICY -> println("Requirement absent; keep policy")
            else -> throw error
        }
    }
}
