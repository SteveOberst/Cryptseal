import io.github.steveoberst.cryptseal.*
import io.github.steveoberst.cryptseal.Capability
import io.github.steveoberst.cryptseal.Cryptseal
import io.github.steveoberst.cryptseal.KeyPolicy
import io.github.steveoberst.cryptseal.SecureKey
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

fun main(args: Array<String>) {
    require(args.size <= 1) { "At most one reference filename is allowed" }
    val referenceName = args.firstOrNull()
    println(SecureKey.probe().capabilities())
    if (referenceName == null) return
    val path = Path.of(referenceName)
    val policy = KeyPolicy(setOf(Capability.USER_VERIFICATION_REQUIRED))
    val plaintext = byteArrayOf(0, 1, 2, -1)
    val ciphertext = SecureKey.create("Demo vault", policy).use { key ->
        try {
            Files.write(path, key.reference(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        } catch (failure: Exception) {
            try { key.delete() } catch (_: Exception) { /* Preserve the reference write failure. */ }
            throw failure
        }
        key.protect(plaintext)
    }
    SecureKey.open(Files.readAllBytes(path), policy).use { key ->
        check(key.unprotect(ciphertext).contentEquals(plaintext))
    }
    println("Round trip OK")
}
