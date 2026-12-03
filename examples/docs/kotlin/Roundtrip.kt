import io.github.steveoberst.cryptseal.*
import io.github.steveoberst.cryptseal.KeyPolicy
import io.github.steveoberst.cryptseal.SecureKey

fun main() {
    val aad = "settings:1".toByteArray()
    val (reference, ciphertext) =
        SecureKey.create("My app", KeyPolicy.DEFAULT).use { key ->
            key.reference() to key.protect("private setting".toByteArray(), aad)
        }
    SecureKey.open(reference).use { key ->
        check(key.unprotect(ciphertext, aad)
            .contentEquals("private setting".toByteArray()))
    }
    println("Round trip OK")
}
