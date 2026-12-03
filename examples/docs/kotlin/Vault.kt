import io.github.steveoberst.cryptseal.*

private val policy = KeyPolicy(setOf(Capability.PERSISTENT_KEYS))

// #region fido
fun selectedDevice(path: String): FidoDevice =
    FidoDevice.discover().firstOrNull { it.path() == path }
        ?: error("Selected authenticator is not attached")
fun createFido(path: String, authentication: FidoAuthentication): SecureKey =
    SecureKey.createFido(selectedDevice(path), "My app", policy, authentication)
fun openFido(path: String, reference: ByteArray): SecureKey =
    SecureKey.openFido(selectedDevice(path), reference, policy)
// #endregion fido

fun main(args: Array<String>) {
    val mode = args[0]
    val external = mode.startsWith("fido-")
    val pin = if (external) ExampleFiles.pin() else byteArrayOf()
    val authentication = if (pin.isEmpty()) FidoAuthentication.builtInUv()
        else FidoAuthentication.withPin(pin)
    val aad = "settings:1:account-42".toByteArray()
    try {
        when (mode) {
            "init", "fido-init" -> {
                ExampleFiles.absent("key.ref", "record.cse")
                val created = if (external) createFido(args[1], authentication)
                              else SecureKey.create("My app", policy)
                // #region enroll
                created.use { key ->
                    ExampleFiles.writeNew("key.ref", key.reference())
                    val data = "private setting".toByteArray()
                    ExampleFiles.writeNew("record.cse",
                        key.protect(data, aad, authentication))
                }
                // #endregion enroll
                println("Saved; run read in a separate process")
            }
            "read", "fido-read" -> {
                val reference = ExampleFiles.read("key.ref")
                val opened = if (external) openFido(args[1], reference)
                             else SecureKey.open(reference, policy)
                // #region reopen
                opened.use { key ->
                    val data = key.unprotect(
                        ExampleFiles.read("record.cse"), aad, authentication)
                    check(data.contentEquals("private setting".toByteArray()))
                }
                println("Recovered setting OK")
                // #endregion reopen
            }
            else -> error("Unknown command")
        }
    } finally { pin.fill(0) }
}
