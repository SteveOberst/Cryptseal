import io.github.steveoberst.cryptseal.*

private val policy = KeyPolicy(setOf(Capability.PERSISTENT_KEYS))

// #region provider
fun selectedProvider(index: String): KeyProvider =
    KeyProvider.discover()[index.toInt()] // Selection for this invocation only.
fun createKey(provider: KeyProvider, auth: Authentication): SecureKey =
    SecureKey.create("My app", policy, provider, auth)
fun openKey(provider: KeyProvider, reference: ByteArray): SecureKey =
    SecureKey.open(reference, policy, provider)
// #endregion provider

fun main(args: Array<String>) {
    val mode = args[0]
    if (mode == "providers") {
        KeyProvider.discover().forEachIndexed { index, provider ->
            println("$index: ${provider.displayName()} " +
                SecureKey.probe(policy, provider).capabilities())
        }
        return
    }
    val provider = if (mode.startsWith("provider-")) selectedProvider(args[1])
                   else KeyProvider.system()
    var pin = byteArrayOf()
    var authentication = Authentication.automatic()
    if ("--pin" in args) {
        require(provider.acceptsPinInput()) { "Provider uses system UI" }
        pin = ExampleFiles.pin()
        authentication = Authentication.pin(pin)
    }
    val aad = "settings:1:account-42".toByteArray()
    try {
        when (mode) {
            "init", "provider-init" -> {
                ExampleFiles.absent("key.ref", "record.cse")
                val created = createKey(provider, authentication)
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
            "read", "provider-read" -> {
                val reference = ExampleFiles.read("key.ref")
                val opened = openKey(provider, reference)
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
