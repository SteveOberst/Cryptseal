import io.github.steveoberst.cryptseal.*

fun main(args: Array<String>) {
    when (args[0]) {
        "init" -> {
            ExampleFiles.absent("signing.ref", "public.der", "algorithm.txt")
            // #region enroll
            SigningKey.create("My app signing", KeyPolicy.DEFAULT).use { key ->
                ExampleFiles.writeNew("signing.ref", key.reference())
                ExampleFiles.writeNew("public.der", key.publicKey().exportDer())
                ExampleFiles.writeNew("algorithm.txt", key.algorithm().code()
                                      .toString().toByteArray())
            }
            // #endregion enroll
            println("Signing credential saved")
        }
        "sign" -> {
            ExampleFiles.absent("message.bin", "signature.bin")
            // #region sign
            SigningKey.open(ExampleFiles.read("signing.ref")).use { key ->
                val message = "approval:invoice-42:sequence-1".toByteArray()
                val signature = key.sign(message)
                ExampleFiles.writeNew("message.bin", message)
                ExampleFiles.writeNew("signature.bin", signature)
            }
            // #endregion sign
            println("Message signed")
        }
        "verify" -> {
            // #region verify
            // Authenticate the public key and algorithm before trusting them.
            val code = String(ExampleFiles.read("algorithm.txt")).toInt()
            val algorithm = SigningAlgorithm.entries.first { it.code() == code }
            val publicKey = SigningPublicKey.fromDer(algorithm,
                ExampleFiles.read("public.der"))
            check(publicKey.verify(
                ExampleFiles.read("message.bin"),
                ExampleFiles.read("signature.bin"))) { "Signature rejected" }
            println("Signature valid")
            // #endregion verify
        }
        else -> error("Use init/sign/verify")
    }
}
