import io.github.steveoberst.cryptseal.*
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

object ExampleFiles {
    fun read(name: String): ByteArray =
        Files.newInputStream(Path.of(name)).use { input ->
            input.readNBytes(1024 * 1024 + 1).also {
                require(it.size <= 1024 * 1024) { "Sample file > 1 MiB" }
            }
        }
    fun writeNew(name: String, data: ByteArray) {
        Files.write(Path.of(name), data, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE)
    }
    fun absent(vararg names: String) {
        require(names.none { Files.exists(Path.of(it)) }) { "File exists" }
    }
    fun pin(): ByteArray {
        val console = checkNotNull(System.console()) { "Use a terminal" }
        val password = checkNotNull(console.readPassword(
            "Authenticator PIN (empty for built-in UV): "))
        return try { String(password).toByteArray() }
               finally { password.fill('\u0000') }
    }
}
