import io.github.steveoberst.cryptseal.*
import io.github.steveoberst.cryptseal.Cryptseal
fun main() {
    println(SecureKey.probe().capabilities())
    for (device in FidoDevice.discover()) println("FIDO2: " + device.path())
}
