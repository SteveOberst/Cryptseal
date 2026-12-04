import io.github.steveoberst.cryptseal.*
import io.github.steveoberst.cryptseal.Cryptseal
fun main() {
    println(SecureKey.probe().capabilities())
    for (provider in KeyProvider.discover()) {
        println(provider.displayName() + ": encryption=" +
            SecureKey.probe(KeyPolicy.DEFAULT, provider).canCreate() +
            ", signing=" +
            SigningKey.probe(KeyPolicy.DEFAULT, provider).canCreate())
    }
}
