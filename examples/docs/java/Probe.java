import io.github.steveoberst.cryptseal.*;
import io.github.steveoberst.cryptseal.Cryptseal;
class Probe {
    public static void main(String[] args) {
        System.out.println(SecureKey.probe().capabilities());
        for (var provider : KeyProvider.discover())
            System.out.println(provider.displayName() + ": encryption="
                + SecureKey.probe(KeyPolicy.DEFAULT, provider).canCreate()
                + ", signing="
                + SigningKey.probe(KeyPolicy.DEFAULT, provider).canCreate());
    }
}
