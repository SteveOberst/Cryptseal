import io.github.steveoberst.cryptseal.Cryptseal;
import io.github.steveoberst.cryptseal.SecureKey;
import io.github.steveoberst.cryptseal.SigningKey;

class SdkCheck {
    public static void main(String[] args) {
        System.out.println("Transport: " + Cryptseal.binding());
        System.out.println("Storage: " + SecureKey.probe());
        System.out.println("Signing: " + SigningKey.probe());
    }
}
