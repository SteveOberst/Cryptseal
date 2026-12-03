import io.github.steveoberst.cryptseal.*;
import io.github.steveoberst.cryptseal.Cryptseal;
class Probe {
    public static void main(String[] args) {
        System.out.println(SecureKey.probe().capabilities());
        for (var device : FidoDevice.discover())
            System.out.println("FIDO2: " + device.path());
    }
}
