import io.github.steveoberst.cryptseal.Cryptseal;
import io.github.steveoberst.cryptseal.CryptsealException;
import io.github.steveoberst.cryptseal.LoadStatus;
import io.github.steveoberst.cryptseal.Capabilities;
import io.github.steveoberst.cryptseal.SecureKey;
import io.github.steveoberst.cryptseal.SigningKey;
import io.github.steveoberst.cryptseal.Status;

/** Checks repeated nonthrowing loading and the operation failure path without native resources. */
class LoadStatusCheck {
    public static void main(String[] args) {
        boolean first = Cryptseal.load();
        boolean second = Cryptseal.load();
        if (first || second) throw new AssertionError("Expected missing native resources to fail");
        LoadStatus status = Cryptseal.loadStatus();
        String scenario = args.length == 0 ? "missing" : args[0];
        if (status.loaded()) throw new AssertionError("Expected unavailable status: " + status);
        if (scenario.equals("unsupported") && !(status instanceof LoadStatus.UnsupportedPlatform))
            throw new AssertionError("Expected unsupported platform status: " + status);
        if (scenario.equals("missing") && !(status instanceof LoadStatus.LoadError ||
                status instanceof LoadStatus.UnsupportedPlatform))
            throw new AssertionError("Expected load error or unsupported platform: " + status);
        if (!scenario.equals("unsupported") && !scenario.equals("missing")
                && !(status instanceof LoadStatus.LoadError))
            throw new AssertionError("Expected native load error: " + status);
        if (Cryptseal.loadStatus() != status) throw new AssertionError("Load status was not cached");
        if (Cryptseal.binding().isEmpty()) throw new AssertionError("Missing binding diagnostic");
        var storage = SecureKey.probe();
        var signing = SigningKey.probe();
        if (storage.canCreate() || storage.capabilities().availability() != Capabilities.Availability.UNSUPPORTED)
            throw new AssertionError("Storage probe did not return unavailable capabilities");
        if (signing.canCreate() || signing.capabilities().availability() != Capabilities.Availability.UNSUPPORTED)
            throw new AssertionError("Signing probe did not return unavailable capabilities");
        var reason = status instanceof LoadStatus.LoadError ? Status.LIBRARY_NOT_LOADED : Status.UNSUPPORTED;
        if (storage.capabilities().reason() != reason || signing.capabilities().reason() != reason)
            throw new AssertionError("Unexpected unavailable reason: " + reason);
        expectUnavailable(reason, () -> SecureKey.create());
        expectUnavailable(reason, () -> SigningKey.create());
    }

    private static void expectUnavailable(Status reason, Runnable operation) {
        try {
            operation.run();
        } catch (CryptsealException expected) {
            if (expected.status() != reason) throw new AssertionError("Unexpected status", expected);
            return;
        } catch (LinkageError escaped) {
            throw new AssertionError("Expected load failure to use CryptsealException", escaped);
        }
        throw new AssertionError("Expected operation to fail when the native library is unavailable");
    }
}
