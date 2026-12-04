import io.github.steveoberst.cryptseal.Cryptseal;
import io.github.steveoberst.cryptseal.LoadStatus;

/** Checks repeated nonthrowing loading and the operation failure path without native resources. */
class LoadStatusCheck {
    public static void main(String[] args) {
        boolean first = Cryptseal.load();
        boolean second = Cryptseal.load();
        if (first || second) throw new AssertionError("Expected missing native resources to fail");
        LoadStatus status = Cryptseal.loadStatus();
        if (!(status instanceof LoadStatus.LoadError || status instanceof LoadStatus.UnsupportedPlatform)
                || status.loaded())
            throw new AssertionError("Expected a cached unavailable status: " + status);
        if (Cryptseal.loadStatus() != status) throw new AssertionError("Load status was not cached");
        try {
            Cryptseal.binding();
        } catch (RuntimeException failure) {
            throw new AssertionError("Binding diagnostics must work after a load failure", failure);
        }
    }
}
