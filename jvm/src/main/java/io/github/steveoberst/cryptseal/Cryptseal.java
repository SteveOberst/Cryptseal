package io.github.steveoberst.cryptseal;

/** Library transport diagnostics. Key operations belong to SecureKey and SigningKey. */
public final class Cryptseal {
    private Cryptseal() {}

    /** Returns the selected Java transport, either "jni" or "jna". Selection is fixed for this class loader. */
    public static String binding() { return Bindings.binding(); }

    /** Attempts to load the native library without throwing for platform or native loading failures. */
    public static boolean load() { return loadStatus().loaded(); }

    /** Returns the cached native library loading result for this class loader. */
    public static LoadStatus loadStatus() { return Bindings.loadStatus(); }

}
