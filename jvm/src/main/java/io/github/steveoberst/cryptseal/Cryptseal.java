package io.github.steveoberst.cryptseal;

/** Library transport diagnostics. Key operations belong to SecureKey and SigningKey. */
public final class Cryptseal {
    private Cryptseal() {}

    /** Returns the selected Java transport, either "jni" or "jna". Selection is fixed for this class loader. */
    public static String binding() { return Bindings.api().name(); }

}
