package io.github.steveoberst.cryptseal;

/** An operation failed in the Cryptseal native core. */
public final class CryptsealException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final int code;
    private final int detail;

    CryptsealException(int code, String message) { this(code, message, 0); }

    /** Creates an error carrying the C ABI status and the native operation's detail code. */
    public CryptsealException(int code, String message, int detail) {
        super(message);
        this.code = code;
        this.detail = detail;
    }

    /** Returns the native status. */
    public Status status() { return Status.decode(code); }

    /** Returns the original status code, including codes unknown to this SDK. */
    public int code() { return code; }

    /** Returns the platform error code where available, or zero. */
    public int nativeDetail() { return detail; }
}
