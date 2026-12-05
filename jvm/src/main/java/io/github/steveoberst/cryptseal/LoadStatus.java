package io.github.steveoberst.cryptseal;

/** Describes whether the Cryptseal native library is available to this class loader. */
public sealed interface LoadStatus
        permits LoadStatus.Loaded, LoadStatus.UnsupportedPlatform, LoadStatus.LoadError {
    /** Returns whether the native library loaded successfully. */
    default boolean loaded() { return this instanceof Loaded; }

    /** The native library loaded successfully. */
    record Loaded(String platform) implements LoadStatus {}

    /** The current operating system or architecture has no packaged native library. */
    record UnsupportedPlatform(String operatingSystem, String architecture) implements LoadStatus {}

    /** A supported platform failed to extract, link, or validate the native library. */
    record LoadError(String platform, String message, Throwable cause) implements LoadStatus {}
}
