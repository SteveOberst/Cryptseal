package io.github.steveoberst.cryptseal;

import io.github.steveoberst.cryptseal.internal.NativeBindings;

final class Bindings {
    private static volatile NativeBindings api;
    private static volatile LoadStatus loadStatus;
    private static volatile String selected = "jni";

    private Bindings() {}
    static NativeBindings api() {
        ensureLoaded();
        if (api == null) throw new CryptsealException(Status.UNSUPPORTED.code(), message(loadStatus));
        return api;
    }

    static LoadStatus loadStatus() { ensureLoaded(); return loadStatus; }
    static String binding() { ensureLoaded(); return selected; }

    static void requireLoaded() {
        var status = loadStatus();
        if (status instanceof LoadStatus.UnsupportedPlatform)
            throw new CryptsealException(Status.UNSUPPORTED.code(), "Platform or architecture unsupported");
        if (status instanceof LoadStatus.LoadError error)
            throw new CryptsealException(Status.UNSUPPORTED.code(), message(error));
    }

    private static String message(LoadStatus status) {
        return status instanceof LoadStatus.LoadError error ? error.message()
                : "Platform or architecture unsupported";
    }

    private static synchronized void ensureLoaded() {
        if (loadStatus != null) return;
        String platform = "unknown";
        String selection = System.getProperty("cryptseal.binding", "auto");
        selected = selection.equals("auto") ? "jni" : selection;
        try {
            if (!selection.equals("auto") && !selection.equals("jna") && !selection.equals("jni"))
                throw new IllegalArgumentException("cryptseal.binding must be auto, jna, or jni");
            platform = io.github.steveoberst.cryptseal.internal.NativeLibrary.platform();
            if (platform == null) {
                loadStatus = new LoadStatus.UnsupportedPlatform(
                        System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
                return;
            }
            api = select(selection);
            loadStatus = api.name().equals("jni") ? Native.loadStatus()
                    : api.loaded() ? new LoadStatus.Loaded(platform)
                            : new LoadStatus.UnsupportedPlatform(
                                    System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
        } catch (LinkageError | RuntimeException failure) {
            String message = failure.getMessage() == null ? failure.getClass().getSimpleName() : failure.getMessage();
            loadStatus = new LoadStatus.LoadError(platform, message, failure);
        }
    }

    private static NativeBindings select(String selection) {
        if (!selection.equals("jni")) {
            try {
                Class<?> provider = Class.forName("io.github.steveoberst.cryptseal.jna.internal.JnaBindings", true,
                        Bindings.class.getClassLoader());
                return (NativeBindings) provider.getConstructor().newInstance();
            } catch (ClassNotFoundException missing) {
                if (selection.equals("jna"))
                    throw new IllegalStateException("Add the cryptseal-jna dependency to use JNA", missing);
            } catch (ReflectiveOperationException error) {
                throw new IllegalStateException("Could not initialize the Cryptseal JNA adapter", error);
            }
        }
        return new JniBindings();
    }

}
