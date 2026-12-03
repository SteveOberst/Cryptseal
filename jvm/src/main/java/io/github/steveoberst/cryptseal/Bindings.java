package io.github.steveoberst.cryptseal;

import io.github.steveoberst.cryptseal.internal.NativeBindings;

final class Bindings {
    private static final NativeBindings API = select();

    private Bindings() {}
    static NativeBindings api() { return API; }
    static void requireLoaded() {
        if (!API.loaded()) throw new CryptsealException(Status.UNSUPPORTED.code(), "Platform or architecture unsupported");
    }

    private static NativeBindings select() {
        String selection = System.getProperty("cryptseal.binding", "auto");
        if (!selection.equals("auto") && !selection.equals("jna") && !selection.equals("jni"))
            throw new IllegalArgumentException("cryptseal.binding must be auto, jna, or jni");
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
