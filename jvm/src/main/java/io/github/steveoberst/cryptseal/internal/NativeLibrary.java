package io.github.steveoberst.cryptseal.internal;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/** Internal shared native extraction for the JNI and JNA adapters. */
public final class NativeLibrary {
    private NativeLibrary() {}

    /** Returns the packaged target identifier, or null when this JVM target is unsupported. */
    public static String platform() { return detectPlatform(); }

    private static String detectPlatform() {
        String configured = System.getProperty("cryptseal.native.platform");
        if (configured != null && !configured.isBlank()) return configured;
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        os = os.startsWith("windows") ? "windows" : os.startsWith("mac") ? "macos"
                : os.startsWith("linux") ? "linux" : "";
        String arch = switch (System.getProperty("os.arch", "").toLowerCase(Locale.ROOT)) {
            case "amd64", "x64", "x86_64" -> "x86_64";
            case "aarch64", "arm64" -> "aarch64";
            default -> "";
        };
        return os.isEmpty() || arch.isEmpty() ? null : os + "-" + arch;
    }

    private static java.io.InputStream resource(String name) {
        var stream = NativeLibrary.class.getResourceAsStream(name);
        if (stream != null) return stream;
        var loader = NativeLibrary.class.getClassLoader();
        return loader == null ? ClassLoader.getSystemResourceAsStream(name.replaceFirst("^/", ""))
                : loader.getResourceAsStream(name.replaceFirst("^/", ""));
    }

    /**
     * Extracts the packaged library and preloads its packaged dependencies, or returns null for an
     * unsupported target.
     */
    public static Path extract() {
        String platform = platform();
        if (platform == null)
            return null;
        if (!safe(platform)) throw new IllegalArgumentException("Invalid native platform setting");
        String file = System.mapLibraryName("cryptseal");
        String resource = "/META-INF/cryptseal/" + platform + "/" + file;
        try (var source = resource(resource)) {
            if (source == null) {
                if (platform.equals("windows-x86_64") || platform.equals("macos-aarch64") ||
                        platform.equals("linux-x86_64"))
                    throw new UnsatisfiedLinkError("Missing Cryptseal resource " + resource);
                return null;
            }
            String version = System.getProperty("cryptseal.native.version",
                    NativeLibrary.class.getPackage().getImplementationVersion() == null
                            ? "dev" : NativeLibrary.class.getPackage().getImplementationVersion());
            if (!safe(version) || !safe(platform)) throw new IOException("Invalid native extraction directory setting");
            var parent = Path.of(System.getProperty("java.io.tmpdir"), "cryptseal", version, platform);
            Files.createDirectories(parent);
            var directory = Files.createTempDirectory(parent, "instance-");
            directory.toFile().deleteOnExit();
            String[] dependencies = new String[0];
            String base = resource.substring(0, resource.lastIndexOf('/') + 1);
            try (var manifest =
                     resource(base + "dependencies.txt")) {
                if (manifest != null)
                    dependencies = new String(manifest.readAllBytes(), StandardCharsets.UTF_8)
                                       .lines()
                                       .filter(line -> !line.isBlank())
                                       .toArray(String[] ::new);
            }
            for (String dependency : dependencies) {
                if (dependency.contains("/") || dependency.contains("\\") ||
                    dependency.contains(".."))
                    throw new IOException("Invalid bundled native dependency name");
                try (var bundled = resource(base + dependency)) {
                    if (bundled == null)
                        throw new IOException("Missing bundled dependency: " + dependency);
                    {
                        var target = directory.resolve(dependency);
                        target.toFile().deleteOnExit();
                        Files.copy(bundled, target);
                        System.load(target.toAbsolutePath().toString());
                    }
                }
            }
            var library = directory.resolve(file);
            library.toFile().deleteOnExit();
            Files.copy(source, library);
            return library.toAbsolutePath();
        } catch (IOException failure) {
            var error = new UnsatisfiedLinkError(
                    "Could not extract the packaged Cryptseal library: " + failure.getMessage());
            error.initCause(failure);
            throw error;
        }
    }

    private static boolean safe(String value) {
        return value != null && !value.isBlank() && !value.equals(".") && !value.equals("..")
                && !value.contains("/") && !value.contains("\\") && value.indexOf('\0') < 0;
    }
}
