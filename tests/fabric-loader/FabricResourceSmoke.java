import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/** Exercises Fabric Loader's KnotClassLoader without starting or downloading Minecraft. */
public final class FabricResourceSmoke {
    private static final byte[] INVALID_NATIVE = {0x43, 0x53, 0x54, 0x45, 0x53, 0x54};

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Pass the built SDK JAR path");
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        String targetOs = os.startsWith("windows") ? "windows" : os.startsWith("mac") ? "macos" : "linux";
        String arch = switch (System.getProperty("os.arch", "").toLowerCase(java.util.Locale.ROOT)) {
            case "amd64", "x64", "x86_64" -> "x86_64";
            case "aarch64", "arm64" -> "aarch64";
            default -> throw new IllegalStateException("Unsupported smoke-test architecture");
        };
        String platform = targetOs + "-" + arch;
        String library = System.mapLibraryName("cryptseal");
        String resource = "META-INF/cryptseal/" + platform + "/" + library;
        Path sdkFixture = Files.createTempFile("cryptseal-fabric-sdk-", ".jar");
        addResource(Path.of(args[0]), sdkFixture, resource);
        Path mod = Files.createTempFile("cryptseal-fabric-mod-", ".jar");
        Path nestedSdk = Files.createTempFile("cryptseal-fabric-nested-sdk-", ".jar");
        writeModJar(sdkFixture, mod);
        extractNestedSdk(mod, nestedSdk);

        Class<?> envType = Class.forName("net.fabricmc.api.EnvType");
        @SuppressWarnings({"rawtypes", "unchecked"})
        Object client = Enum.valueOf((Class<? extends Enum>) envType.asSubclass(Enum.class), "CLIENT");
        Class<?> gameProvider = Class.forName("net.fabricmc.loader.impl.game.GameProvider");
        Class<?> knotType = Class.forName("net.fabricmc.loader.impl.launch.knot.KnotClassLoader");
        var constructor = knotType.getDeclaredConstructor(boolean.class, envType, gameProvider);
        constructor.setAccessible(true);
        ClassLoader knot = (ClassLoader) constructor.newInstance(true, client, null);
        var addUrl = knotType.getMethod("addUrlFwd", URL.class);
        addUrl.setAccessible(true);
        addUrl.invoke(knot, nestedSdk.toUri().toURL());

        try (InputStream stream = knot.getResourceAsStream(resource)) {
            if (stream == null || !java.util.Arrays.equals(stream.readAllBytes(), INVALID_NATIVE))
                throw new AssertionError("KnotClassLoader could not read the SDK native resource");
        }
        Class<?> cryptseal = Class.forName("io.github.steveoberst.cryptseal.Cryptseal", true, knot);
        if (cryptseal.getClassLoader() != knot)
            throw new AssertionError("The SDK was not defined by KnotClassLoader");
        Object loadStatus = cryptseal.getMethod("loadStatus").invoke(null);
        if (!loadStatus.getClass().getSimpleName().equals("LoadError"))
            throw new AssertionError("Expected invalid test native to produce LoadError: " + loadStatus);

        Path extractionRoot = Path.of(System.getProperty("java.io.tmpdir"), "cryptseal", "dev", platform);
        try (var instances = Files.list(extractionRoot)) {
            Path extracted = instances.filter(Files::isDirectory)
                    .map(directory -> directory.resolve(library))
                    .filter(Files::isRegularFile).findFirst()
                    .orElseThrow(() -> new AssertionError("Knot resource was not extracted"));
            if (!java.util.Arrays.equals(Files.readAllBytes(extracted), INVALID_NATIVE))
                throw new AssertionError("Extracted resource bytes did not match the Fabric fixture");
        }
        System.out.println("PASS: Fabric " + net.fabricmc.loader.impl.FabricLoaderImpl.VERSION
                + " KnotClassLoader loaded SDK classes, read the native resource, and extracted it");
    }

    private static void addResource(Path source, Path target, String resource) throws Exception {
        try (JarFile input = new JarFile(source.toFile());
             JarOutputStream output = new JarOutputStream(Files.newOutputStream(target))) {
            Enumeration<JarEntry> entries = input.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.getName().startsWith("META-INF/cryptseal/")) continue;
                output.putNextEntry(new JarEntry(entry.getName()));
                if (!entry.isDirectory()) {
                    try (InputStream stream = input.getInputStream(entry)) { stream.transferTo(output); }
                }
                output.closeEntry();
            }
            output.putNextEntry(new JarEntry(resource));
            output.write(INVALID_NATIVE);
            output.closeEntry();
        }
    }

    private static void writeModJar(Path sdk, Path mod) throws Exception {
        try (JarOutputStream output = new JarOutputStream(Files.newOutputStream(mod))) {
            output.putNextEntry(new JarEntry("fabric.mod.json"));
            output.write(("{\"schemaVersion\":1,\"id\":\"cryptseal_smoke\",\"version\":\"1.0.0\","
                    + "\"environment\":\"*\",\"jars\":[{\"file\":\"META-INF/jars/cryptseal-sdk.jar\"}]}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            output.closeEntry();
            output.putNextEntry(new JarEntry("META-INF/jars/cryptseal-sdk.jar"));
            Files.copy(sdk, output);
            output.closeEntry();
        }
    }

    private static void extractNestedSdk(Path mod, Path sdk) throws Exception {
        try (JarFile input = new JarFile(mod.toFile())) {
            var entry = input.getJarEntry("META-INF/jars/cryptseal-sdk.jar");
            if (entry == null) throw new AssertionError("Fabric Jar-in-Jar SDK entry is missing");
            try (InputStream stream = input.getInputStream(entry)) {
                Files.copy(stream, sdk, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }
}
