import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

import net.fabricmc.api.EnvType;
import net.fabricmc.loader.impl.FabricLoaderImpl;
import net.fabricmc.loader.impl.discovery.DirectoryModCandidateFinder;
import net.fabricmc.loader.impl.discovery.ModCandidateImpl;
import net.fabricmc.loader.impl.discovery.ModDiscoverer;
import net.fabricmc.loader.impl.game.GameProvider;
import net.fabricmc.loader.impl.launch.knot.Knot;
import net.fabricmc.loader.impl.metadata.DependencyOverrides;
import net.fabricmc.loader.impl.metadata.VersionOverrides;

/** Exercises Fabric Loader's nested mod discovery and KnotClassLoader without Minecraft. */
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
        writeModJar(sdkFixture, mod);

        Path gameDir = Files.createTempDirectory("cryptseal-fabric-game-");
        new Knot(EnvType.CLIENT);
        GameProvider provider = (GameProvider) java.lang.reflect.Proxy.newProxyInstance(
                GameProvider.class.getClassLoader(), new Class<?>[] {GameProvider.class},
                (proxy, method, values) -> switch (method.getName()) {
                    case "getLaunchDirectory" -> gameDir;
                    case "getBuiltinMods" -> List.of();
                    case "toString" -> "Cryptseal Fabric smoke provider";
                    default -> defaultValue(method.getReturnType());
                });
        FabricLoaderImpl loader = FabricLoaderImpl.INSTANCE;
        loader.setGameProvider(provider);
        Path mods = gameDir.resolve("mods");
        Files.createDirectories(mods);
        Files.copy(mod, mods.resolve("cryptseal-smoke.jar"));
        ModDiscoverer discoverer = new ModDiscoverer(new VersionOverrides(),
                new DependencyOverrides(gameDir.resolve("config")));
        discoverer.addCandidateFinder(new DirectoryModCandidateFinder(mods, false));
        var candidates = discoverer.discoverMods(loader, new HashMap<>());
        ModCandidateImpl root = candidates.stream().filter(candidate -> candidate.getId().equals("cryptseal_smoke"))
                .findFirst().orElseThrow(() -> new AssertionError("Fabric did not discover the outer mod"));
        ModCandidateImpl nested = root.getNestedMods().stream()
                .filter(candidate -> candidate.getId().equals("cryptseal_sdk"))
                .findFirst().orElseThrow(() -> new AssertionError("Fabric did not discover the nested SDK mod"));
        Path nestedSdk = nested.copyToDir(Files.createTempDirectory("cryptseal-fabric-nested-"), true);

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
        System.out.println("PASS: Fabric " + FabricLoaderImpl.VERSION
                + " ModDiscoverer found the nested SDK; KnotClassLoader loaded it and extracted its native resource");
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
            output.putNextEntry(new JarEntry("fabric.mod.json"));
            output.write(("{\"schemaVersion\":1,\"id\":\"cryptseal_sdk\",\"version\":\"0.1.0\","
                    + "\"environment\":\"*\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8));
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

    private static Object defaultValue(Class<?> type) {
        if (type == boolean.class) return false;
        if (type == byte.class) return (byte) 0;
        if (type == short.class) return (short) 0;
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        if (type == float.class) return 0f;
        if (type == double.class) return 0d;
        if (type == char.class) return '\0';
        return null;
    }
}
