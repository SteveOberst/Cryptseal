package io.github.steveoberst.cryptseal.internal;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Keeps each extraction private to its JVM and reclaims files after that JVM exits. */
final class WindowsNativeFiles {
    private static final String PREFIX = "instance-";
    private static final String LEASE = ".cryptseal-lease";
    private static final byte LEASE_VERSION = 1;

    // Keep the channel open for the lifetime of the using class loader. Windows
    // closes it at process exit, after which a later JVM can claim this directory.
    private static final List<FileLock> LIVE = new ArrayList<>();

    private WindowsNativeFiles() {}

    static Path create(Path root, Path parent, String platform) throws IOException {
        cleanOldInstances(root, platform);
        var directory = Files.createTempDirectory(parent, PREFIX);
        var channel = FileChannel.open(directory.resolve(LEASE), CREATE_NEW, WRITE);
        boolean held = false;
        try {
            var lock = channel.lock();
            // Write the marker only after owning the lock. A crash before this
            // point can leave an empty directory, with no extracted libraries.
            if (channel.write(ByteBuffer.wrap(new byte[] {LEASE_VERSION})) != 1) {
                throw new IOException("Could not mark the native extraction directory");
            }
            synchronized (LIVE) { LIVE.add(lock); }
            held = true;
            return directory;
        } finally {
            if (!held) channel.close();
        }
    }

    private static void cleanOldInstances(Path root, String platform) {
        try {
            var canonicalRoot = root.toRealPath();
            try (var versions = Files.newDirectoryStream(canonicalRoot)) {
                for (var version : versions) {
                    if (plainDirectory(version)) cleanPlatform(version.resolve(platform));
                }
            }
        } catch (IOException | DirectoryIteratorException | SecurityException ignored) {
            // Housekeeping must not prevent a new extraction.
        }
    }

    private static void cleanPlatform(Path parent) throws IOException {
        if (!plainDirectory(parent)) return;
        try (var entries = Files.newDirectoryStream(parent, PREFIX + "*")) {
            for (var directory : entries) {
                try {
                    if (plainDirectory(directory)) cleanInstance(directory);
                } catch (IOException | DirectoryIteratorException |
                         OverlappingFileLockException | SecurityException ignored) {
                    // Retry at the next load if Windows or another process owns a file.
                }
            }
        }
    }

    private static boolean plainDirectory(Path path) throws IOException {
        // toRealPath also catches Windows directory junctions.
        return Files.isDirectory(path, NOFOLLOW_LINKS) && path.equals(path.toRealPath());
    }

    private static void cleanInstance(Path directory) throws IOException {
        var lease = directory.resolve(LEASE);
        if (!Files.isRegularFile(lease, NOFOLLOW_LINKS)) return;
        try (var channel = FileChannel.open(lease, READ, WRITE, NOFOLLOW_LINKS);
             var lock = channel.tryLock()) {
            if (lock == null || channel.size() != 1) return;
            var marker = ByteBuffer.allocate(1);
            if (channel.read(marker) != 1 || marker.get(0) != LEASE_VERSION) return;

            List<Path> libraries = new ArrayList<>();
            try (var entries = Files.newDirectoryStream(directory)) {
                for (var file : entries) {
                    if (file.equals(lease)) continue;
                    if (!file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".dll") ||
                            !Files.isRegularFile(file, NOFOLLOW_LINKS)) return;
                    libraries.add(file);
                }
            }
            for (var file : libraries) Files.deleteIfExists(file);
        }
        Files.deleteIfExists(lease);
        Files.deleteIfExists(directory);
    }
}
