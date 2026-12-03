import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

final class ExampleFiles {
    private ExampleFiles() {}
    static byte[] read(String name) throws IOException {
        try (var input = Files.newInputStream(Path.of(name))) {
            var data = input.readNBytes(1024 * 1024 + 1);
            if (data.length > 1024 * 1024)
                throw new IOException("Sample files are limited to 1 MiB");
            return data;
        }
    }
    static void writeNew(String name, byte[] data) throws IOException {
        Files.write(Path.of(name), data, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
    }
    static void absent(String... names) throws IOException {
        for (var name : names)
            if (Files.exists(Path.of(name)))
                throw new IOException("File exists");
    }
    static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
    static byte[] pin() {
        var console = System.console();
        if (console == null)
            throw new IllegalStateException("Use a terminal");
        var password =
            console.readPassword("Authenticator PIN (empty for built-in UV): ");
        if (password == null)
            throw new IllegalStateException("PIN entry ended");
        try {
            return bytes(new String(password));
        } finally {
            Arrays.fill(password, '\0');
        }
    }
}
