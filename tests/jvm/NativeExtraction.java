import io.github.steveoberst.cryptseal.Cryptseal;
import java.nio.file.Files;
import java.nio.file.Path;

/** Loads the packaged native library without opening any authentication UI. */
class NativeExtraction {
    public static void main(String[] args) throws Exception {
        if (!Cryptseal.load()) throw new AssertionError(Cryptseal.loadStatus());
        if (args.length != 0) {
            Files.createFile(Path.of(args[0]));
            System.in.read();
        }
    }
}
