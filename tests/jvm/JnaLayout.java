import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import io.github.steveoberst.cryptseal.jna.internal.generated.CryptsealLibrary;
import io.github.steveoberst.cryptseal.jna.internal.generated.cs_buffer;
import io.github.steveoberst.cryptseal.jna.internal.generated.cs_capabilities;

/** Checks the generated mapping's actual 64-bit JNA layout and pointer indirection. */
class JnaLayout {
    public static void main(String[] args) throws Exception {
        if (Native.POINTER_SIZE != 8 || Native.SIZE_T_SIZE != 8) throw new AssertionError("Expected a 64-bit ABI");
        var buffer = new cs_buffer();
        if (buffer.size() != 16 || cs_buffer.class.getField("size").getType() != long.class)
            throw new AssertionError("Incorrect size_t mapping");
        buffer.data = new Pointer(0x1234567887654321L);
        buffer.size = 0x1122334455667788L;
        buffer.write();
        if (Pointer.nativeValue(buffer.getPointer().getPointer(0)) != Pointer.nativeValue(buffer.data) ||
                buffer.getPointer().getLong(8) != buffer.size)
            throw new AssertionError("Incorrect buffer field offsets");
        var report = new cs_capabilities();
        if (report.size() != 28) throw new AssertionError("Incorrect capability structure size");
        report.native_detail = 0x87654321;
        report.write();
        if (report.getPointer().getInt(24) != report.native_detail)
            throw new AssertionError("Incorrect capability field offset");
        CryptsealLibrary.class.getMethod("cs_key_create", int.class, PointerByReference.class);
        CryptsealLibrary.class.getMethod("cs_protect", Pointer.class, Pointer.class, long.class,
                Pointer.class, long.class, cs_buffer.class);
        CryptsealLibrary.class.getMethod("cs_key_close", Pointer.class);
        CryptsealLibrary.class.getMethod("cs_signing_key_create", Pointer.class, long.class,
                int.class, PointerByReference.class);
        CryptsealLibrary.class.getMethod("cs_sign", Pointer.class, Pointer.class, long.class, cs_buffer.class);
        CryptsealLibrary.class.getMethod("cs_verify", int.class, Pointer.class, long.class,
                Pointer.class, long.class, Pointer.class, long.class);
        CryptsealLibrary.class.getMethod("cs_signing_key_close", Pointer.class);
        System.out.println("Generated JNA ABI layout and pointer mapping passed");
    }
}
