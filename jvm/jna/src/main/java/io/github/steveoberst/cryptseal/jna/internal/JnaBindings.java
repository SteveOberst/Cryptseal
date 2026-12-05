package io.github.steveoberst.cryptseal.jna.internal;

import static io.github.steveoberst.cryptseal.internal.NativeValues.*;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import io.github.steveoberst.cryptseal.CryptsealException;
import io.github.steveoberst.cryptseal.internal.NativeBindings;
import io.github.steveoberst.cryptseal.internal.NativeLibrary;
import io.github.steveoberst.cryptseal.jna.internal.generated.CryptsealLibrary;
import io.github.steveoberst.cryptseal.jna.internal.generated.cs_buffer;
import io.github.steveoberst.cryptseal.jna.internal.generated.cs_capabilities;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;

/** Internal adapter from the shared Java API to the JNAerator-generated C ABI. */
public final class JnaBindings implements NativeBindings {
    private static final byte[] EMPTY = new byte[0];
    private static final int MAX_ENVELOPE = CryptsealLibrary.CS_MAX_CIPHERTEXT;
    private final CryptsealLibrary api;

    public JnaBindings() {
        // Generated size_t values use Java long for the supported 64-bit artifacts.
        if (Native.POINTER_SIZE != 8 || Native.SIZE_T_SIZE != 8) { api = null; return; }
        var path = NativeLibrary.extract();
        if (path == null) { api = null; return; }
        api = Native.load(path.toString(), CryptsealLibrary.class,
                Map.of(Library.OPTION_STRING_ENCODING, StandardCharsets.UTF_8.name()));
        if (api.cs_abi_version() != CryptsealLibrary.CS_ABI_VERSION)
            throw new UnsatisfiedLinkError("Cryptseal ABI version mismatch");
        if (new cs_buffer().size() != 16 || new cs_capabilities().size() != 28)
            throw new UnsatisfiedLinkError("Cryptseal JNA structure layout mismatch");
    }

    public String name() { return "jna"; }
    public boolean loaded() { return api != null; }

    private static CryptsealException error(int code, String message) {
        return new CryptsealException(code, message, 0);
    }

    private void check(int status) {
        if (status == CS_OK) return;
        int detail = api.cs_last_native_detail();
        String message = api.cs_status_message(status).getString(0, StandardCharsets.UTF_8.name());
        throw new CryptsealException(status, message, detail);
    }

    private static Pointer key(long handle) { return handle == 0 ? Pointer.NULL : new Pointer(handle); }
    private long handle(PointerByReference output) {
        Pointer pointer = output.getValue();
        if (pointer == null) throw error(CS_PLATFORM_ERROR, "Native creation returned no key");
        return Pointer.nativeValue(pointer);
    }

    private static final class Input implements AutoCloseable {
        final Memory memory;
        final long size;
        Input(byte[] bytes, int limit) { this(bytes, limit, false); }
        Input(byte[] bytes, int limit, boolean nulTerminate) {
            if (bytes.length > limit) throw error(CS_LIMIT_EXCEEDED, "Input exceeds its size limit");
            size = bytes.length;
            memory = new Memory(Math.max(1L, size + (nulTerminate ? 1 : 0)));
            memory.clear();
            if (bytes.length != 0) memory.write(0, bytes, 0, bytes.length);
        }
        Pointer pointer() { return memory; }
        public void close() { memory.clear(); memory.close(); }
    }

    private static Input path(String value) {
        if (value.indexOf('\0') >= 0) throw error(CS_INVALID_ARGUMENT, "Device path contains NUL");
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return new Input(bytes, CryptsealLibrary.CS_MAX_DEVICE_PATH, true);
        } catch (CharacterCodingException failure) {
            throw error(CS_INVALID_ARGUMENT, "Device path contains invalid Unicode");
        }
    }

    private final class Output implements AutoCloseable {
        final cs_buffer buffer = new cs_buffer();
        byte[] bytes(int limit) {
            buffer.read();
            if (buffer.size < 0 || buffer.size > limit || (buffer.size != 0 && buffer.data == null))
                throw error(CS_PLATFORM_ERROR, "Native result exceeds its contract");
            return buffer.size == 0 ? EMPTY : buffer.data.getByteArray(0, (int) buffer.size);
        }
        public void close() { api.cs_buffer_free(buffer); }
    }

    public int[] report(long handle) {
        var report = new cs_capabilities();
        check(handle == 0 ? api.cs_probe(report) : api.cs_key_capabilities(key(handle), report));
        report.read();
        return ReportCodec.encode(report);
    }

    public int[] reportForPolicy(int required) {
        var report = new cs_capabilities();
        check(api.cs_probe_for_policy(required, report));
        report.read();
        return ReportCodec.encode(report);
    }

    public void deleteReference(byte[] reference) {
        try (var bytes = new Input(reference, CryptsealLibrary.CS_MAX_REFERENCE)) {
            check(api.cs_key_delete_reference(bytes.pointer(), bytes.size));
        }
    }

    public String[] fidoDevices() {
        try (var output = new Output()) {
            check(api.cs_fido_devices(output.buffer));
            byte[] bytes = output.bytes(CryptsealLibrary.CS_MAX_DEVICE_LIST);
            var result = new ArrayList<String>();
            int begin = 0;
            for (int i = 0; i < bytes.length; ++i) if (bytes[i] == 0) {
                if (i == begin) throw error(CS_PLATFORM_ERROR, "Native device list contains an empty path");
                result.add(new String(bytes, begin, i - begin, StandardCharsets.UTF_8));
                begin = i + 1;
            }
            if (begin != bytes.length) throw error(CS_PLATFORM_ERROR, "Native device list is not terminated");
            return result.toArray(String[]::new);
        }
    }

    public int[] fidoProbe(String device, int required) {
        try (var input = path(device)) {
            var report = new cs_capabilities();
            check(api.cs_fido_probe_for_policy(input.pointer(), required, report));
            report.read();
            return ReportCodec.encode(report);
        }
    }

    public long fidoCreate(String device, byte[] label, byte[] pin, int required) {
        try (var input = path(device); var name = new Input(label, CryptsealLibrary.CS_MAX_LABEL);
             var secret = new Input(pin, CryptsealLibrary.CS_MAX_PIN)) {
            var output = new PointerByReference();
            check(api.cs_fido_create(input.pointer(), name.pointer(), name.size, secret.pointer(), secret.size, required, output));
            return handle(output);
        }
    }

    public long fidoOpen(String device, byte[] reference, int required) {
        try (var input = path(device); var bytes = new Input(reference, CryptsealLibrary.CS_MAX_REFERENCE)) {
            var output = new PointerByReference();
            check(api.cs_fido_open(input.pointer(), bytes.pointer(), bytes.size, required, output));
            return handle(output);
        }
    }

    public long create(byte[] label, int required) {
        try (var name = new Input(label, CryptsealLibrary.CS_MAX_LABEL)) {
            var output = new PointerByReference();
            check(api.cs_key_create_named(name.pointer(), name.size, required, output));
            return handle(output);
        }
    }

    public long operationCreate(byte[] reason, long parent_window, int timeout_ms) {
        try (var text = new Input(reason, 256)) {
            var output = new PointerByReference();
            check(api.cs_operation_create(text.pointer(), text.size, parent_window, timeout_ms, output));
            return handle(output);
        }
    }

    public void operationCancel(long operation) { api.cs_operation_cancel(key(operation)); }
    public void operationClose(long operation) { api.cs_operation_close(key(operation)); }

    public long createWithOptions(byte[] label, int required, long operation) {
        return createWithOptions(label, required, operation, false);
    }

    public long signingCreateWithOptions(byte[] label, int required, long operation) {
        return createWithOptions(label, required, operation, true);
    }

    private long createWithOptions(byte[] label, int required, long operation, boolean signing) {
        try (var name = new Input(label, CS_MAX_LABEL)) {
            var output = new PointerByReference();
            check(signing
                ? api.cs_signing_key_create_with_options(name.pointer(), name.size, required, key(operation), output)
                : api.cs_key_create_with_options(name.pointer(), name.size, required, key(operation), output));
            return handle(output);
        }
    }

    private byte[] transformWithOptions(long handle, byte[] input, byte[] aad, long operation, boolean protect) {
        try (var data = new Input(input, protect ? CS_MAX_PAYLOAD : MAX_ENVELOPE);
             var context = new Input(aad, CS_MAX_AAD); var output = new Output()) {
            check(protect
                ? api.cs_protect_with_options(key(handle), data.pointer(), data.size, context.pointer(),
                                              context.size, key(operation), output.buffer)
                : api.cs_unprotect_with_options(key(handle), data.pointer(), data.size, context.pointer(),
                                                context.size, key(operation), output.buffer));
            return output.bytes(protect ? MAX_ENVELOPE : CS_MAX_PAYLOAD);
        }
    }

    public byte[] protectWithOptions(long handle, byte[] input, byte[] aad, long operation) {
        return transformWithOptions(handle, input, aad, operation, true);
    }

    public byte[] unprotectWithOptions(long handle, byte[] input, byte[] aad, long operation) {
        return transformWithOptions(handle, input, aad, operation, false);
    }

    public byte[] signWithOptions(long handle, byte[] input, long operation) {
        try (var data = new Input(input, CS_MAX_PAYLOAD); var output = new Output()) {
            check(api.cs_sign_with_options(key(handle), data.pointer(), data.size, key(operation), output.buffer));
            return output.bytes(CS_MAX_SIGNATURE);
        }
    }

    public long open(byte[] reference, int required) {
        try (var bytes = new Input(reference, CryptsealLibrary.CS_MAX_REFERENCE)) {
            var output = new PointerByReference();
            check(api.cs_key_open(bytes.pointer(), bytes.size, required, output));
            return handle(output);
        }
    }

    public byte[] reference(long handle) {
        try (var output = new Output()) {
            check(api.cs_key_reference(key(handle), output.buffer));
            return output.bytes(CryptsealLibrary.CS_MAX_REFERENCE);
        }
    }

    private byte[] transform(long handle, byte[] input, byte[] aad, byte[] pin, boolean protect) {
        try (var data = new Input(input, protect ? CryptsealLibrary.CS_MAX_PAYLOAD : MAX_ENVELOPE);
             var context = new Input(aad, CryptsealLibrary.CS_MAX_AAD); var secret = new Input(pin, CryptsealLibrary.CS_MAX_PIN);
             var output = new Output()) {
            check(protect ? api.cs_protect_with_pin(key(handle), data.pointer(), data.size, context.pointer(),
                    context.size, secret.pointer(), secret.size, output.buffer) :
                    api.cs_unprotect_with_pin(key(handle), data.pointer(), data.size, context.pointer(),
                    context.size, secret.pointer(), secret.size, output.buffer));
            return output.bytes(protect ? MAX_ENVELOPE : CryptsealLibrary.CS_MAX_PAYLOAD);
        }
    }
    public byte[] protect(long handle, byte[] input, byte[] aad) { return transform(handle, input, aad, EMPTY, true); }
    public byte[] unprotect(long handle, byte[] input, byte[] aad) { return transform(handle, input, aad, EMPTY, false); }
    public byte[] protectWithPin(long handle, byte[] input, byte[] aad, byte[] pin) { return transform(handle, input, aad, pin, true); }
    public byte[] unprotectWithPin(long handle, byte[] input, byte[] aad, byte[] pin) { return transform(handle, input, aad, pin, false); }
    public void checkGate(long handle) { check(api.cs_key_check_gate(key(handle))); }
    public void delete(long handle) { check(api.cs_key_delete(key(handle))); }
    public void close(long handle) { api.cs_key_close(key(handle)); }
    public int[] signingReport(long handle) {
        var report = new cs_capabilities();
        check(handle == 0 ? api.cs_signing_probe(report) : api.cs_signing_key_capabilities(key(handle), report));
        report.read();
        return ReportCodec.encode(report);
    }
    public int[] signingReportForPolicy(int required) {
        var report = new cs_capabilities();
        check(api.cs_signing_probe_for_policy(required, report));
        report.read();
        return ReportCodec.encode(report);
    }
    public void signingDeleteReference(byte[] reference) {
        try (var bytes = new Input(reference, CryptsealLibrary.CS_MAX_REFERENCE)) {
            check(api.cs_signing_key_delete_reference(bytes.pointer(), bytes.size));
        }
    }
    public void validateSigningPublicKey(int algorithm, byte[] der) {
        try (var bytes = new Input(der, CryptsealLibrary.CS_MAX_PUBLIC_KEY)) {
            check(api.cs_signing_public_key_validate(algorithm, bytes.pointer(), bytes.size));
        }
    }
    public long signingCreate(byte[] label, int required) {
        try (var name = new Input(label, CryptsealLibrary.CS_MAX_LABEL)) {
            var output = new PointerByReference();
            check(api.cs_signing_key_create(name.pointer(), name.size, required, output));
            return handle(output);
        }
    }
    public long signingOpen(byte[] reference, int required) {
        try (var bytes = new Input(reference, CryptsealLibrary.CS_MAX_REFERENCE)) {
            var output = new PointerByReference();
            check(api.cs_signing_key_open(bytes.pointer(), bytes.size, required, output));
            return handle(output);
        }
    }
    public int signingAlgorithm(long handle) {
        var value = new com.sun.jna.ptr.IntByReference();
        check(api.cs_signing_key_algorithm(key(handle), value));
        return value.getValue();
    }
    public byte[] signingReference(long handle) {
        try (var output = new Output()) {
            check(api.cs_signing_key_reference(key(handle), output.buffer));
            return output.bytes(CryptsealLibrary.CS_MAX_REFERENCE);
        }
    }
    public byte[] signingPublicKey(long handle) {
        try (var output = new Output()) {
            check(api.cs_signing_public_key(key(handle), output.buffer));
            return output.bytes(CryptsealLibrary.CS_MAX_PUBLIC_KEY);
        }
    }
    public byte[] sign(long handle, byte[] input) {
        try (var bytes = new Input(input, CryptsealLibrary.CS_MAX_PAYLOAD); var output = new Output()) {
            check(api.cs_sign(key(handle), bytes.pointer(), bytes.size, output.buffer));
            return output.bytes(CryptsealLibrary.CS_MAX_SIGNATURE);
        }
    }
    public boolean verifySignature(int algorithm, byte[] publicKey, byte[] input, byte[] signature) {
        try (var publicBytes = new Input(publicKey, CryptsealLibrary.CS_MAX_PUBLIC_KEY);
             var data = new Input(input, CryptsealLibrary.CS_MAX_PAYLOAD);
             var signed = new Input(signature, CryptsealLibrary.CS_MAX_SIGNATURE)) {
            int code = api.cs_verify(algorithm, publicBytes.pointer(), publicBytes.size,
                    data.pointer(), data.size, signed.pointer(), signed.size);
            if (code == CryptsealLibrary.cs_status.CS_INVALID_SIGNATURE) return false;
            check(code);
            return true;
        }
    }
    public void signingDelete(long handle) { check(api.cs_signing_key_delete(key(handle))); }
    public void signingClose(long handle) { api.cs_signing_key_close(key(handle)); }
}
