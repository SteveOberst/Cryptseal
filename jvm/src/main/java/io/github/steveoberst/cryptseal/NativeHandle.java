package io.github.steveoberst.cryptseal;

import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.function.LongConsumer;
import java.util.function.LongFunction;

/** Shared ownership and serialization for opaque handles. */
final class NativeHandle implements AutoCloseable {
    private static final Cleaner CLEANER = Cleaner.create();
    private final State state;
    private final Cleaner.Cleanable cleanable;

    private static final class State implements Runnable {
        private long handle;
        private final LongConsumer release;
        State(long handle, LongConsumer release) {
            this.handle = handle;
            this.release = release;
        }
        @Override
        public synchronized void run() {
            if (handle != 0) {
                release.accept(handle);
                handle = 0;
            }
        }
    }

    NativeHandle(long handle, LongConsumer release) {
        if (handle == 0)
            throw new IllegalStateException("Native creation returned no key");
        state = new State(handle, release);
        cleanable = CLEANER.register(this, state);
    }

    <T> T use(LongFunction<T> operation) {
        try {
            synchronized (state) {
                if (state.handle == 0)
                    throw new IllegalStateException("Cryptseal key is closed");
                return operation.apply(state.handle);
            }
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    public void close() {
        synchronized (state) { cleanable.clean(); }
    }

    boolean isOpen() {
        synchronized (state) { return state.handle != 0; }
    }
}
