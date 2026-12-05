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
    private final Object operations = new Object();

    private static final class State implements Runnable {
        private long handle;
        private final LongConsumer release;
        private int active;
        private boolean closed;
        State(long handle, LongConsumer release) {
            this.handle = handle;
            this.release = release;
        }
        @Override
        public synchronized void run() {
            closed = true;
            releaseIfIdle();
        }
        synchronized long acquire() {
            if (closed) throw new IllegalStateException("Cryptseal key is closed");
            ++active;
            return handle;
        }
        synchronized void complete() {
            --active;
            if (closed) releaseIfIdle();
        }
        synchronized boolean isOpen() { return !closed; }
        private void releaseIfIdle() {
            if (active == 0 && handle != 0) {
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
            synchronized (operations) {
                long handle = state.acquire();
                try {
                    return operation.apply(handle);
                } finally {
                    state.complete();
                }
            }
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    public void close() {
        cleanable.clean();
    }

    boolean isOpen() {
        return state.isOpen();
    }
}
