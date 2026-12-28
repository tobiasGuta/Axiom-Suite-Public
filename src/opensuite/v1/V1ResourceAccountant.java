package opensuite.v1;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared session-wide resource accounting and bounded worker-pool boundary (RV-11, RV-17).
 *
 * <p>Enforces a single shared pool of inbound permits, outbound permits (shared across
 * BOTH Proxy and Repeater), aggregate buffer bytes (reserved prior to allocation),
 * worker threads, and bounded queue depth, with idempotent {@link AutoCloseable} leases
 * and explicit discard cleanup for queued tasks dropped during shutdown.
 */
public final class V1ResourceAccountant {

    public interface Lease extends AutoCloseable {
        @Override void close();
    }

    public record Telemetry(
            int availableInbound,
            int availableOutbound,
            int availableBufferBytes,
            int activeOperations,
            int queuedTasks,
            int peakInbound,
            int peakOutbound,
            int peakBufferBytes,
            int peakQueueDepth,
            long rejectedQueueCount,
            long rejectedBudgetCount,
            long discardedTaskCount) {}

    private final class TrackedTask implements Runnable {
        private final Runnable task;
        private final Runnable onDiscard;
        private final AtomicBoolean claimed = new AtomicBoolean(false);

        TrackedTask(Runnable task, Runnable onDiscard) {
            this.task = Objects.requireNonNull(task, "task");
            this.onDiscard = onDiscard;
        }

        @Override
        public void run() {
            if (!claimed.compareAndSet(false, true)) return;
            activeOperations.incrementAndGet();
            try {
                task.run();
            } finally {
                activeOperations.decrementAndGet();
            }
        }

        void discard() {
            if (!claimed.compareAndSet(false, true)) return;
            discardedTaskCount.incrementAndGet();
            if (onDiscard != null) {
                try {
                    onDiscard.run();
                } catch (RuntimeException ex) {
                    discardErrors.add(ex.getClass().getSimpleName() + ": " + ex.getMessage());
                }
            }
        }
    }

    private final V1TransportConfig config;
    private final ThreadPoolExecutor pool;
    private final Semaphore inboundPermits;
    private final Semaphore outboundPermits;
    private final Semaphore bufferBytes;
    private final Semaphore tlsHandshakePermits;
    private final ScheduledExecutorService deadlineExecutor;
    private final AtomicInteger activeOperations = new AtomicInteger(0);
    private final AtomicInteger activeTlsHandshakes = new AtomicInteger(0);
    private final AtomicInteger peakInbound = new AtomicInteger(0);
    private final AtomicInteger peakOutbound = new AtomicInteger(0);
    private final AtomicInteger peakBufferBytes = new AtomicInteger(0);
    private final AtomicInteger peakQueueDepth = new AtomicInteger(0);
    private final AtomicInteger peakTlsHandshakes = new AtomicInteger(0);
    private final AtomicLong rejectedQueueCount = new AtomicLong(0);
    private final AtomicLong rejectedBudgetCount = new AtomicLong(0);
    private final AtomicLong discardedTaskCount = new AtomicLong(0);
    private final List<String> discardErrors = new CopyOnWriteArrayList<>();
    private volatile boolean shuttingDown;

    public V1ResourceAccountant(V1TransportConfig config) {
        this.config = Objects.requireNonNull(config, "config");
        this.inboundPermits = new Semaphore(config.maxActiveInbound(), true);
        this.outboundPermits = new Semaphore(config.maxActiveOutbound(), true);
        this.bufferBytes = new Semaphore(config.maxAggregateBufferBytes(), true);
        this.tlsHandshakePermits = new Semaphore(config.maxWorkers(), true);
        this.deadlineExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "v1-deadline-watchdog");
            t.setDaemon(true);
            return t;
        });
        this.pool = new ThreadPoolExecutor(
                config.maxWorkers(),
                config.maxWorkers(),
                0L,
                TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(config.maxQueueDepth()),
                r -> {
                    Thread t = new Thread(r, "v1-transport-worker");
                    t.setDaemon(true);
                    return t;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    public V1TransportConfig config() { return config; }

    public boolean submit(Runnable task) {
        return submit(task, null);
    }

    public boolean submit(Runnable task, Runnable onDiscard) {
        Objects.requireNonNull(task, "task");
        if (shuttingDown || pool.isShutdown()) {
            rejectedQueueCount.incrementAndGet();
            return false;
        }
        TrackedTask tracked = new TrackedTask(task, onDiscard);
        try {
            pool.execute(tracked);
            updateMax(peakQueueDepth, pool.getQueue().size());
            return true;
        } catch (RejectedExecutionException full) {
            rejectedQueueCount.incrementAndGet();
            return false;
        }
    }

    public Lease tryAcquireInbound() {
        if (shuttingDown || !inboundPermits.tryAcquire()) {
            rejectedBudgetCount.incrementAndGet();
            return null;
        }
        updateMax(peakInbound, config.maxActiveInbound() - inboundPermits.availablePermits());
        return new IdempotentLease(inboundPermits, 1);
    }

    public Lease tryAcquireOutbound(long timeoutMs) throws InterruptedException {
        if (shuttingDown || !outboundPermits.tryAcquire(Math.max(0L, timeoutMs), TimeUnit.MILLISECONDS)) {
            rejectedBudgetCount.incrementAndGet();
            return null;
        }
        updateMax(peakOutbound, config.maxActiveOutbound() - outboundPermits.availablePermits());
        return new IdempotentLease(outboundPermits, 1);
    }

    public Lease tryAcquireOutboundImmediate() {
        if (shuttingDown || !outboundPermits.tryAcquire()) {
            rejectedBudgetCount.incrementAndGet();
            return null;
        }
        updateMax(peakOutbound, config.maxActiveOutbound() - outboundPermits.availablePermits());
        return new IdempotentLease(outboundPermits, 1);
    }

    public Lease tryReserveBuffer(int bytes) {
        if (bytes < 0) throw new IllegalArgumentException("Negative buffer reservation: " + bytes);
        if (bytes == 0) return () -> {};
        if (shuttingDown || !bufferBytes.tryAcquire(bytes)) {
            rejectedBudgetCount.incrementAndGet();
            return null;
        }
        updateMax(peakBufferBytes, config.maxAggregateBufferBytes() - bufferBytes.availablePermits());
        return new IdempotentLease(bufferBytes, bytes);
    }

    /** Reserves a bounded TLS handshake permit up to {@code config.maxWorkers()}, tracking active/peak handshakes. */
    public Lease tryAcquireTlsHandshake() {
        if (shuttingDown || !tlsHandshakePermits.tryAcquire()) {
            rejectedBudgetCount.incrementAndGet();
            return null;
        }
        int cur = activeTlsHandshakes.incrementAndGet();
        updateMax(peakTlsHandshakes, cur);
        AtomicBoolean released = new AtomicBoolean(false);
        return () -> {
            if (released.compareAndSet(false, true)) {
                activeTlsHandshakes.decrementAndGet();
                tlsHandshakePermits.release();
            }
        };
    }

    /** Schedules an absolute monotonic wall-clock deadline abort for bounded handshake/operation lifetimes. */
    public ScheduledFuture<?> scheduleDeadlineAbort(long deadlineMs, Runnable onTimeout) {
        Objects.requireNonNull(onTimeout, "onTimeout");
        long boundedMs = Math.max(1L, deadlineMs);
        if (shuttingDown || deadlineExecutor.isShutdown()) {
            try { onTimeout.run(); } catch (RuntimeException ignored) {}
            return null;
        }
        try {
            return deadlineExecutor.schedule(onTimeout, boundedMs, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException closed) {
            try { onTimeout.run(); } catch (RuntimeException ignored) {}
            return null;
        }
    }

    public int activeTlsHandshakes() { return activeTlsHandshakes.get(); }
    public int peakTlsHandshakes() { return peakTlsHandshakes.get(); }

    public void beginShutdown() {
        shuttingDown = true;
        deadlineExecutor.shutdownNow();
        List<Runnable> dropped = pool.shutdownNow();
        for (Runnable r : dropped) {
            if (r instanceof TrackedTask tt) {
                tt.discard();
            }
        }
    }

    public boolean awaitTermination(long deadlineMs) {
        beginShutdown();
        try {
            long ms = Math.max(1L, deadlineMs);
            boolean poolDone = pool.awaitTermination(ms, TimeUnit.MILLISECONDS);
            boolean wdDone = deadlineExecutor.awaitTermination(ms, TimeUnit.MILLISECONDS);
            return poolDone && wdDone;
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    public List<String> drainDiscardErrors() {
        List<String> copy = new ArrayList<>(discardErrors);
        discardErrors.clear();
        return copy;
    }

    public boolean verifyZeroLeaks() {
        return inboundPermits.availablePermits() == config.maxActiveInbound()
                && outboundPermits.availablePermits() == config.maxActiveOutbound()
                && bufferBytes.availablePermits() == config.maxAggregateBufferBytes()
                && tlsHandshakePermits.availablePermits() == config.maxWorkers()
                && activeTlsHandshakes.get() == 0
                && activeOperations.get() == 0;
    }

    public Telemetry telemetry() {
        return new Telemetry(
                inboundPermits.availablePermits(),
                outboundPermits.availablePermits(),
                bufferBytes.availablePermits(),
                activeOperations.get(),
                pool.getQueue().size(),
                peakInbound.get(),
                peakOutbound.get(),
                peakBufferBytes.get(),
                peakQueueDepth.get(),
                rejectedQueueCount.get(),
                rejectedBudgetCount.get(),
                discardedTaskCount.get());
    }

    private static void updateMax(AtomicInteger target, int candidate) {
        target.accumulateAndGet(candidate, Math::max);
    }

    private static final class IdempotentLease implements Lease {
        private final Semaphore sem;
        private final int permits;
        private final AtomicBoolean released = new AtomicBoolean(false);

        IdempotentLease(Semaphore sem, int permits) {
            this.sem = sem;
            this.permits = permits;
        }

        @Override
        public void close() {
            if (released.compareAndSet(false, true)) {
                sem.release(permits);
            }
        }
    }
}
