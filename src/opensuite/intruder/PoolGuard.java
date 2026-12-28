package opensuite.intruder;

import opensuite.core.ResourcePool;
import java.util.HashSet;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;

/** A shared ceiling for Intruder runs using the same project pool. */
final class PoolGuard {
    private static final WeakHashMap<ResourcePool, PoolGuard> GUARDS = new WeakHashMap<>();

    static synchronized PoolGuard forPool(ResourcePool pool) {
        return GUARDS.computeIfAbsent(pool, unused -> new PoolGuard());
    }

    private final Set<Run> runs = new HashSet<>();
    private int active;
    private long lastStart;
    private long starts;

    /** Snapshot on the UI thread. The strictest active limits win if a pool is edited mid-run. */
    final class Run {
        private final int limit;
        private final long delay;
        private final long increment;
        private final Set<Integer> pauseCodes = new HashSet<>();
        private final IntConsumer pause;

        Run(ResourcePool settings, IntConsumer pause) {
            this.pause = pause;
            limit = settings.effectiveConcurrent();
            delay = settings.delayOn() ? settings.delayMs() : 0;
            increment = settings.delayOn() && settings.delayMode() == ResourcePool.DelayMode.INCREMENT
                    ? settings.incrementMs() : 0;
            if (settings.throttleOn()) {
                if (settings.throttle429()) pauseCodes.add(429);
                if (settings.throttle503()) pauseCodes.add(503);
                for (String code : settings.throttleOther().split("[,\\s]+")) {
                    if (code.matches("[1-5][0-9]{2}")) pauseCodes.add(Integer.parseInt(code));
                }
            }
        }

        void register() {
            synchronized (PoolGuard.this) { runs.add(this); }
        }

        void close() {
            synchronized (PoolGuard.this) {
                runs.remove(this);
                if (runs.isEmpty()) starts = 0;
                PoolGuard.this.notifyAll();
            }
        }

        boolean acquire(BooleanSupplier paused, BooleanSupplier cancelled) throws InterruptedException {
            synchronized (PoolGuard.this) {
                while (runs.contains(this) && !cancelled.getAsBoolean()) {
                    long remaining = waitNanos(System.nanoTime());
                    if (!paused.getAsBoolean() && remaining <= 0) {
                        active++;
                        starts++;
                        lastStart = System.nanoTime();
                        return true;
                    }
                    // Recheck cancellation and pause state even when no slot is released.
                    long poll = TimeUnit.MILLISECONDS.toNanos(100);
                    TimeUnit.NANOSECONDS.timedWait(PoolGuard.this, remaining > 0 ? Math.min(poll, remaining) : poll);
                }
                return false;
            }
        }

        void release(int status) {
            synchronized (PoolGuard.this) {
                active--;
                if (status > 0 && runs.stream().anyMatch(run -> run.pauseCodes.contains(status))) {
                    for (Run run : runs) run.pause.accept(status);
                }
                PoolGuard.this.notifyAll();
            }
        }
    }

    private long waitNanos(long now) {
        long spacing = 0;
        for (Run run : runs) {
            if (active >= run.limit) return Long.MAX_VALUE;
            if (starts > 0) spacing = Math.max(spacing, run.delay + (starts - 1) * run.increment);
        }
        return starts == 0 ? 0 : TimeUnit.MILLISECONDS.toNanos(spacing) - (now - lastStart);
    }
}
