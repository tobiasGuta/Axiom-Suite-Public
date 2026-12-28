package opensuite.analysis;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/** One project session. No URLs, payloads, credentials or samples are retained. */
public final class AnalysisStats {
    public record Totals(long accepted, long completed, long partial, long skipped, long timedOut,
                         long dropped, long errors) {}
    public record RuleTotals(long calls, long omitted, long failures, long late, long limited, long results,
                             long duplicates, double averageMillis, Double allocatedKiB) {
        public Double duplicatePercent() { return percent(duplicates, results + duplicates); }
    }

    /** A missing denominator is different from a measured zero. */
    public static Double percent(long count, long total) {
        return total <= 0 ? null : Math.round(count * 1000d / total) / 10d;
    }

    // Read existing JVM counters only. Do not turn process-wide monitoring on.
    private static final com.sun.management.ThreadMXBean ALLOCATION = allocationBean();
    private static com.sun.management.ThreadMXBean allocationBean() {
        try {
            var bean = java.lang.management.ManagementFactory.getThreadMXBean();
            if (bean instanceof com.sun.management.ThreadMXBean counter && counter.isThreadAllocatedMemorySupported())
                return counter;
        } catch (RuntimeException | LinkageError unavailable) { /* Optional metric. */ }
        return null;
    }
    static long allocated() {
        try { return ALLOCATION == null ? -1 : ALLOCATION.getCurrentThreadAllocatedBytes(); }
        catch (RuntimeException unavailable) { return -1; }
    }

    static final class Rule {
        final LongAdder calls = new LongAdder(), omitted = new LongAdder(), failures = new LongAdder(),
                allocated = new LongAdder(), samples = new LongAdder(),
                late = new LongAdder(), limited = new LongAdder(), results = new LongAdder(), duplicates = new LongAdder(), nanos = new LongAdder();

        RuleTotals snapshot() {
            long n = calls.sum();
            return new RuleTotals(n, omitted.sum(), failures.sum(), late.sum(), limited.sum(), results.sum(),
                    duplicates.sum(), n == 0 ? 0 : nanos.sum() / (n * 1_000_000d),
                    n == 0 || samples.sum() != n ? null : Math.round(allocated.sum() / (1024d * n) * 10) / 10d);
        }
    }

    final LongAdder accepted = new LongAdder(), completed = new LongAdder(), partial = new LongAdder(),
            skipped = new LongAdder(), timedOut = new LongAdder(), dropped = new LongAdder(), errors = new LongAdder();
    public record Coverage(long shortened, long omitted, long undecoded, long changed, long noRules) {}
    final LongAdder shortened = new LongAdder(), omitted = new LongAdder(), undecoded = new LongAdder(),
            changed = new LongAdder(), noRules = new LongAdder();

    public Coverage coverage() {
        return new Coverage(shortened.sum(), omitted.sum(), undecoded.sum(), changed.sum(), noRules.sum());
    }

    private final ConcurrentHashMap<String, Rule> rules = new ConcurrentHashMap<>();

    Rule rule(String id) { return rules.computeIfAbsent(id, key -> new Rule()); }

    public RuleTotals ruleTotals(String id) {
        Rule r = rules.get(id);
        return r == null ? new RuleTotals(0, 0, 0, 0, 0, 0, 0, 0, null) : r.snapshot();
    }

    public Totals totals() {
        return new Totals(accepted.sum(), completed.sum(), partial.sum(), skipped.sum(),
                timedOut.sum(), dropped.sum(), errors.sum());
    }
}
