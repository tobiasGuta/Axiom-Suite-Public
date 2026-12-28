package opensuite.intruder;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Conservative allocation estimates, not a measurement of live JVM objects.
 * Charge before retaining data. A breach rejects the work, never a partial list.
 */
final class RunMemory {
    static final long PREPARATION = Math.min(64L << 20, Runtime.getRuntime().maxMemory() / 16);
    static final long RESULTS = Math.min(256L << 20, Runtime.getRuntime().maxMemory() / 8);
    private long remaining;

    static final class Limit extends RuntimeException {
        Limit() { super("The Intruder memory budget would be exceeded."); }
    }

    RunMemory(long bytes) { remaining = bytes; }

    long remaining() { return remaining; }

    synchronized void charge(long bytes) {
        if (bytes < 0 || bytes > remaining) throw new Limit();
        remaining -= bytes;
    }

    static long text(String value) { return value == null ? 0 : 64L + 2L * value.length(); }

    // Count each queued result once, including the messages captured by its
    // history callback even when the table's storage options discard them.
    void result(int request, int response, String payload, Object[] extra) {
        long bytes = 1024L + request + response + text(payload) + 32L * extra.length;
        for (Object cell : extra) if (cell instanceof String s) bytes += text(s);
        charge(bytes);
    }

    void combinations(AttackType type, int positions, List<List<String>> sets, boolean baseline) {
        if (positions <= 0) return;
        int[] sizes = sets.stream().mapToInt(List::size).toArray();
        long count = type.requestCount(positions, sizes);
        if (type == AttackType.SNIPER && sets.size() == positions)
            count = java.util.Arrays.stream(sizes).asLongStream().sum();
        long rows = Math.min(count, AttackEngine.MAX_REQUESTS) + (baseline ? 1 : 0);
        // Per-position references, combination, task and executor queue node.
        charge(rows * (256L + 8L * positions));
    }

    void joinedLabel(String[] values) {
        long bytes = 64L + 4L * values.length;
        for (String value : values) bytes += 2L * value.length();
        charge(bytes);
    }

    /** Temporary generator output gets its own bound before the processing pass. */
    static List<String> strings() {
        return new ArrayList<>() {
            private final RunMemory budget = new RunMemory(PREPARATION);
            @Override public boolean add(String value) {
                budget.charge(text(value));
                return super.add(value);
            }
        };
    }

    static Set<String> uniqueStrings() {
        return new LinkedHashSet<>() {
            private final RunMemory budget = new RunMemory(PREPARATION);
            @Override public boolean add(String value) {
                if (contains(value)) return false;
                budget.charge(text(value) + 64);
                return super.add(value);
            }
        };
    }
}
