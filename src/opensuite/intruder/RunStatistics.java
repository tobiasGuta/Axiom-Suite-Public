package opensuite.intruder;

import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Per-window counters. Only the event thread updates them, before capture and view filters. */
final class RunStatistics {
    enum Outcome { RESPONSE, ERROR, TIMEOUT }

    private static final Pattern TIMEOUT = Pattern.compile("\\b(?:timeout|timed\\s+out|time-out)\\b", Pattern.CASE_INSENSITIVE);

    static Outcome outcome(String error) {
        if (error == null || error.isBlank()) return Outcome.RESPONSE;
        return TIMEOUT.matcher(error).find() ? Outcome.TIMEOUT : Outcome.ERROR;
    }

    private final long start;
    private final int total;
    private final boolean upperBound;
    private long pausedAt, pausedNanos, responseMillis;
    private boolean paused;
    private int completed, errors, timeouts;

    RunStatistics(int total, boolean upperBound, long start) {
        this.total = total;
        this.upperBound = upperBound;
        this.start = start;
    }

    void pause(boolean value, long now) {
        if (paused == value) return;
        if (value) pausedAt = now;
        else pausedNanos += now - pausedAt;
        paused = value;
    }

    void record(Outcome outcome, long millis) {
        completed++;
        switch (outcome) {
            case RESPONSE -> responseMillis += millis;
            case TIMEOUT -> timeouts++;
            case ERROR -> errors++;
        }
    }

    record Snapshot(int completed, int total, boolean upperBound, int errors, int timeouts,
                    long elapsed, double rate, long remaining, long average) {
        String summary(boolean archived) {
            String count = completed + (upperBound ? " of up to " : " / ") + total;
            if (!upperBound && total > 0) count += " (" + (completed * 100L / total) + "%)";
            String times = archived ? "" : String.format(Locale.ROOT, "    Elapsed %s    %.1f/s    ETA %s",
                    duration(elapsed), rate, duration(remaining));
            return count + times;
        }

        String outcomes() {
            return "Avg " + (average < 0 ? "—" : average + " ms")
                    + "    Errors " + errors + "    Timeouts " + timeouts;
        }
    }

    Snapshot snapshot(long now, boolean ended) {
        long elapsed = now - start;
        long active = (paused ? pausedAt : now) - start - pausedNanos;
        int responses = completed - errors - timeouts;
        double rate = active <= 0 ? 0 : completed * 1e9 / active;
        long remaining = ended || upperBound || paused || rate <= 0 || completed >= total
                ? -1 : (long) Math.ceil((total - completed) / rate);
        return new Snapshot(completed, total, upperBound, errors, timeouts, TimeUnit.NANOSECONDS.toSeconds(elapsed),
                rate, remaining, responses == 0 ? -1 : responseMillis / responses);
    }

    private static String duration(long seconds) {
        return seconds < 0 ? "—" : String.format(Locale.ROOT, "%02d:%02d:%02d",
                seconds / 3600, seconds / 60 % 60, seconds % 60);
    }
}
