package opensuite.core;

/**
 * Text that stops a regular expression once its time is up. A pattern can
 * be written (or arrive in a project file) that backtracks for practically
 * forever on some input, and the input here is often a target's response
 * body; matching reads the text through this sequence, which throws
 * {@link TimeUp} past the deadline, counted as no match by the caller.
 * The regex engine reads a character at a time, so the deadline is
 * checked between reads on the matching thread itself: no extra thread
 * is left running the pattern afterwards.
 */
public final class DeadlineText implements CharSequence {

    /** The deadline passed while matching. */
    public static final class TimeUp extends RuntimeException {
        TimeUp() { super(null, null, false, false); }
    }

    private final CharSequence text;
    private final long until;
    private final long maxReads;
    private final long[] reads;

    private DeadlineText(CharSequence text, long until, long maxReads, long[] reads) {
        this.text = text;
        this.until = until;
        this.maxReads = maxReads;
        this.reads = reads;
    }

    /** The text, giving up {@code timeoutMs} from now. */
    public static DeadlineText within(CharSequence text, long timeoutMs) {
        return within(text, timeoutMs, Long.MAX_VALUE);
    }

    /** The text, giving up after {@code timeoutMs} or {@code maxReads} character reads, whichever comes first. */
    public static DeadlineText within(CharSequence text, long timeoutMs, long maxReads) {
        long limit = timeoutMs <= 0 ? 0L : timeoutMs * 1_000_000L;
        long steps = maxReads <= 0 ? 0L : maxReads;
        return new DeadlineText(text == null ? "" : text, System.nanoTime() + limit, steps, new long[] { 0L });
    }

    /** The text, giving up at {@code deadlineNanos} (from {@link System#nanoTime()}) or after {@code maxReads} reads. */
    public static DeadlineText withinUntil(CharSequence text, long deadlineNanos, long maxReads) {
        long steps = maxReads <= 0 ? 0L : maxReads;
        return new DeadlineText(text == null ? "" : text, deadlineNanos, steps, new long[] { 0L });
    }

    @Override public char charAt(int i) {
        long n = ++reads[0];
        if (n > maxReads || ((n & 0xFFL) == 0L && System.nanoTime() > until)) throw new TimeUp();
        return text.charAt(i);
    }

    @Override public int length() { return text.length(); }

    @Override public CharSequence subSequence(int a, int b) {
        return new DeadlineText(text.subSequence(a, b), until, maxReads, reads);
    }

    @Override public String toString() { return text.toString(); }
}
