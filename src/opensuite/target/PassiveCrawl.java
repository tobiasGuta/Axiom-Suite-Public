package opensuite.target;

import java.util.function.Consumer;

/**
 * The switch and the tally for the live passive crawl, shared by the site map
 * (which does the work as traffic arrives) and the Dashboard task that shows
 * and controls it.
 */
public final class PassiveCrawl {
    private PassiveCrawl() {}

    private static volatile boolean enabled = true;
    private static volatile Consumer<String> log = s -> {};
    private static volatile Runnable changed = () -> {};
    private static final java.util.concurrent.atomic.AtomicInteger added = new java.util.concurrent.atomic.AtomicInteger();
    private static final java.util.concurrent.atomic.AtomicInteger processed = new java.util.concurrent.atomic.AtomicInteger();

    public static boolean enabled() { return enabled; }
    public static void setEnabled(boolean on) { enabled = on; }

    /** Where the crawl reports what it added, and how it says its figures moved. */
    public static void listen(Consumer<String> logLine, Runnable onChange) {
        log = logLine == null ? s -> {} : logLine;
        changed = onChange == null ? () -> {} : onChange;
    }

    public static int itemsAdded() { return added.get(); }
    public static int responsesProcessed() { return processed.get(); }
    public static void reset() { added.set(0); processed.set(0); items.clear(); }

    /** What the crawl has added, newest last: host, method, URL, status code, MIME type. */
    private static final java.util.List<String[]> items = new java.util.concurrent.CopyOnWriteArrayList<>();
    public static java.util.List<String[]> items() { return items; }

    private static void record(String host, String method, String path, String status, String mime) {
        if (items.size() < 5000) items.add(new String[] { host, method, path, status, mime });
    }

    static void responseProcessed(opensuite.core.LogEntry e) {
        String method = e.hasRequest() ? (e.method() == null ? "" : e.method()) : "";
        String path = redactUrlQuery(e.pathAndQuery());
        int status = e.status();
        String mime = e.mimeType();
        record(e.service().host(), method, path,
                status == 0 ? "" : String.valueOf(status), mime == null ? "" : mime);
        responseProcessed(e.url());
    }

    static void linkAdded(String link, String from, String host, String path) {
        record(host, "", redactUrlQuery(path), "", "");
        linkAdded(link, from);
    }

    static void responseProcessed(String url) {
        processed.incrementAndGet();
        added.incrementAndGet();
        log.accept("Adding response " + redactUrlQuery(url) + " to site map");
        changed.run();
    }

    static void linkAdded(String link, String from) {
        added.incrementAndGet();
        log.accept("Adding link " + redactUrlQuery(link) + " in response " + redactUrlQuery(from) + " to site map");
        changed.run();
    }

    static String redactUrlQuery(String url) {
        if (url == null || url.isEmpty()) return "";
        int q = url.indexOf('?');
        int h = url.indexOf('#');
        int cut = q < 0 ? h : (h < 0 ? q : Math.min(q, h));
        if (cut < 0) return url;
        StringBuilder out = new StringBuilder(url.length() + 16);
        out.append(url, 0, cut);
        String tail = url.substring(cut);
        int pos = 0;
        while (pos < tail.length()) {
            out.append(tail.charAt(pos));
            pos++;
            int nextQ = tail.indexOf('?', pos);
            int nextH = tail.indexOf('#', pos);
            int end = nextQ < 0 ? (nextH < 0 ? tail.length() : nextH)
                    : (nextH < 0 ? nextQ : Math.min(nextQ, nextH));
            String seg = tail.substring(pos, end);
            if (!seg.isEmpty()) {
                String[] parts = seg.split("&", -1);
                for (int i = 0; i < parts.length; i++) {
                    if (i > 0) out.append('&');
                    String p = parts[i];
                    if (p.isEmpty()) continue;
                    int eq = p.indexOf('=');
                    if (eq > 0) {
                        out.append(p, 0, eq).append('=').append(eq + 1 < p.length() ? "[REDACTED]" : "");
                    } else {
                        out.append("[REDACTED]");
                    }
                }
            }
            pos = end;
        }
        return out.toString();
    }
}
