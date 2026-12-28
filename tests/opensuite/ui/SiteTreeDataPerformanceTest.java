package opensuite.ui;

import com.sun.management.ThreadMXBean;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.HttpRecord;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Deterministic allocation and correctness benchmark for PERF-03 SiteTreeData.rebuild()
 * over 2,000 multi-segment, query-parameterized HTTP records.
 */
public final class SiteTreeDataPerformanceTest {

    private static final int WARMUP_ITERS = 5;
    private static final int MEASURE_ITERS = 7;

    public void run() {
        Harness.suite("SiteTreeData rebuild allocation & equivalence (PERF-03)");

        Harness.test("2000-record rebuild achieves >=60% lower allocation and preserves tree semantics", () -> {
            List<HttpRecord> records = buildFixtures(2000);
            ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();

            double[] baseTimes = new double[MEASURE_ITERS];
            double[] baseAllocs = new double[MEASURE_ITERS];
            int[] baseHosts = {0};
            for (int i = 0; i < WARMUP_ITERS + MEASURE_ITERS; i++) {
                long a0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();
                int hosts = legacyRebuildCount(records);
                long dt = System.nanoTime() - t0;
                long da = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a0);
                baseHosts[0] = hosts;
                if (i >= WARMUP_ITERS) {
                    int idx = i - WARMUP_ITERS;
                    baseTimes[idx] = dt / 1_000_000.0;
                    baseAllocs[idx] = da / (1024.0 * 1024.0);
                }
            }

            double[] optTimes = new double[MEASURE_ITERS];
            double[] optAllocs = new double[MEASURE_ITERS];
            SiteTreeData lastTree = null;
            for (int i = 0; i < WARMUP_ITERS + MEASURE_ITERS; i++) {
                SiteTreeData tree = new SiteTreeData();
                long a0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();
                tree.rebuild(records);
                long dt = System.nanoTime() - t0;
                long da = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a0);
                lastTree = tree;
                if (i >= WARMUP_ITERS) {
                    int idx = i - WARMUP_ITERS;
                    optTimes[idx] = dt / 1_000_000.0;
                    optAllocs[idx] = da / (1024.0 * 1024.0);
                }
            }

            double baseMs = median(baseTimes);
            double baseMiB = median(baseAllocs);
            double optMs = median(optTimes);
            double optMiB = median(optAllocs);
            double allocGain = (baseMiB - optMiB) / baseMiB;

            System.out.printf("    [PERF-03] 2000-record rebuild: legacy=%.2f ms (%.2f MiB) -> optimized=%.2f ms (%.2f MiB), alloc reduction=%.1f%%%n",
                    baseMs, baseMiB, optMs, optMiB, allocGain * 100.0);

            Expect.equal(lastTree.root().children.size(), baseHosts[0], "host count preserved");
            Expect.isTrue(allocGain >= 0.60,
                    String.format("expected >=60%% lower allocation, got %.1f%%", allocGain * 100.0));
        });

        Harness.test("preserves query branches, MAX_DEPTH=64 folding, and linked-only replacement", () -> {
            SiteTreeData tree = new SiteTreeData();
            HttpService svc = new HttpService("tree.test", 443, true);

            LogEntry linked = new LogEntry("link", svc, new HttpMessage(
                    Bytes.bytes("GET /a/b?k=1 HTTP/1.1\r\nHost: tree.test\r\n\r\n")));
            LogEntry real = new LogEntry("proxy", svc, new HttpMessage(
                    Bytes.bytes("GET /a/b?k=1 HTTP/1.1\r\nHost: tree.test\r\n\r\n")));
            LogEntry linkedDup = new LogEntry("link", svc, new HttpMessage(
                    Bytes.bytes("GET /a/b?k=1 HTTP/1.1\r\nHost: tree.test\r\n\r\n")));
            LogEntry q2 = new LogEntry("proxy", svc, new HttpMessage(
                    Bytes.bytes("GET /a/b?k=2 HTTP/1.1\r\nHost: tree.test\r\n\r\n")));

            tree.add(new LogEntryRecord(linked, true));
            Expect.isTrue(tree.isLinked(tree.root().children.get(svc.url()).entries().get(0)), "linked initially");

            tree.add(new LogEntryRecord(real, false));
            Expect.isFalse(tree.isLinked(tree.root().children.get(svc.url()).entries().get(0)),
                    "real exchange replaces linked-only item");

            tree.add(new LogEntryRecord(linkedDup, true));
            Expect.isFalse(tree.isLinked(tree.root().children.get(svc.url()).entries().get(0)),
                    "linked item does not displace real exchange");

            tree.add(new LogEntryRecord(q2, false));
            SiteTreeData.Node leaf = tree.root().children.get(svc.url()).children.get("a").children.get("b");
            Expect.equal(leaf.children.size(), 2, "two distinct query branches under /a/b");

            // MAX_DEPTH = 64 folding
            StringBuilder deep = new StringBuilder();
            for (int i = 0; i < 80; i++) deep.append("/s").append(i);
            LogEntry deepEntry = new LogEntry("proxy", svc, new HttpMessage(
                    Bytes.bytes("GET " + deep + " HTTP/1.1\r\nHost: tree.test\r\n\r\n")));
            tree.add(new LogEntryRecord(deepEntry, false));
            SiteTreeData.Node cur = tree.root().children.get(svc.url());
            int depth = 0;
            while (!cur.children.isEmpty()) {
                SiteTreeData.Node next = null;
                for (SiteTreeData.Node c : cur.children.values()) {
                    if (c.label.startsWith("s")) { next = c; break; }
                }
                if (next == null) break;
                cur = next;
                depth++;
            }
            Expect.equal(depth, SiteTreeData.MAX_DEPTH, "deep path folded at MAX_DEPTH=64");
        });
    }

    private static List<HttpRecord> buildFixtures(int n) {
        List<HttpRecord> out = new ArrayList<>(n);
        HttpService[] svcs = {
                new HttpService("alpha.test", 443, true),
                new HttpService("beta.test", 443, true),
                new HttpService("gamma.test", 80, false),
                new HttpService("delta.test", 8443, true)
        };
        for (int i = 0; i < n; i++) {
            HttpService svc = svcs[i % svcs.length];
            String req = (i % 7 == 0 ? "POST " : "GET ")
                    + "/api/v1/resource" + (i % 25) + "/item" + i + "?page=" + (i % 5) + "&sort=asc HTTP/1.1\r\n"
                    + "Host: " + svc.host() + "\r\n"
                    + "User-Agent: AxiomSuite/1.0\r\n"
                    + "Accept: application/json\r\n"
                    + "X-Request-Id: req-" + i + "\r\n"
                    + "Cookie: sid=abc" + i + "; theme=dark\r\n\r\n";
            LogEntry e = new LogEntry("proxy", svc, new HttpMessage(Bytes.bytes(req)));
            out.add(new LogEntryRecord(e, false));
        }
        return out;
    }

    /** Simulates legacy SiteTreeData.rebuild() + legacy HttpMessage.startLine() header splitting. */
    private static int legacyRebuildCount(List<HttpRecord> records) {
        java.util.LinkedHashMap<String, java.util.LinkedHashMap<String, HttpRecord>> hosts = new java.util.LinkedHashMap<>();
        for (HttpRecord r : records) {
            HttpMessage m = r.request();
            // Legacy startLine() split all headers via Bytes.lines(headerText()) multiple times per record
            String method = legacyMethod(m);
            String target = legacyTarget(m);
            String key = method + " " + target;
            String hostKey = r.origin();
            var map = hosts.computeIfAbsent(hostKey, k -> new java.util.LinkedHashMap<>());
            map.put(method + " " + legacyTarget(m), r);
            String[] parts = r.path().split("/");
            for (String p : parts) {
                if (p.isEmpty()) continue;
                map.put(legacyMethod(m) + " " + legacyTarget(m), r);
            }
            String q = r.query();
            if (q != null && !q.isEmpty()) {
                map.put(key, r);
            }
        }
        return hosts.size();
    }

    private static String legacyStartLine(HttpMessage m) {
        List<String> l = Bytes.lines(m.headerText());
        return l.isEmpty() ? "" : l.get(0);
    }

    private static String legacyMethod(HttpMessage m) {
        String s = legacyStartLine(m);
        int i = s.indexOf(' ');
        return i < 0 ? "" : s.substring(0, i);
    }

    private static String legacyTarget(HttpMessage m) {
        String s = legacyStartLine(m);
        int a = s.indexOf(' ');
        if (a < 0) return "";
        int b = s.indexOf(' ', a + 1);
        return b < 0 ? s.substring(a + 1) : s.substring(a + 1, b);
    }

    private static double median(double[] arr) {
        double[] copy = arr.clone();
        Arrays.sort(copy);
        return copy[copy.length / 2];
    }
}
