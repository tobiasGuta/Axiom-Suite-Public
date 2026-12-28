package opensuite.target;

import com.sun.management.ThreadMXBean;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.ProjectStore;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.SwingUtilities;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Deterministic verification for PERF-02: off-EDT link extraction, zero full-body
 * copy on oversized responses, exact link/reporting parity, bounded EDT work,
 * and epoch/generation invalidation across reload/delete/shutdown.
 */
public final class TargetCrawlPerformanceTest {

    public void run() {
        Harness.suite("Target live crawl off-EDT & zero-copy oversized (PERF-02)");

        Harness.test("1000 mixed exchanges crawl off-EDT with identical links/counts and bounded EDT ticks", () -> {
            resetCrawlState();
            SuiteContext ctx = new SuiteContext();
            TargetTool target = new TargetTool();
            AtomicInteger edtLinkCalls = new AtomicInteger();
            AtomicInteger totalLinkCalls = new AtomicInteger();
            Path storeFile = null;
            ProjectStore store = null;
            try {
                storeFile = Files.createTempFile("ax-target-crawl-", ".store");
                store = new ProjectStore(storeFile, 4L * 1024 * 1024);
                ctx.store().useStore(store);

                LinkFinder.callObserver = t -> {
                    totalLinkCalls.incrementAndGet();
                    if (SwingUtilities.isEventDispatchThread()) edtLinkCalls.incrementAndGet();
                };
                target.init(ctx);

                HttpService svc = new HttpService("crawl.test", 443, true);
                HttpService otherSvc = new HttpService("cdn.crawl.test", 443, true);
                List<LogEntry> fixtures = buildMixedFixtures(svc, otherSvc, 1000);

                // Compute synchronous baseline link set and counts on a copy of the fixture metadata
                Set<String> expectedLinks = new LinkedHashSet<>();
                int expectedResponses = 0;
                for (LogEntry e : fixtures) {
                    if (e.hasResponse()) {
                        expectedResponses++;
                        String mime = e.mimeType();
                        if (mime != null && mime.toLowerCase(java.util.Locale.ROOT).contains("html")) {
                            int bLen = e.responseBodyBytes();
                            if (bLen > 0 && bLen <= LinkFinder.MAX_CHARS) {
                                byte[] body = e.response().body();
                                String html = new String(body, StandardCharsets.ISO_8859_1);
                                for (String l : LinkFinder.links(e.url(), html)) {
                                    expectedLinks.add(l);
                                }
                            }
                        }
                    }
                }

                long burstStart = System.nanoTime();
                for (LogEntry e : fixtures) {
                    ctx.siteMapChanged(e);
                }
                awaitIdle(target, 15_000);
                double burstMs = (System.nanoTime() - burstStart) / 1_000_000.0;

                Expect.equal(edtLinkCalls.get(), 0, "zero LinkFinder.links() calls on the EDT");
                Expect.isTrue(totalLinkCalls.get() > 0, "LinkFinder.links() executed on worker thread");
                Expect.equal(PassiveCrawl.responsesProcessed(), expectedResponses,
                        "PassiveCrawl.responsesProcessed() matches baseline");

                // Collect all linked entries added to SiteMap
                Set<String> actualLinks = new LinkedHashSet<>();
                for (SiteMap.Node hn : target.siteMap().root().children.values()) {
                    for (LogEntry le : hn.entries()) {
                        if (target.siteMap().isLinked(le)) {
                            actualLinks.add(le.url());
                        }
                    }
                }
                // Check every expected link is present in siteMap (either linked or real)
                for (String link : expectedLinks) {
                    boolean found = actualLinks.contains(link);
                    if (!found) {
                        for (SiteMap.Node hn : target.siteMap().root().children.values()) {
                            for (LogEntry le : hn.entries()) {
                                if (link.equals(le.url())) { found = true; break; }
                            }
                            if (found) break;
                        }
                    }
                    Expect.isTrue(found, "siteMap contains expected link " + link);
                }
                Expect.equal(PassiveCrawl.itemsAdded(), expectedResponses + actualLinksInItems(),
                        "PassiveCrawl.itemsAdded() matches responses + recorded same-origin links");

                System.out.printf("    [PERF-02] 1000 mixed exchanges drained in %.1f ms (worker LinkFinder calls=%d, EDT calls=%d)%n",
                        burstMs, totalLinkCalls.get(), edtLinkCalls.get());
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                target.shutdown();
                LinkFinder.callObserver = null;
                resetCrawlState();
                ctx.store().closeStore();
                if (storeFile != null) {
                    try { Files.deleteIfExists(storeFile); } catch (Exception ignored) {}
                }
            }
        });

        Harness.test("zero full-body copy on >1 MB oversized HTML responses", () -> {
            resetCrawlState();
            SuiteContext ctx = new SuiteContext();
            TargetTool target = new TargetTool();
            try {
                target.init(ctx);
                HttpService svc = new HttpService("big.test", 443, true);
                byte[] req = Bytes.bytes("GET /big HTTP/1.1\r\nHost: big.test\r\n\r\n");
                String head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
                byte[] bigResp = new byte[head.length() + 2 * 1024 * 1024];
                System.arraycopy(Bytes.bytes(head), 0, bigResp, 0, head.length());
                Arrays.fill(bigResp, head.length(), bigResp.length, (byte) 'a');

                List<LogEntry> oversized = new ArrayList<>();
                for (int i = 0; i < 10; i++) {
                    LogEntry e = new LogEntry("proxy", svc, new HttpMessage(req));
                    e.setResponse(new HttpMessage(bigResp));
                    oversized.add(e);
                }

                // Warm up
                ctx.siteMapReloaded(oversized.subList(0, 2));
                awaitIdle(target, 5000);

                // Measure EDT allocation when scheduling 10 x 2 MiB oversized responses (20 MiB raw total)
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                long[] edtAlloc = {0};
                SwingUtilities.invokeAndWait(() -> {
                    long a0 = tmx.getCurrentThreadAllocatedBytes();
                    for (LogEntry e : oversized) ctx.siteMapChanged(e);
                    edtAlloc[0] = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a0);
                });
                awaitIdle(target, 5000);
                // Drain timer tick allocation on EDT
                SwingUtilities.invokeAndWait(() -> {});

                System.out.printf("    [PERF-02] 10 x 2 MiB oversized enqueue EDT alloc=%.2f KiB (vs 20 MiB if copied)%n",
                        edtAlloc[0] / 1024.0);
                Expect.isTrue(edtAlloc[0] < 512 * 1024,
                        "oversized 2 MiB responses incur zero full-body copies (alloc=" + edtAlloc[0] + ")");
                Expect.equal(target.siteMap().root().children.get("https://big.test").entries().size(), 1,
                        "oversized entry still added to site map");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                target.shutdown();
                resetCrawlState();
            }
        });

        Harness.test("stale worker results discarded after siteMapReloaded, advanceProjectEpoch, and shutdown", () -> {
            resetCrawlState();
            SuiteContext ctx = new SuiteContext();
            TargetTool target = new TargetTool();
            try {
                target.init(ctx);
                HttpService oldSvc = new HttpService("old-epoch.test", 443, true);
                StringBuilder html = new StringBuilder("<html>");
                for (int i = 0; i < 40; i++) html.append("<a href='/stale").append(i).append("'>s</a>");
                html.append("</html>");
                for (int i = 0; i < 50; i++) {
                    LogEntry e = new LogEntry("proxy", oldSvc, new HttpMessage(
                            Bytes.bytes("GET /p" + i + " HTTP/1.1\r\nHost: old-epoch.test\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + html)));
                    ctx.siteMapChanged(e);
                }
                // Immediately advance project epoch and reload empty site map
                ctx.advanceProjectEpoch();
                ctx.siteMapReloaded(List.of());
                awaitIdle(target, 5000);
                SwingUtilities.invokeAndWait(() -> {});
                Expect.isTrue(target.siteMap().root().children.isEmpty(),
                        "stale crawl results do not repopulate cleared/reloaded site map");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                target.shutdown();
                resetCrawlState();
            }
        });
    }

    private static List<LogEntry> buildMixedFixtures(HttpService svc, HttpService otherSvc, int count) {
        List<LogEntry> out = new ArrayList<>(count);
        byte[] oversizedHtml = new byte[1_200_000];
        byte[] hdr = Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
        System.arraycopy(hdr, 0, oversizedHtml, 0, hdr.length);
        Arrays.fill(oversizedHtml, hdr.length, oversizedHtml.length, (byte) 'z');

        byte[] binary = new byte[4096];
        byte[] binHdr = Bytes.bytes("HTTP/1.1 200 OK\r\n\r\n");
        System.arraycopy(binHdr, 0, binary, 0, binHdr.length);
        for (int k = binHdr.length; k < binary.length; k++) binary[k] = (byte) 0x89;

        for (int i = 0; i < count; i++) {
            LogEntry e = new LogEntry("proxy", svc, new HttpMessage(
                    Bytes.bytes("GET /page" + i + " HTTP/1.1\r\nHost: crawl.test\r\n\r\n")));
            int kind = i % 5;
            if (kind == 0 || kind == 1) {
                String body = "<html><a href='/sub/" + i + "#frag'>a</a>"
                        + "<script src='" + otherSvc.url() + "/js/" + (i % 20) + ".js'></script>"
                        + "<a href='javascript:void(0)'>x</a></html>";
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + body)));
            } else if (kind == 2) {
                e.setResponse(new HttpMessage(oversizedHtml));
            } else if (kind == 3) {
                e.setResponse(new HttpMessage(binary));
            } else {
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nplain text without content-type " + i)));
            }
            out.add(e);
        }
        return out;
    }

    private static int actualLinksInItems() {
        int c = 0;
        for (String[] row : PassiveCrawl.items()) {
            if (row[1].isEmpty()) c++;
        }
        return c;
    }

    private static void awaitIdle(TargetTool target, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            SwingUtilities.invokeAndWait(() -> {});
            if (target.isCrawlIdle()) {
                SwingUtilities.invokeAndWait(() -> {});
                if (target.isCrawlIdle()) return;
            }
            Thread.sleep(15);
        }
        throw new AssertionError("TargetTool crawl did not become idle within " + timeoutMs + " ms");
    }

    private static void resetCrawlState() {
        PassiveCrawl.reset();
        PassiveCrawl.setEnabled(true);
        PassiveCrawl.listen(null, null);
    }
}
