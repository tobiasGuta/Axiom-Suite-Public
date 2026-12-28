package opensuite.proxy;

import com.sun.management.ThreadMXBean;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.EditorPair;
import opensuite.ui.HttpEditor;
import opensuite.ui.HttpRecordTableModel;
import opensuite.ui.ProxyHistoryView;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HistoryFilterSpec;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.SwingUtilities;
import javax.swing.event.TableModelEvent;
import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Deterministic performance and correctness regression suite for PERF-04:
 * incremental Proxy History filtering, coalesced EDT batch appends,
 * extension pre-normalization, debounced interactive search, stable-identity
 * editor reload suppression, and post-clear/post-restore non-resurrection.
 */
public final class ProxyHistoryBurstPerformanceTest {

    private static final int SEED_COUNT = 10_000;
    private static final int BURST_COUNT = 20;
    private static final int BURST_SIZE = 25; // 500 total appended exchanges

    public void run() {
        Harness.suite("Proxy History burst append & incremental filtering (PERF-04)");

        Harness.test("10,000-row burst append uses O(M) predicates, >=80% less allocation, identical sort, 0 redundant reloads", () -> {
            List<HttpRecord> seed = makeSyntheticRecords(1, SEED_COUNT);
            List<List<HttpRecord>> bursts = new ArrayList<>(BURST_COUNT);
            for (int b = 0; b < BURST_COUNT; b++) {
                bursts.add(makeSyntheticRecords(SEED_COUNT + 1 + b * BURST_SIZE, BURST_SIZE));
            }
            List<HttpRecord> allFinal = new ArrayList<>(SEED_COUNT + BURST_COUNT * BURST_SIZE);
            allFinal.addAll(seed);
            for (List<HttpRecord> burst : bursts) allFinal.addAll(burst);

            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                HistoryFilterSpec filterSpec = HistoryFilterSpec.proxyDefaults();
                filterSpec.prepare();

                // Warm up both paths once so classloading / JIT don't skew allocation
                runRepeatedFullRebuildBench(seed.subList(0, 1000), bursts.subList(0, 2), filterSpec, tmx);
                runIncrementalBurstBench(seed.subList(0, 1000), bursts.subList(0, 2), filterSpec, tmx);

                BenchResult baseline = runRepeatedFullRebuildBench(seed, bursts, filterSpec, tmx);
                BenchResult incremental = runIncrementalBurstBench(seed, bursts, filterSpec, tmx);

                double allocReduction = (baseline.allocBytes - incremental.allocBytes) / (double) baseline.allocBytes;
                System.out.printf("    [PERF-04] 10,000+500 burst: baseline=%.2f ms (%.2f MiB, %d predicates) -> incremental=%.2f ms (%.2f MiB, %d predicates), allocReduction=%.1f%%%n",
                        baseline.elapsedMs, baseline.allocBytes / (1024.0 * 1024.0), baseline.predicates,
                        incremental.elapsedMs, incremental.allocBytes / (1024.0 * 1024.0), incremental.predicates,
                        allocReduction * 100.0);

                Expect.equal(incremental.predicates, BURST_COUNT * BURST_SIZE,
                        "incremental append evaluates ~500 new predicates instead of O(N*M)");
                Expect.isTrue(baseline.predicates > 100_000,
                        "baseline repeated replacement evaluated O(N*M) predicates (" + baseline.predicates + ")");
                Expect.isTrue(allocReduction >= 0.80,
                        String.format("expected >=80%% lower allocation, got %.1f%%", allocReduction * 100.0));
                Expect.equal(incremental.visibleIds, baseline.visibleIds,
                        "identical visible rows and descending # sort order");
                Expect.equal(incremental.insertEvents, BURST_COUNT,
                        "contiguous insertion events fired per burst");
                Expect.equal(incremental.editorLoadsDuringBurst, 0,
                        "zero redundant editor reloads on unrelated burst arrivals");
            });
        });

        Harness.test("selection reload suppression honors contentRevision(), quick-search debounce, and selectRecordByOrdinal", () -> {
            Settings settings = new Settings();
            SettingsHost sh = SettingsHost.of(settings, CapabilitySet.all());
            EditorHost eh = new EditorHost() {
                @Override public SettingsHost settingsHost() { return sh; }
            };
            HttpService svc = new HttpService("proxy-perf.test", 443, true);
            List<HttpRecord> backing = new ArrayList<>();
            List<Runnable> changeListeners = new CopyOnWriteArrayList<>();
            List<Consumer<List<HttpRecord>>> addListeners = new CopyOnWriteArrayList<>();

            LogEntry selected = new LogEntry("proxy", svc,
                    new HttpMessage(Bytes.bytes("GET /selected HTTP/1.1\r\nHost: proxy-perf.test\r\n\r\n")));
            selected.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nfirst-body")));
            LogEntry filteredOutAsset = new LogEntry("proxy", svc,
                    new HttpMessage(Bytes.bytes("GET /app.js HTTP/1.1\r\nHost: proxy-perf.test\r\n\r\n")));
            filteredOutAsset.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nconsole.log(1);")));
            backing.add(new LogEntryRecord(selected));
            backing.add(new LogEntryRecord(filteredOutAsset));

            ProxyHost host = new ProxyHost() {
                @Override public SettingsHost settingsHost() { return sh; }
                @Override public EditorHost editorHost() { return eh; }
                @Override public List<HttpRecord> history() { return List.copyOf(backing); }
                @Override public void onHistoryChanged(Runnable l) { if (l != null) changeListeners.add(l); }
                @Override public void onHistoryRecordsAdded(Consumer<List<HttpRecord>> l) { if (l != null) addListeners.add(l); }
            };

            onEdt(() -> {
                CountingEditorPair pair = new CountingEditorPair(sh, eh);
                ProxyHistoryView view = new ProxyHistoryView(host, pair);
                view.applyFilter();
                Expect.equal(view.table().getRowCount(), 1, "default proxy filter hides .js asset");
                view.table().setRowSelectionInterval(0, 0);
                Expect.equal(view.selectedRecord().ordinal(), selected.number(), "selected record active");
                Expect.equal(pair.showCount, 1, "initial selection loaded");

                // Unrelated incremental batch and full reload must NOT reload editor
                pair.showCount = 0;
                LogEntry extra = new LogEntry("proxy", svc,
                        new HttpMessage(Bytes.bytes("GET /api/data HTTP/1.1\r\nHost: proxy-perf.test\r\n\r\n")));
                extra.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}")));
                LogEntryRecord extraRec = new LogEntryRecord(extra);
                backing.add(extraRec);
                for (Consumer<List<HttpRecord>> l : addListeners) l.accept(List.of(extraRec));
                for (Runnable l : changeListeners) l.run();
                Expect.equal(pair.showCount, 0, "0 redundant editor loads on unrelated arrival or full reload");

                // In-place response mutation on same LogEntry MUST reload editor
                selected.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nmutated-body")));
                for (Runnable l : changeListeners) l.run();
                Expect.equal(pair.showCount, 1, "mutated contentRevision refreshes editor");
                Expect.isTrue(pair.response().prettyPane().getText().contains("mutated-body"),
                        "viewer reflects updated response");

                // Interactive typing is debounced (does not immediately refilter synchronously)
                int rowsBeforeTyping = view.table().getRowCount();
                view.quickSearchField().setText("nomatch-typing-test");
                Expect.equal(view.table().getRowCount(), rowsBeforeTyping,
                        "interactive typing debounced without immediate full refilter");

                // Programmatic setQuickSearch and explicit applyFilter execute immediately
                view.setQuickSearch("/api/data");
                Expect.equal(view.table().getRowCount(), 1, "setQuickSearch applies immediately");
                view.setQuickSearch("");
                Expect.equal(view.table().getRowCount(), 2, "clearing quick search restores visible rows");

                // selectRecordByOrdinal disables filter if needed
                Expect.isTrue(view.selectRecordByOrdinal(filteredOutAsset.number()),
                        "selectRecordByOrdinal locates filtered-out exchange");
                Expect.isFalse(view.filterSwitch().isSelected(), "filter disabled to reveal ordinal");
                Expect.equal(view.selectedRecord().ordinal(), filteredOutAsset.number(),
                        "selected ordinal matches target exchange");
            });
        });

        Harness.test("HistoryFilterSpec pre-normalized extensions match dot-prefixed, mixed-case, and whitespace inputs", () -> {
            HttpService svc = new HttpService("ext.test", 443, true);
            HistoryFilterSpec spec = new HistoryFilterSpec();
            spec.extHideOn = true;
            spec.extHide = " .JS ,  Css\t .PNG ";
            spec.prepare();

            LogEntry js = new LogEntry("proxy", svc, new HttpMessage(Bytes.bytes("GET /a.JS HTTP/1.1\r\nHost: ext.test\r\n\r\n")));
            LogEntry css = new LogEntry("proxy", svc, new HttpMessage(Bytes.bytes("GET /b.css?v=1 HTTP/1.1\r\nHost: ext.test\r\n\r\n")));
            LogEntry json = new LogEntry("proxy", svc, new HttpMessage(Bytes.bytes("GET /c.json HTTP/1.1\r\nHost: ext.test\r\n\r\n")));
            Expect.isFalse(spec.test(new LogEntryRecord(js), null, null), "mixed-case .JS hidden");
            Expect.isFalse(spec.test(new LogEntryRecord(css), null, null), "css hidden");
            Expect.isTrue(spec.test(new LogEntryRecord(json), null, null), "json shown");

            spec.extHideOn = false;
            spec.extShowOnlyOn = true;
            spec.extShowOnly = ".json, php";
            spec.prepare();
            Expect.isTrue(spec.test(new LogEntryRecord(json), null, null), "json shown when extShowOnly matches");
            Expect.isFalse(spec.test(new LogEntryRecord(js), null, null), "js hidden when extShowOnly excludes");
        });

        Harness.test("desktop ProxyTool.HistoryPanel coalesces bursts and prevents post-clear/post-restore resurrection", () -> {
            SuiteContext ctx = new SuiteContext();
            ProxyServer server;
            try {
                server = new ProxyServer(ctx, Path.of(System.getProperty("java.io.tmpdir"), "ax-perf04-ca"));
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            HttpService svc = new HttpService("burst.test", 443, true);

            ProxyTool.HistoryPanel[] holder = new ProxyTool.HistoryPanel[1];
            onEdt(() -> holder[0] = new ProxyTool.HistoryPanel(ctx, server));
            ProxyTool.HistoryPanel panel = holder[0];

            // 1. Enqueue pre-clear records from background thread and clear before EDT drains
            CountDownLatch armed = new CountDownLatch(1);
            Thread bg = new Thread(() -> {
                for (int i = 0; i < 40; i++) {
                    LogEntry e = new LogEntry("proxy", svc,
                            new HttpMessage(Bytes.bytes("GET /stale/" + i + " HTTP/1.1\r\nHost: burst.test\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nstale")));
                    panel.enqueueExchange(e);
                }
                armed.countDown();
            }, "perf04-clear-race");
            onEdt(() -> {
                bg.start();
                try {
                    Expect.isTrue(armed.await(5, TimeUnit.SECONDS), "background burst enqueued");
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
                panel.clearHistory();
            });
            // Drain EDT completely
            onEdt(() -> {
                Expect.equal(panel.historyView().model().getRowCount(), 0,
                        "queued pre-clear records must never resurrect after clearHistory()");
            });

            // 2. Post-clear arrivals coalesce cleanly in order
            for (int i = 0; i < 30; i++) {
                LogEntry e = new LogEntry("proxy", svc,
                        new HttpMessage(Bytes.bytes("GET /fresh/" + i + " HTTP/1.1\r\nHost: burst.test\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")));
                panel.enqueueExchange(e);
            }
            onEdt(() -> Expect.equal(panel.historyView().model().getRowCount(), 30,
                    "post-clear coalesced exchanges appear cleanly"));

            // 3. Reload/restore race: enqueue stale items then trigger store reload
            CountDownLatch reloadArmed = new CountDownLatch(1);
            Thread bg2 = new Thread(() -> {
                for (int i = 0; i < 20; i++) {
                    LogEntry e = new LogEntry("proxy", svc,
                            new HttpMessage(Bytes.bytes("GET /pre-restore/" + i + " HTTP/1.1\r\nHost: burst.test\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nold")));
                    panel.enqueueExchange(e);
                }
                reloadArmed.countDown();
            }, "perf04-restore-race");
            onEdt(() -> {
                bg2.start();
                try {
                    Expect.isTrue(reloadArmed.await(5, TimeUnit.SECONDS), "pre-restore burst enqueued");
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
                LogEntry restored = new LogEntry("proxy", svc,
                        new HttpMessage(Bytes.bytes("GET /restored-only HTTP/1.1\r\nHost: burst.test\r\n\r\n")));
                restored.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}")));
                ctx.store().replaceAll(List.of(restored));
            });
            onEdt(() -> {
                Expect.equal(panel.historyView().model().getRowCount(), 1,
                        "only restored record present; pre-restore queued items discarded");
                Expect.equal(panel.historyView().model().at(0).pathAndQuery(), "/restored-only",
                        "restored record identity matches");
            });
        });
    }

    private static BenchResult runRepeatedFullRebuildBench(List<HttpRecord> seed, List<List<HttpRecord>> bursts,
                                                            HistoryFilterSpec filterSpec, ThreadMXBean tmx) {
        AtomicInteger predicates = new AtomicInteger();
        HttpRecordTableModel model = new HttpRecordTableModel();
        model.setFilter(r -> {
            predicates.incrementAndGet();
            return filterSpec.test(r, null, null);
        });
        List<HttpRecord> backing = new ArrayList<>(seed);
        model.setRecords(backing);
        predicates.set(0);

        long startAlloc = tmx.getCurrentThreadAllocatedBytes();
        long startNs = System.nanoTime();
        for (List<HttpRecord> burst : bursts) {
            backing.addAll(burst);
            model.setRecords(backing);
        }
        long elapsedNs = System.nanoTime() - startNs;
        long alloc = tmx.getCurrentThreadAllocatedBytes() - startAlloc;

        List<String> visibleIds = collectVisibleDescendingIds(model);
        return new BenchResult(elapsedNs / 1_000_000.0, alloc, predicates.get(), 0, 0, visibleIds);
    }

    private static BenchResult runIncrementalBurstBench(List<HttpRecord> seed, List<List<HttpRecord>> bursts,
                                                         HistoryFilterSpec filterSpec, ThreadMXBean tmx) {
        AtomicInteger predicates = new AtomicInteger();
        AtomicInteger insertEvents = new AtomicInteger();
        Settings settings = new Settings();
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.all());
        EditorHost eh = new EditorHost() {
            @Override public SettingsHost settingsHost() { return sh; }
        };
        List<HttpRecord> backing = new ArrayList<>(seed);
        List<Consumer<List<HttpRecord>>> addListeners = new CopyOnWriteArrayList<>();
        ProxyHost host = new ProxyHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public EditorHost editorHost() { return eh; }
            @Override public List<HttpRecord> history() { return List.copyOf(backing); }
            @Override public void onHistoryChanged(Runnable listener) {}
            @Override public void onHistoryRecordsAdded(Consumer<List<HttpRecord>> listener) {
                if (listener != null) addListeners.add(listener);
            }
        };
        CountingEditorPair pair = new CountingEditorPair(sh, eh);
        ProxyHistoryView view = new ProxyHistoryView(host, pair);
        view.model().setFilter(r -> {
            predicates.incrementAndGet();
            return filterSpec.test(r, null, null);
        });
        // Select first visible row to verify 0 redundant editor reloads during bursts
        if (view.table().getRowCount() > 0) {
            view.table().setRowSelectionInterval(0, 0);
        }
        pair.showCount = 0;
        predicates.set(0);

        view.model().addTableModelListener(e -> {
            if (e.getType() == TableModelEvent.INSERT) insertEvents.incrementAndGet();
        });

        long startAlloc = tmx.getCurrentThreadAllocatedBytes();
        long startNs = System.nanoTime();
        for (List<HttpRecord> burst : bursts) {
            backing.addAll(burst);
            for (Consumer<List<HttpRecord>> l : addListeners) l.accept(burst);
        }
        long elapsedNs = System.nanoTime() - startNs;
        long alloc = tmx.getCurrentThreadAllocatedBytes() - startAlloc;

        List<String> visibleIds = new ArrayList<>(view.table().getRowCount());
        for (int vr = 0; vr < view.table().getRowCount(); vr++) {
            int mr = view.table().convertRowIndexToModel(vr);
            visibleIds.add(view.model().at(mr).stableId());
        }
        return new BenchResult(elapsedNs / 1_000_000.0, alloc, predicates.get(),
                insertEvents.get(), pair.showCount, visibleIds);
    }

    private static List<String> collectVisibleDescendingIds(HttpRecordTableModel model) {
        int n = model.getRowCount();
        List<HttpRecord> rows = new ArrayList<>(n);
        for (int i = 0; i < n; i++) rows.add(model.at(i));
        rows.sort((a, b) -> Integer.compare(b.ordinal(), a.ordinal()));
        List<String> ids = new ArrayList<>(n);
        for (HttpRecord r : rows) ids.add(r.stableId());
        return ids;
    }

    private static List<HttpRecord> makeSyntheticRecords(int startOrdinal, int count) {
        HttpService svc = new HttpService("app.example.test", 443, true);
        List<HttpRecord> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int ord = startOrdinal + i;
            String path;
            String mime;
            int status;
            switch (ord % 5) {
                case 0 -> { path = "/api/v1/orders?id=" + ord; mime = "application/json"; status = 200; }
                case 1 -> { path = "/static/app-" + ord + ".js"; mime = "application/javascript"; status = 200; }
                case 2 -> { path = "/static/site-" + ord + ".css"; mime = "text/css"; status = 200; }
                case 3 -> { path = "/img/icon-" + ord + ".png"; mime = "image/png"; status = 200; }
                default -> { path = "/dashboard/page/" + ord; mime = "text/html"; status = 200; }
            }
            LogEntry e = new LogEntry("proxy", svc,
                    new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: app.example.test\r\n\r\n")));
            e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 " + status + " OK\r\nContent-Type: " + mime + "\r\n\r\nok")));
            out.add(new FixedOrdinalRecord(new LogEntryRecord(e), ord));
        }
        return out;
    }

    private static final class FixedOrdinalRecord implements HttpRecord {
        private final HttpRecord delegate;
        private final int ord;

        FixedOrdinalRecord(HttpRecord delegate, int ord) {
            this.delegate = delegate;
            this.ord = ord;
        }

        @Override public String stableId() { return "rec-" + ord; }
        @Override public int ordinal() { return ord; }
        @Override public String source() { return delegate.source(); }
        @Override public int listenerPort() { return delegate.listenerPort(); }
        @Override public String origin() { return delegate.origin(); }
        @Override public boolean tls() { return delegate.tls(); }
        @Override public String method() { return delegate.method(); }
        @Override public String pathAndQuery() { return delegate.pathAndQuery(); }
        @Override public String path() { return delegate.path(); }
        @Override public String query() { return delegate.query(); }
        @Override public boolean hasParameters() { return delegate.hasParameters(); }
        @Override public String fileExtension() { return delegate.fileExtension(); }
        @Override public boolean hasRequest() { return delegate.hasRequest(); }
        @Override public boolean hasResponse() { return delegate.hasResponse(); }
        @Override public int statusCode() { return delegate.statusCode(); }
        @Override public String reasonPhrase() { return delegate.reasonPhrase(); }
        @Override public int responseLength() { return delegate.responseLength(); }
        @Override public int bodyLength() { return delegate.bodyLength(); }
        @Override public String mimeType() { return delegate.mimeType(); }
        @Override public String mimeCategory() { return delegate.mimeCategory(); }
        @Override public String title() { return delegate.title(); }
        @Override public String cookies() { return delegate.cookies(); }
        @Override public long timestampMillis() { return delegate.timestampMillis(); }
        @Override public long durationMillis() { return delegate.durationMillis(); }
        @Override public String remoteIp() { return delegate.remoteIp(); }
        @Override public boolean edited() { return delegate.edited(); }
        @Override public String notes() { return delegate.notes(); }
        @Override public String highlight() { return delegate.highlight(); }
        @Override public String bodyNote() { return delegate.bodyNote(); }
        @Override public boolean complete() { return delegate.complete(); }
        @Override public boolean linkedOnly() { return delegate.linkedOnly(); }
        @Override public HttpService service() { return delegate.service(); }
        @Override public HttpMessage request() { return delegate.request(); }
        @Override public HttpMessage response() { return delegate.response(); }
    }

    private static final class CountingEditorPair extends EditorPair {
        int showCount;

        CountingEditorPair(SettingsHost sh, EditorHost eh) {
            super(sh, new HttpEditor(eh, HttpEditor.REQUEST, false), new HttpEditor(eh, HttpEditor.RESPONSE, false));
        }

        @Override public void show(HttpRecord record) {
            showCount++;
            super.show(record);
        }
    }

    private record BenchResult(double elapsedMs, long allocBytes, int predicates,
                               int insertEvents, int editorLoadsDuringBurst, List<String> visibleIds) {}

    private static void onEdt(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(task);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException re) throw re;
            if (cause instanceof Error err) throw err;
            throw new AssertionError(cause);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}
