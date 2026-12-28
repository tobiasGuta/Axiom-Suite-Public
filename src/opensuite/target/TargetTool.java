package opensuite.target;

import opensuite.core.*;
import opensuite.proxy.FilterDialog;
import opensuite.proxy.HistoryFilter;
import opensuite.ui.*;
import opensuite.ui.api.HistoryFilterSpec;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.TargetHost;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * The target tool: desktop adapter uniting {@link SiteMap}, passive crawl,
 * scope editing, and issue definitions over canonical {@link TargetSiteMapView}.
 */
public class TargetTool implements ToolModule {

    private SuiteContext ctx;
    private final SiteMap siteMap = new SiteMap();
    private final HistoryFilter itemsFilter = HistoryFilter.siteMapDefaults();
    private TargetSiteMapView siteMapView;
    private final List<Runnable> siteMapListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<List<HttpRecord>>> siteMapAddListeners = new CopyOnWriteArrayList<>();
    private final List<Runnable> scopeListeners = new CopyOnWriteArrayList<>();
    private final List<Runnable> issueListeners = new CopyOnWriteArrayList<>();
    private final IdentityHashMap<LogEntry, LogEntryRecord> recordCache = new IdentityHashMap<>();
    private final java.util.Set<String> deletedSiteMapKeys =
            java.util.Collections.synchronizedSet(new java.util.LinkedHashSet<>());
    private final java.util.Set<String> offSiteMapDeletedKeys =
            java.util.Collections.synchronizedSet(new java.util.LinkedHashSet<>());
    private boolean secondary;

    public TargetTool() {}

    @Override public String name() { return "target"; }
    @Override public boolean alwaysTabbed() { return true; }

    @Override public void init(SuiteContext ctx) {
        this.ctx = ctx;
        this.itemsFilter.scope = ctx.scope();
        ctx.addProjectEpochListener(this::invalidatePendingCrawl);
        ctx.addSiteMapListener(new SuiteContext.SiteMapListener() {
            @Override public void siteMapChanged(LogEntry e) {
                if (closed || e == null || e.offSiteMap()) return;
                int prev = pendingCount.getAndUpdate(v -> v < MAX_PENDING_ENTRIES ? v + 1 : v);
                if (prev >= MAX_PENDING_ENTRIES) {
                    recordCrawlDrop("pending queue");
                    return;
                }
                pendingEntries.add(new PendingEntry(crawlGeneration.get(), currentProjectEpoch(), e));
                ensureTimerRunning();
            }
            @Override public void siteMapSeen(LogEntry e) {
                if (closed || e == null || e.offSiteMap()
                        || isDeletedFromSiteMap(e.service(), e.requestPath(), e.requestQuery())
                        || isSuppressedOutOfScopeLink(e.service(), e.requestPath())) return;
                final long gen = crawlGeneration.get();
                final long epoch = currentProjectEpoch();
                SwingUtilities.invokeLater(() -> {
                    if (closed || gen != crawlGeneration.get() || epoch != currentProjectEpoch()) return;
                    if (e.offSiteMap()
                            || isDeletedFromSiteMap(e.service(), e.requestPath(), e.requestQuery())
                            || isSuppressedOutOfScopeLink(e.service(), e.requestPath())) return;
                    if (siteMap.addLinked(e)) fireSiteMapIncremental(List.of(), List.of(e));
                });
            }
            @Override public void siteMapReloaded(List<LogEntry> all) {
                invalidatePendingCrawl();
                final long expectedEpoch = currentProjectEpoch();
                SwingUtilities.invokeLater(() -> {
                    if (closed || expectedEpoch != currentProjectEpoch()) return;
                    reloadSiteMap(all);
                });
            }
        });
        ctx.addIssueListener(new SuiteContext.IssueListener() {
            @Override public void issueAdded(Issue i) { fireIssuesChanged(); }
            @Override public void issueUpdated(Issue i) { fireIssuesChanged(); }
            @Override public void issuesReloaded() { fireIssuesChanged(); }
        });
        ctx.addScopeListener(() -> {
            Runnable notify = () -> {
                itemsFilter.scope = ctx.scope();
                for (Runnable r : scopeListeners) r.run();
            };
            if (SwingUtilities.isEventDispatchThread()) notify.run();
            else SwingUtilities.invokeLater(notify);
        });
    }

    @Override public void shutdown() {
        closed = true;
        invalidatePendingCrawl();
        Runnable stop = () -> syncTimer.stop();
        if (SwingUtilities.isEventDispatchThread()) stop.run();
        else SwingUtilities.invokeLater(stop);
        Thread w;
        synchronized (workerLock) {
            w = crawlWorker;
        }
        if (w != null) w.interrupt();
    }

    private static final long EDT_BUDGET_NANOS = 4_000_000L;
    private static final int EDT_MAX_ITEMS_PER_TICK = 64;
    private static final int CRAWL_QUEUE_CAPACITY = 256;
    private static final int MAX_PENDING_ENTRIES = 8192;
    private static final int MAX_CRAWL_OVERFLOW = 2048;
    private static final int MAX_COMPLETED_BATCHES = 512;

    private record PendingEntry(long generation, long projectEpoch, LogEntry entry) {}
    private record CrawlJob(long generation, long projectEpoch, LogEntry entry, HttpService service,
                            String baseUrl, String origin, String hostHeader, boolean report, boolean isScript) {}
    private record ResolvedLink(String link, HttpService service, String path, String hostHeader, boolean sameOrigin) {}
    private static final class CrawlBatch {
        final long generation;
        final long projectEpoch;
        final String fromUrl;
        final boolean report;
        final List<ResolvedLink> links;
        int cursor;

        CrawlBatch(long generation, long projectEpoch, String fromUrl, boolean report, List<ResolvedLink> links) {
            this.generation = generation;
            this.projectEpoch = projectEpoch;
            this.fromUrl = fromUrl;
            this.report = report;
            this.links = links;
        }
    }

    private final AtomicLong crawlGeneration = new AtomicLong(0);
    private final AtomicInteger inFlightJobs = new AtomicInteger(0);
    private final AtomicInteger pendingCount = new AtomicInteger(0);
    private final AtomicInteger completedBatchCount = new AtomicInteger(0);
    private final AtomicLong droppedCrawlCount = new AtomicLong(0);
    private volatile boolean closed = false;
    private volatile boolean hasOverflow = false;
    private final Object workerLock = new Object();
    private Thread crawlWorker;

    public long droppedCrawlCount() { return droppedCrawlCount.get(); }

    private void recordCrawlDrop(String stage) {
        long drops = droppedCrawlCount.incrementAndGet();
        if (drops == 1L || drops == 50L || drops % 500L == 0L) {
            Debug.log("target passive crawl dropped " + drops + " item(s) at " + stage);
        }
    }

    private final ConcurrentLinkedQueue<PendingEntry> pendingEntries = new ConcurrentLinkedQueue<>();
    private final ArrayDeque<CrawlJob> crawlOverflow = new ArrayDeque<>();
    private final ArrayBlockingQueue<CrawlJob> crawlQueue = new ArrayBlockingQueue<>(CRAWL_QUEUE_CAPACITY);
    private final ConcurrentLinkedQueue<CrawlBatch> completedBatches = new ConcurrentLinkedQueue<>();

    private final javax.swing.Timer syncTimer = new javax.swing.Timer(16, e -> drainEdtTick());
    { syncTimer.setInitialDelay(40); }

    private long currentProjectEpoch() {
        return ctx == null ? 0L : ctx.projectEpoch();
    }

    private long invalidatePendingCrawl() {
        long gen = crawlGeneration.incrementAndGet();
        pendingEntries.clear();
        pendingCount.set(0);
        List<CrawlJob> dropped = new ArrayList<>();
        int drained = crawlQueue.drainTo(dropped);
        if (drained > 0) {
            inFlightJobs.updateAndGet(v -> Math.max(0, v - drained));
        }
        completedBatches.clear();
        completedBatchCount.set(0);
        if (SwingUtilities.isEventDispatchThread()) {
            crawlOverflow.clear();
            hasOverflow = false;
        }
        return gen;
    }

    private void ensureTimerRunning() {
        if (closed) return;
        if (SwingUtilities.isEventDispatchThread()) {
            if (!syncTimer.isRunning()) syncTimer.start();
        } else {
            SwingUtilities.invokeLater(() -> {
                if (!closed && !syncTimer.isRunning()) syncTimer.start();
            });
        }
    }

    private void ensureCrawlWorker() {
        synchronized (workerLock) {
            if (closed || crawlWorker != null) return;
            Thread t = new Thread(this::runCrawlWorker, "axiom-target-crawl");
            t.setDaemon(true);
            crawlWorker = t;
            t.start();
        }
    }

    private void runCrawlWorker() {
        while (!closed) {
            CrawlJob job;
            try {
                job = crawlQueue.take();
            } catch (InterruptedException ie) {
                if (closed) return;
                continue;
            }
            if (hasOverflow) ensureTimerRunning();
            try {
                processCrawlJob(job);
            } catch (RuntimeException ignored) {
            } finally {
                inFlightJobs.decrementAndGet();
            }
        }
    }

    private void processCrawlJob(CrawlJob job) {
        if (closed || job.generation != crawlGeneration.get()
                || job.projectEpoch != currentProjectEpoch()
                || !PassiveCrawl.enabled()
                || job.entry.offSiteMap()
                || isDeletedFromSiteMap(job.service, job.entry.requestPath(), job.entry.requestQuery())) {
            return;
        }
        HttpMessage resp = job.entry.response();
        if (resp == null) return;
        byte[] raw = resp.raw();
        int bodyOff = resp.bodyOffset();
        int bodyLen = raw.length - bodyOff;
        int maxBytes = job.isScript ? LinkFinder.MAX_JS_CHARS : LinkFinder.MAX_CHARS;
        if (bodyLen <= 0 || bodyLen > maxBytes) return;
        if (closed || job.generation != crawlGeneration.get()
                || job.projectEpoch != currentProjectEpoch()) {
            return;
        }
        String ce = resp.header("Content-Encoding");
        byte[] bodyBytes = null;
        if (ce != null && !ce.isBlank() && !"identity".equalsIgnoreCase(ce.trim())) {
            int decodeLimit = job.isScript ? LinkFinder.MAX_JS_DECODE_BYTES : LinkFinder.MAX_CHARS;
            try {
                byte[] encoded = new byte[bodyLen];
                System.arraycopy(raw, bodyOff, encoded, 0, bodyLen);
                bodyBytes = opensuite.core.HttpClient.decodeBody(ce, encoded, decodeLimit);
                if (bodyBytes == null) return;
            } catch (java.io.IOException | RuntimeException e) {
                return;
            }
        }
        String bodyText = bodyBytes != null
                ? new String(bodyBytes, 0, Math.min(bodyBytes.length, maxBytes), StandardCharsets.ISO_8859_1)
                : new String(raw, bodyOff, Math.min(bodyLen, maxBytes), StandardCharsets.ISO_8859_1);
        List<String> links = job.isScript
                ? LinkFinder.jsEndpoints(job.baseUrl, bodyText)
                : LinkFinder.links(job.baseUrl, bodyText);
        if (links.isEmpty()) return;
        if (closed || job.generation != crawlGeneration.get()
                || job.projectEpoch != currentProjectEpoch()) {
            return;
        }
        List<ResolvedLink> resolved = new ArrayList<>(links.size());
        for (String link : links) {
            String path = LinkFinder.pathOn(job.origin, link);
            if (path != null) {
                resolved.add(new ResolvedLink(link, job.service, path, job.hostHeader, true));
                continue;
            }
            HttpService other = HttpService.parse(link);
            if (other == null) continue;
            String otherPath = LinkFinder.pathOn(other.url(), link);
            if (otherPath == null) otherPath = "/";
            int hash = otherPath.indexOf('#');
            if (hash >= 0) otherPath = otherPath.substring(0, hash);
            if (otherPath.isEmpty()) otherPath = "/";
            String otherHostHeader = other.host() + (other.defaultPort() ? "" : ":" + other.port());
            resolved.add(new ResolvedLink(link, other, otherPath, otherHostHeader, false));
        }
        if (resolved.isEmpty()) return;
        if (closed || job.generation != crawlGeneration.get()
                || job.projectEpoch != currentProjectEpoch()) {
            return;
        }
        int prevBatches = completedBatchCount.getAndUpdate(v -> v < MAX_COMPLETED_BATCHES ? v + 1 : v);
        if (prevBatches >= MAX_COMPLETED_BATCHES) {
            recordCrawlDrop("completed batches");
            return;
        }
        completedBatches.add(new CrawlBatch(job.generation, job.projectEpoch, job.baseUrl, job.report, List.copyOf(resolved)));
        ensureTimerRunning();
    }

    private void feedCrawlOverflow() {
        long curGen = crawlGeneration.get();
        long curEpoch = currentProjectEpoch();
        while (!crawlOverflow.isEmpty()) {
            CrawlJob next = crawlOverflow.peekFirst();
            if (next.generation != curGen || next.projectEpoch != curEpoch) {
                crawlOverflow.pollFirst();
                continue;
            }
            if (!crawlQueue.offer(next)) break;
            crawlOverflow.pollFirst();
            inFlightJobs.incrementAndGet();
            ensureCrawlWorker();
        }
        hasOverflow = !crawlOverflow.isEmpty();
    }

    private void drainEdtTick() {
        if (closed) {
            syncTimer.stop();
            return;
        }
        long startNs = System.nanoTime();
        int ops = 0;
        long curGen = crawlGeneration.get();
        long curEpoch = currentProjectEpoch();

        feedCrawlOverflow();

        List<LogEntry> addedReal = new ArrayList<>();
        List<LogEntry> addedLinked = new ArrayList<>();

        while (ops < EDT_MAX_ITEMS_PER_TICK && (ops == 0 || System.nanoTime() - startNs < EDT_BUDGET_NANOS)) {
            PendingEntry pe = pendingEntries.poll();
            if (pe == null) break;
            pendingCount.updateAndGet(v -> Math.max(0, v - 1));
            if (pe.generation != curGen || pe.projectEpoch != curEpoch) continue;
            if (pe.entry.offSiteMap()) {
                ops++;
                continue;
            }
            if (!"link".equals(pe.entry.tool()) && (ctx == null || !ctx.restoring())) {
                unmarkDeletedForLiveEntry(pe.entry);
            }
            if (isDeletedFromSiteMap(pe.entry.service(), pe.entry.requestPath(), pe.entry.requestQuery())) {
                ops++;
                continue;
            }
            siteMap.add(pe.entry);
            addedReal.add(pe.entry);
            schedulePassiveCrawl(pe.entry, true, curGen, curEpoch);
            ops++;
        }

        while (ops < EDT_MAX_ITEMS_PER_TICK && (ops == 0 || System.nanoTime() - startNs < EDT_BUDGET_NANOS)) {
            CrawlBatch batch = completedBatches.peek();
            if (batch == null) break;
            if (closed || batch.generation != curGen || batch.projectEpoch != curEpoch || !PassiveCrawl.enabled()) {
                completedBatches.poll();
                completedBatchCount.updateAndGet(v -> Math.max(0, v - 1));
                continue;
            }
            while (batch.cursor < batch.links.size()
                    && ops < EDT_MAX_ITEMS_PER_TICK
                    && (ops == 0 || System.nanoTime() - startNs < EDT_BUDGET_NANOS)) {
                ResolvedLink rl = batch.links.get(batch.cursor++);
                String lp = rl.path;
                String lq = "";
                int qAt = lp.indexOf('?');
                if (qAt >= 0) {
                    lq = lp.substring(qAt + 1);
                    lp = lp.substring(0, qAt);
                }
                if (isDeletedFromSiteMap(rl.service, lp, lq) || isSuppressedOutOfScopeLink(rl.service, lp)) {
                    ops++;
                    continue;
                }
                LogEntry item = new LogEntry("link", rl.service, new HttpMessage(
                        ("GET " + rl.path + " HTTP/1.1\r\nHost: " + rl.hostHeader + "\r\n\r\n")
                                .getBytes(StandardCharsets.ISO_8859_1)));
                if (siteMap.addLinked(item)) {
                    addedLinked.add(item);
                    if (rl.sameOrigin && batch.report) {
                        PassiveCrawl.linkAdded(rl.link, batch.fromUrl, rl.service.host(), rl.path);
                    }
                }
                ops++;
            }
            if (batch.cursor >= batch.links.size()) {
                completedBatches.poll();
                completedBatchCount.updateAndGet(v -> Math.max(0, v - 1));
            }
        }

        feedCrawlOverflow();

        if (!addedReal.isEmpty() || !addedLinked.isEmpty()) {
            fireSiteMapIncremental(addedReal, addedLinked);
        }

        boolean canStop = pendingEntries.isEmpty()
                && completedBatches.isEmpty()
                && (crawlOverflow.isEmpty() || crawlQueue.remainingCapacity() == 0);
        if (canStop) {
            syncTimer.stop();
        }
    }

    private void reloadSiteMap(List<LogEntry> all) {
        long gen = invalidatePendingCrawl();
        long epoch = currentProjectEpoch();
        siteMap.clear();
        recordCache.clear();
        synchronized (offSiteMapDeletedKeys) {
            offSiteMapDeletedKeys.clear();
            if (all != null) {
                java.util.Set<String> liveOrigins = new java.util.HashSet<>();
                java.util.Set<String> offOrigins = new java.util.HashSet<>();
                java.util.Set<String> liveEndpoints = new java.util.HashSet<>();
                java.util.Set<String> offEndpoints = new java.util.HashSet<>();
                for (LogEntry e : all) {
                    if (e == null || e.service() == null || !e.hasRequest()) continue;
                    String origin = canonicalOrigin(e.service());
                    String ep = origin + normalizePath(e.requestPath())
                            + (e.requestQuery() == null || e.requestQuery().isEmpty() ? "" : "?" + e.requestQuery());
                    if (e.offSiteMap() || isExplicitlyDeleted(e.service(), e.requestPath(), e.requestQuery())) {
                        offOrigins.add(origin);
                        offEndpoints.add(ep);
                    } else {
                        liveOrigins.add(origin);
                        liveEndpoints.add(ep);
                    }
                }
                for (String origin : offOrigins) {
                    if (!liveOrigins.contains(origin)) offSiteMapDeletedKeys.add(origin);
                }
                for (String ep : offEndpoints) {
                    if (!liveEndpoints.contains(ep)) {
                        int schemeIdx = ep.indexOf("://");
                        int slashIdx = schemeIdx >= 0 ? ep.indexOf('/', schemeIdx + 3) : -1;
                        String epOrigin = slashIdx >= 0 ? ep.substring(0, slashIdx) : ep;
                        if (!offSiteMapDeletedKeys.contains(epOrigin)) {
                            offSiteMapDeletedKeys.add(ep);
                        }
                    }
                }
            }
        }
        if (all != null) {
            for (LogEntry e : all) {
                if (e != null && !e.offSiteMap() && !isDeletedFromSiteMap(e.service(), e.requestPath(), e.requestQuery())) {
                    siteMap.add(e);
                }
            }
            for (LogEntry e : all) schedulePassiveCrawl(e, false, gen, epoch);
        }
        fireSiteMapChanged();
        fireIssuesChanged();
    }

    private void schedulePassiveCrawl(LogEntry e, boolean report, long gen, long epoch) {
        if (closed || !PassiveCrawl.enabled() || e == null || e.offSiteMap() || e.service() == null) return;
        if (isDeletedFromSiteMap(e.service(), e.requestPath(), e.requestQuery())) return;
        try {
            if (!e.hasResponse()) return;
            boolean shouldReport = report && !secondary;
            if (shouldReport) PassiveCrawl.responseProcessed(e);
            String mime = e.mimeType();
            String mimeLower = mime == null ? "" : mime.toLowerCase(Locale.ROOT);
            boolean isHtml = mimeLower.contains("html");
            boolean isJs = !isHtml && isJavaScriptResponse(mimeLower, e.requestPath());
            if (!isHtml && !isJs) return;
            int bodyBytes = e.responseBodyBytes();
            int maxBytes = isJs ? LinkFinder.MAX_JS_CHARS : LinkFinder.MAX_CHARS;
            if (bodyBytes <= 0 || bodyBytes > maxBytes) return;
            HttpService svc = e.service();
            String origin = svc.url();
            String hostHeader = svc.host() + (svc.defaultPort() ? "" : ":" + svc.port());
            CrawlJob job = new CrawlJob(gen, epoch, e, svc, e.url(), origin, hostHeader, shouldReport, isJs);
            if (crawlQueue.offer(job)) {
                inFlightJobs.incrementAndGet();
                ensureCrawlWorker();
            } else if (crawlOverflow.size() < MAX_CRAWL_OVERFLOW) {
                crawlOverflow.addLast(job);
                hasOverflow = true;
                ensureTimerRunning();
            } else {
                recordCrawlDrop("crawl overflow");
            }
        } catch (RuntimeException ignored) {}
    }

    private static boolean isJavaScriptResponse(String mimeLower, String path) {
        if (mimeLower.contains("javascript") || mimeLower.contains("ecmascript")) return true;
        if (mimeLower.contains("script") && !mimeLower.contains("html")) return true;
        if (mimeLower.isEmpty() || mimeLower.contains("text/plain")) {
            if (path != null) {
                String p = path.toLowerCase(Locale.ROOT);
                return p.endsWith(".js") || p.endsWith(".mjs");
            }
        }
        return false;
    }

    SiteMap siteMap() { return siteMap; }

    boolean isCrawlIdle() {
        return pendingEntries.isEmpty()
                && crawlOverflow.isEmpty()
                && crawlQueue.isEmpty()
                && inFlightJobs.get() == 0
                && completedBatches.isEmpty();
    }

    @Override public Tab[] tabs() {
        return new Tab[] {
                new Tab("Site map", buildSiteMap()),
                new Tab("Scope", buildScope()),
                new Tab("Issues", new IssueDefinitionsPanel(ctx::issues, () -> {
                    var engine = ctx.passiveEngine();
                    return engine == null ? List.of() : engine.registry().rules();
                })),
        };
    }

    private JComponent buildSiteMap() {
        MessageEditor reqView = new MessageEditor(ctx, MessageEditor.REQUEST, false);
        MessageEditor respView = new MessageEditor(ctx, MessageEditor.RESPONSE, false);
        MessagePair pair = new MessagePair(reqView, respView);
        this.siteMapView = new TargetSiteMapView(new DesktopTargetHost(), pair);
        this.siteMapView.filterSpec().copyFrom(FilterDialog.toSpec(itemsFilter));
        this.siteMapView.applyItemsFilter();
        return this.siteMapView;
    }

    private JComponent buildScope() {
        JButton gear = Glyphs.button(Glyphs.gear(21, Theme.TEXT), "Scope settings", null);
        gear.setBorder(null);
        Theme.bind(gear, () -> gear.setIcon(Glyphs.gear(21, Theme.TEXT)));
        gear.addActionListener(e -> scopeGearMenu(gear).show(gear, 0, gear.getHeight()));
        JPanel section = Sections.section("Target scope",
                "The hosts and URLs that make up the target of your present work. "
                        + "Tools throughout the suite act on what is set here.",
                gear, null, new ScopeEditor(ctx, ctx.scope()));
        section.setBorder(Ui.pad(28, 20, 20, 20));
        return Sections.page(section);
    }

    /** Gear menu for Target -> Scope: Restore defaults, Load settings, Save settings. */
    public JPopupMenu scopeGearMenu(Component owner) {
        JPopupMenu m = new JPopupMenu();
        JMenuItem clear = new JMenuItem("Restore defaults");
        clear.setFont(Ui.PLAIN);
        clear.addActionListener(a -> restoreScopeDefaults());
        m.add(clear);

        JMenuItem load = new JMenuItem("Load settings");
        load.setFont(Ui.PLAIN);
        load.addActionListener(a -> {
            JFileChooser fc = new opensuite.ui.FileChooser();
            fc.setDialogTitle("Load scope settings");
            fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("JSON files (*.json)", "json"));
            if (fc.showOpenDialog(owner) != JFileChooser.APPROVE_OPTION) return;
            try {
                loadScopeFromFile(fc.getSelectedFile().toPath());
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(owner,
                        "Could not load scope settings:\n" + ex.getMessage(),
                        "Load settings", JOptionPane.ERROR_MESSAGE);
            }
        });
        m.add(load);

        JMenuItem save = new JMenuItem("Save settings");
        save.setFont(Ui.PLAIN);
        save.addActionListener(a -> {
            JFileChooser fc = new opensuite.ui.FileChooser();
            fc.setDialogTitle("Save scope settings");
            fc.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("JSON files (*.json)", "json"));
            fc.setSelectedFile(new java.io.File("target-scope.json"));
            if (fc.showSaveDialog(owner) != JFileChooser.APPROVE_OPTION) return;
            java.io.File chosen = fc.getSelectedFile();
            if (!chosen.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".json")) {
                chosen = new java.io.File(chosen.getParentFile(), chosen.getName() + ".json");
            }
            try {
                saveScopeToFile(chosen.toPath());
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(owner,
                        "Could not save scope settings:\n" + ex.getMessage(),
                        "Save settings", JOptionPane.ERROR_MESSAGE);
            }
        });
        m.add(save);
        return m;
    }

    /** Clear include/exclude scope rules and reset advanced scope mode to default. */
    public void restoreScopeDefaults() {
        ctx.scope().include().clear();
        ctx.scope().exclude().clear();
        ctx.settings().setBool(ProjectOptions.SCOPE_ADVANCED, false);
        ctx.scopeChanged();
    }

    /** Export current target scope and advanced_mode flag to a JSON file. */
    public void saveScopeToFile(java.nio.file.Path path) throws java.io.IOException {
        ScopeJson.saveToFile(ctx.scope(), ctx.settings().getBool(ProjectOptions.SCOPE_ADVANCED, false), path);
    }

    /** Validate and import target scope settings from a JSON file without partial mutation on error. */
    public void loadScopeFromFile(java.nio.file.Path path) throws java.io.IOException {
        ScopeJson.LoadedScope loaded = ScopeJson.loadFromFile(path);
        ctx.scope().replaceFrom(loaded.scope());
        ctx.settings().setBool(ProjectOptions.SCOPE_ADVANCED, loaded.advancedMode());
        ctx.scopeChanged();
    }

    @Override public java.io.Serializable saveState() {
        itemsFilter.pinScript(ctx.settings());
        HistoryFilter filterCopy = itemsFilter.copy();
        ArrayList<String> deletedCopy;
        synchronized (deletedSiteMapKeys) {
            if (deletedSiteMapKeys.isEmpty()) return filterCopy;
            deletedCopy = new ArrayList<>(deletedSiteMapKeys);
        }
        java.util.LinkedHashMap<String, java.io.Serializable> state = new java.util.LinkedHashMap<>();
        state.put("filter", filterCopy);
        state.put("deletedKeys", deletedCopy);
        return state;
    }

    @Override public void restoreState(java.io.Serializable state) {
        deletedSiteMapKeys.clear();
        HistoryFilter f = null;
        if (state instanceof HistoryFilter hf) {
            f = hf;
        } else if (state instanceof Map<?, ?> m) {
            Object fo = m.get("filter");
            if (fo instanceof HistoryFilter hf) f = hf;
            Object ko = m.get("deletedKeys");
            if (ko instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof String k && !k.isBlank()) {
                        String ck = canonicalKey(k);
                        if (!ck.isBlank()) deletedSiteMapKeys.add(ck);
                    }
                }
            }
        }
        if (f == null) return;
        f.scope = ctx.scope();
        if (!itemsFilter.copyFromProject(f, ctx.settings()))
            ctx.alert("target", "This project's site map filter is a script, which was not run because the project was not saved here. To run it, open the filter settings and click Apply.");
        SwingUtilities.invokeLater(() -> {
            if (siteMapView != null) {
                siteMapView.filterSpec().copyFrom(FilterDialog.toSpec(itemsFilter));
                siteMapView.applyItemsFilter();
            }
        });
    }

    @Override public void resetState() {
        deletedSiteMapKeys.clear();
        offSiteMapDeletedKeys.clear();
        itemsFilter.copyFrom(HistoryFilter.siteMapDefaults());
        itemsFilter.scope = ctx == null ? null : ctx.scope();
        if (siteMapView != null) {
            siteMapView.filterSpec().copyFrom(FilterDialog.toSpec(itemsFilter));
            siteMapView.applyItemsFilter();
        }
    }

    private LogEntryRecord recordFor(LogEntry e) {
        boolean linked = siteMap.isLinked(e);
        LogEntryRecord cached = recordCache.get(e);
        if (cached != null && cached.linkedOnly() == linked) {
            return cached;
        }
        LogEntryRecord fresh = new LogEntryRecord(e, linked);
        recordCache.put(e, fresh);
        return fresh;
    }

    private void fireSiteMapChanged() {
        for (Runnable r : siteMapListeners) r.run();
    }

    private void fireSiteMapIncremental(List<LogEntry> addedReal, List<LogEntry> addedLinked) {
        if (siteMapAddListeners.isEmpty()) {
            fireSiteMapChanged();
            return;
        }
        List<HttpRecord> delta = new ArrayList<>(addedReal.size() + addedLinked.size());
        for (LogEntry e : addedReal) delta.add(recordFor(e));
        for (LogEntry e : addedLinked) delta.add(recordFor(e));
        if (delta.isEmpty()) return;
        for (Consumer<List<HttpRecord>> l : siteMapAddListeners) l.accept(delta);
    }

    private void fireIssuesChanged() {
        for (Runnable r : issueListeners) r.run();
    }

    private static String normalizePath(String path) {
        if (path == null || path.isEmpty()) return "/";
        return path.startsWith("/") ? path : "/" + path;
    }

    private static String canonicalOrigin(HttpService svc) {
        if (svc == null) return "";
        return svc.protocol().toLowerCase(Locale.ROOT) + "://"
                + svc.host().toLowerCase(Locale.ROOT)
                + (svc.defaultPort() ? "" : ":" + svc.port());
    }

    private static String canonicalKey(String key) {
        if (key == null) return "";
        String k = key.trim();
        int schemeIdx = k.indexOf("://");
        if (schemeIdx < 0) return k;
        String scheme = k.substring(0, schemeIdx).toLowerCase(Locale.ROOT);
        int authStart = schemeIdx + 3;
        int pathStart = k.indexOf('/', authStart);
        String authority = pathStart < 0 ? k.substring(authStart) : k.substring(authStart, pathStart);
        String rest = pathStart < 0 ? "" : k.substring(pathStart);
        int colon = authority.lastIndexOf(':');
        if (colon > 0 && colon > authority.lastIndexOf(']')) {
            String portStr = authority.substring(colon + 1);
            if (("http".equals(scheme) && "80".equals(portStr))
                    || ("https".equals(scheme) && "443".equals(portStr))) {
                authority = authority.substring(0, colon);
            }
        }
        String normOrigin = scheme + "://" + authority.toLowerCase(Locale.ROOT);
        return normOrigin + rest;
    }

    private static boolean matchesSiteMapKey(HttpService svc, String path, String query, String key) {
        if (svc == null || key == null || key.isBlank()) return false;
        String origin = canonicalOrigin(svc);
        String normKey = canonicalKey(key);
        if (normKey.equals(origin)) return true;
        if (!normKey.startsWith(origin + "/")) return false;
        String rest = normKey.substring(origin.length());
        int qIdx = rest.indexOf('?');
        if (qIdx >= 0) {
            String targetPath = normalizePath(rest.substring(0, qIdx));
            String targetQuery = rest.substring(qIdx + 1);
            return normalizePath(path).equals(targetPath)
                    && (query == null ? "" : query).equals(targetQuery);
        }
        String ep = normalizePath(path);
        if ("/".equals(rest)) return "/".equals(ep);
        return ep.equals(rest) || ep.startsWith(rest + "/");
    }

    private boolean isExplicitlyDeleted(HttpService svc, String path, String query) {
        if (svc == null) return false;
        synchronized (deletedSiteMapKeys) {
            if (deletedSiteMapKeys.isEmpty()) return false;
            for (String k : deletedSiteMapKeys) {
                if (matchesSiteMapKey(svc, path, query, k)) return true;
            }
        }
        return false;
    }

    private boolean isDeletedFromSiteMap(HttpService svc, String path, String query) {
        if (isExplicitlyDeleted(svc, path, query)) return true;
        if (svc == null) return false;
        synchronized (offSiteMapDeletedKeys) {
            if (offSiteMapDeletedKeys.isEmpty()) return false;
            for (String k : offSiteMapDeletedKeys) {
                if (matchesSiteMapKey(svc, path, query, k)) return true;
            }
        }
        return false;
    }

    private boolean isSuppressedOutOfScopeLink(HttpService svc, String path) {
        if (ctx == null || svc == null) return false;
        if (ctx.scope().isEmpty() || ProjectOptions.logOutOfScope(ctx.settings())) return false;
        try {
            return !ctx.evaluateScope(Scope.Operation.PASSIVE_COLLECTION, svc, normalizePath(path)).allowed();
        } catch (RuntimeException e) {
            return true;
        }
    }

    private void unmarkDeletedForLiveEntry(LogEntry e) {
        if (e == null || e.service() == null) return;
        HttpService svc = e.service();
        String path = e.requestPath();
        String query = e.requestQuery();
        synchronized (deletedSiteMapKeys) {
            if (!deletedSiteMapKeys.isEmpty()) {
                deletedSiteMapKeys.removeIf(k -> matchesSiteMapKey(svc, path, query, k));
            }
        }
        synchronized (offSiteMapDeletedKeys) {
            if (!offSiteMapDeletedKeys.isEmpty()) {
                offSiteMapDeletedKeys.removeIf(k -> matchesSiteMapKey(svc, path, query, k));
            }
        }
    }

    private static boolean removeByKey(SiteMap map, SiteMap.Node cur, String targetKey) {
        String normTarget = canonicalKey(targetKey);
        boolean removed = false;
        for (SiteMap.Node child : new ArrayList<>(cur.children.values())) {
            String suffix = child.isHost ? ""
                    : (child.path + (child.label != null && child.label.startsWith("?") ? child.label : ""));
            String key = child.service == null ? "" : canonicalKey(child.service.url() + suffix);
            if (normTarget.equals(key)) {
                removed |= map.remove(child);
            } else {
                removed |= removeByKey(map, child, normTarget);
            }
        }
        return removed;
    }

    private final class DesktopTargetHost implements TargetHost {
        @Override public opensuite.ui.api.SettingsHost settingsHost() { return ctx; }
        @Override public opensuite.ui.api.EditorHost editorHost() { return opensuite.ui.MessageEditor.desktopHost(ctx); }

        @Override public List<HttpRecord> siteMapRecords() {
            List<HttpRecord> out = new ArrayList<>();
            for (SiteMap.Node hostNode : siteMap.root().children.values()) {
                for (LogEntry e : hostNode.entries()) {
                    out.add(recordFor(e));
                }
            }
            return out;
        }

        @Override public void onSiteMapChanged(Runnable l) { if (l != null) siteMapListeners.add(l); }

        @Override public void onSiteMapRecordsAdded(Consumer<List<HttpRecord>> l) {
            if (l != null) siteMapAddListeners.add(l);
        }

        @Override public boolean hasScope() { return ctx != null && !ctx.scope().isEmpty(); }

        @Override public boolean isInScope(String origin, String path) {
            if (ctx == null || origin == null || origin.isEmpty()) return false;
            HttpService svc = HttpService.parse(origin);
            return svc != null && ctx.scope().isInScope(svc, path == null || path.isEmpty() ? "/" : path);
        }

        @Override public void onScopeChanged(Runnable l) { if (l != null) scopeListeners.add(l); }

        @Override public boolean showOutOfScopeBanner() {
            return ctx != null && !ctx.scope().isEmpty() && !ProjectOptions.logOutOfScope(ctx.settings());
        }

        @Override public void reenableOutOfScopeLogging() {
            ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, true);
        }

        @Override public boolean canMutateScope() { return true; }

        @Override public void includeInScope(String origin, String path, boolean isHost) {
            HttpService svc = HttpService.parse(origin);
            if (svc != null) { ctx.scope().includeUrl(svc, path, isHost); ctx.scopeChanged(); }
        }

        @Override public void removeFromScope(String origin, String path, boolean isHost) {
            HttpService svc = HttpService.parse(origin);
            if (svc != null) { ctx.scope().removeUrl(svc, path, isHost); ctx.scopeChanged(); }
        }

        @Override public boolean canDeleteNodes() { return true; }

        @Override public void deleteNodes(List<HttpRecord> entries, List<String> originPathKeys) {
            boolean changed = false;
            if (originPathKeys != null) {
                for (String k : originPathKeys) {
                    String ck = canonicalKey(k);
                    if (!ck.isBlank() && deletedSiteMapKeys.add(ck)) {
                        changed = true;
                    }
                }
            }
            for (HttpRecord r : entries) {
                if (r instanceof LogEntryRecord lr) {
                    LogEntry e = lr.entry();
                    recordCache.remove(e);
                    if (!e.offSiteMap()) {
                        e.setOffSiteMap(true);
                        if (!"link".equals(e.tool())) ctx.store().updated(e);
                        changed = true;
                    }
                }
            }
            if (originPathKeys != null && !originPathKeys.isEmpty()) {
                for (LogEntry e : ctx.store().all()) {
                    if (e == null || e.offSiteMap()) continue;
                    boolean matches = false;
                    for (String k : originPathKeys) {
                        if (matchesSiteMapKey(e.service(), e.requestPath(), e.requestQuery(), k)) {
                            matches = true;
                            break;
                        }
                    }
                    if (matches) {
                        recordCache.remove(e);
                        e.setOffSiteMap(true);
                        ctx.store().updated(e);
                        changed = true;
                    }
                }
            }
            boolean any = false;
            if (originPathKeys != null) {
                for (String k : originPathKeys) any |= removeByKey(siteMap, siteMap.root(), k);
            }
            if (any || changed) {
                ctx.touch();
                invalidatePendingCrawl();
                fireSiteMapChanged();
            }
        }

        @Override public boolean canScan() { return ctx.canScan(); }

        @Override public void openScan(String url) { ctx.openScan(url); }

        @Override public void scanRecords(List<HttpRecord> requested, boolean active) {
            for (HttpRecord e : requested) {
                if (e.hasRequest()) ctx.sendTo("scanner", e.service(), e.request().copy(), null, active ? null : "passive");
            }
        }

        @Override public void sendToRepeater(HttpRecord item) {
            if (item == null || !item.hasRequest()) return;
            ctx.sendTo("repeater", item.service(), item.request().copy(),
                    item.response() == null ? null : item.response().copy(), null);
        }

        @Override public List<String> extraSendSinks() {
            List<String> out = new ArrayList<>();
            for (String tool : ctx.sinkNames()) {
                if (!Engagement.isEngagement(tool) && !"scanner".equals(tool)) out.add(tool);
            }
            return out;
        }

        @Override public void sendToSink(String sink, HttpRecord item) {
            if (item == null) return;
            ctx.sendTo(sink, item.service(),
                    item.request() == null ? null : item.request().copy(),
                    item.response() == null ? null : item.response().copy(), null);
        }

        @Override public boolean canOpenInBrowser() { return true; }

        @Override public void openResponseInBrowser(Component anchor, HttpRecord item) {
            MessageActions.openResponseInBrowser(anchor, ctx, item.service(), item.request(), item.response());
        }

        @Override public void openRequestInBrowser(Component anchor, HttpRecord item) {
            MessageActions.openRequestInBrowser(anchor, item.service(), item.request());
        }

        @Override public boolean canRecordIssues() { return true; }

        @Override public void recordIssue(Component anchor, HttpRecord item) {
            ManualIssue.record(ctx.frame(), ctx, item.service(), item.request(), item.response());
        }

        @Override public void attachIssue(Component anchor, HttpRecord item) {
            ManualIssue.attach(anchor, ctx, item.service(), item.request(), item.response(), true, null);
        }

        @Override public boolean canReportOrDeleteIssues() { return true; }

        @Override public void reportIssues(Component anchor, List<Issue> issues, String baseName) {
            opensuite.report.Export.reportDialog(ctx.frame(), issues, baseName);
        }

        @Override public void deleteIssues(List<Issue> issues) {
            ctx.removeIssuesWhere(issues::contains);
        }

        @Override public boolean canSaveItems() { return true; }

        @Override public void saveItems(Component anchor, List<HttpRecord> items) {
            List<LogEntry> list = new ArrayList<>();
            for (HttpRecord r : items) if (r instanceof LogEntryRecord lr) list.add(lr.entry());
            if (!list.isEmpty()) opensuite.report.Export.saveItemsDialog(ctx.frame(), list);
        }

        @Override public boolean canCompareSiteMaps() { return true; }

        @Override public void compareSiteMaps(Component anchor) { CompareSiteMaps.open(ctx, siteMap); }

        @Override public boolean canOpenNewSiteMapWindow() { return true; }

        @Override public void openNewSiteMapWindow(Component anchor) {
            TargetTool other = new TargetTool();
            other.secondary = true;
            other.init(ctx);
            JFrame f = new JFrame("Site map");
            f.setIconImages(AppIcon.images());
            f.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
            f.getContentPane().add(other.buildSiteMap());
            synchronized (deletedSiteMapKeys) {
                other.deletedSiteMapKeys.addAll(deletedSiteMapKeys);
            }
            synchronized (offSiteMapDeletedKeys) {
                other.offSiteMapDeletedKeys.addAll(offSiteMapDeletedKeys);
            }
            other.reloadSiteMap(ctx.store().all());
            f.addWindowListener(new java.awt.event.WindowAdapter() {
                @Override public void windowClosed(java.awt.event.WindowEvent e) { other.shutdown(); }
            });
            f.setSize(1100, 700);
            f.setLocationRelativeTo(ctx.frame());
            f.setVisible(true);
        }

        @Override public boolean canOpenDocs() { return true; }

        @Override public void openDocs(Component anchor) { AboutDialog.open(Unbuilt.DOCS_URL); }

        @Override public boolean canViewIssues() { return true; }

        @Override public List<Issue> issues() { return ctx.issues(); }

        @Override public void onIssuesChanged(Runnable l) { if (l != null) issueListeners.add(l); }

        @Override public void showIssueContextMenu(Component anchor, int x, int y, List<Issue> selected) {
            IssueMenu.show(anchor, x, y, ctx, selected);
        }

        @Override public String renderAdvisoryHtml(Issue issue) { return Advisory.render(issue); }

        @Override public void openAdvisoryUrl(String url) { AboutDialog.open(url); }

        @Override public boolean canScriptFilter() { return true; }

        @Override public boolean matchesScriptFilter(String script, HttpRecord record) {
            itemsFilter.script = script;
            return record instanceof LogEntryRecord lr && itemsFilter.test(lr.entry());
        }

        @Override public String filterScriptSignature() { return opensuite.script.ScriptKind.FILTER.signature; }

        @Override public boolean filterCompilerAvailable() { return opensuite.script.ScriptCompiler.shared().available(); }

        @Override public List<String> compileFilterScript(String script) {
            opensuite.script.Compiled<opensuite.script.FilterFn> c =
                    opensuite.script.ScriptCompiler.shared().compileFilter(script);
            if (!c.ok()) return c.errors();
            itemsFilter.script = script;
            itemsFilter.scriptFn = c.fn();
            return List.of();
        }

        @Override public Map<String, String> filterLibraryScripts() {
            return new opensuite.script.ScriptLibrary(
                    opensuite.script.ScriptKind.FILTER.dir(opensuite.script.ScriptKind.root())).scripts();
        }

        @Override public String convertFilterToScript(HistoryFilterSpec spec) {
            HistoryFilter tmp = new HistoryFilter();
            FilterDialog.fromSpec(spec, tmp);
            return tmp.toScript();
        }

        @Override public void onFilterApplied(HistoryFilterSpec spec) {
            FilterDialog.fromSpec(spec, itemsFilter);
        }

        @Override public JMenu extensionMenu(Component anchor, List<HttpRecord> items) {
            List<LogEntry> sel = new ArrayList<>();
            for (HttpRecord r : items) if (r instanceof LogEntryRecord lr) sel.add(lr.entry());
            return ExtensionMenus.menu(ctx, opensuite.core.ExtensionHooks.MenuContext.ofItems("target", sel));
        }

        @Override public JMenu engagementMenu(Component anchor, HttpRecord item, boolean includeRequestTools) {
            if (!(item instanceof LogEntryRecord lr)) return null;
            LogEntry le = lr.entry();
            if (le == null || le.request() == null) return null;
            List<String> eng = new ArrayList<>();
            for (String tool : ctx.sinkNames()) {
                if (!Engagement.isEngagement(tool)) continue;
                if (!includeRequestTools && Engagement.needsRequest(tool)) continue;
                eng.add(tool);
            }
            if (eng.isEmpty()) return null;
            JMenu sub = new JMenu("Engagement tools");
            sub.setFont(Ui.PLAIN);
            for (String tool : eng) {
                JMenuItem mi = new JMenuItem(Engagement.label(tool));
                mi.setFont(Ui.PLAIN);
                mi.addActionListener(ev -> ctx.sendTo(tool, le.service(),
                        le.request() == null ? null : le.request().copy(),
                        le.response() == null ? null : le.response().copy(), null));
                sub.add(mi);
            }
            return sub;
        }
    }

    @Override public JMenu[] menus() { return null; }
}
