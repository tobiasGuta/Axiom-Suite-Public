package opensuite.analysis;

import opensuite.analysis.api.Finding;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.core.Bytes;
import opensuite.core.Debug;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.MessageStore;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounded, in-process asynchronous passive analysis engine.
 *
 * <p>Executes registered {@link PassiveRule} implementations on every in-scope HTTP/HTTPS exchange
 * captured via {@link MessageStore} from Proxy or Repeater without blocking proxy forwarding or the
 * Swing EDT, and without requiring any external engine JAR.
 */
public final class PassiveEngine implements AutoCloseable {

    public static final int DEFAULT_QUEUE_CAPACITY = 512;
    public static final long DEFAULT_MAX_QUEUED_BYTES = 32L * 1024L * 1024L;
    public static final int MAX_SNAPSHOT_BODY_BYTES = 4 * 1024 * 1024;
    public static final int MAX_BRIDGED_ISSUE_BODY_BYTES = 64 * 1024;
    static final long MAX_EXCHANGE_NANOS = 1_500_000_000L;
    private static final int MAX_TRACKED_EXCHANGES = 10_000;

    private record WorkItem(
            long generation,
            long epoch,
            long exchangeId,
            String tool,
            LogEntry entry,
            HttpService admittedService,
            String admittedPath,
            long admittedContentVersion,
            int estimatedBytes, AnalysisStats stats) {}

    private volatile AnalysisStats stats = new AnalysisStats();
    public AnalysisStats stats() { return stats; }
    public boolean isProcessing() { return processing.get(); }

    private final SuiteContext ctx;
    private final PassiveRuleRegistry registry;
    private final BlockingQueue<WorkItem> queue;
    private final long maxQueuedBytes;
    private long queuedBytes;
    private final LinkedHashMap<Long, Long> analyzedExchangeIds = new LinkedHashMap<>();

    private final AtomicLong generation = new AtomicLong(1);
    private final AtomicBoolean enabled = new AtomicBoolean(true);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicBoolean processing = new AtomicBoolean(false);
    private final Object idleMonitor = new Object();

    private final AtomicLong enqueuedCount = new AtomicLong();
    private final AtomicLong processedCount = new AtomicLong();
    private final AtomicLong droppedCount = new AtomicLong();
    private final AtomicLong ruleErrorCount = new AtomicLong();
    private final AtomicLong emittedCount = new AtomicLong();
    private final AtomicLong deduplicatedCount = new AtomicLong();

    private final Thread workerThread;
    private final MessageStore.Listener storeListener;
    private final SuiteContext.ProjectWorker projectWorker;

    /** Create and attach an engine initialized with {@link DefaultPassiveRules#createDefaultRegistry()}. */
    public static PassiveEngine createDefault(SuiteContext ctx) {
        return new PassiveEngine(ctx, DefaultPassiveRules.createDefaultRegistry());
    }

    public PassiveEngine(SuiteContext ctx, PassiveRuleRegistry registry) {
        this(ctx, registry, DEFAULT_QUEUE_CAPACITY, DEFAULT_MAX_QUEUED_BYTES);
    }

    public PassiveEngine(SuiteContext ctx, PassiveRuleRegistry registry, int queueCapacity) {
        this(ctx, registry, queueCapacity, DEFAULT_MAX_QUEUED_BYTES);
    }

    public PassiveEngine(SuiteContext ctx, PassiveRuleRegistry registry, int queueCapacity, long maxQueuedBytes) {
        this.ctx = Objects.requireNonNull(ctx, "ctx");
        this.registry = Objects.requireNonNull(registry, "registry");
        if (queueCapacity < 1) {
            throw new IllegalArgumentException("queueCapacity must be >= 1: " + queueCapacity);
        }
        if (maxQueuedBytes < 1L) {
            throw new IllegalArgumentException("maxQueuedBytes must be >= 1: " + maxQueuedBytes);
        }
        this.queue = new ArrayBlockingQueue<>(queueCapacity);
        this.maxQueuedBytes = maxQueuedBytes;

        this.storeListener = new MessageStore.Listener() {
            @Override public void entryAdded(LogEntry e) { onEntry(e); }
            @Override public void entryUpdated(LogEntry e) { onEntry(e); }
            @Override public void reloaded(List<LogEntry> all) { resetForProject(); }
        };

        this.projectWorker = new SuiteContext.ProjectWorker() {
            @Override public String name() { return "passive-engine"; }
            @Override public void cancel() { cancelPendingWork(); }
            @Override public boolean awaitTermination(long timeoutMs) throws InterruptedException {
                return awaitIdle(timeoutMs);
            }
        };

        this.workerThread = new Thread(this::runLoop, "axiom-passive-engine");
        this.workerThread.setDaemon(true);
        this.workerThread.start();

        this.ctx.store().addListener(this.storeListener);
        this.ctx.registerWorker(this.projectWorker);
    }

    public PassiveRuleRegistry registry() {
        return registry;
    }

    public boolean enabled() {
        return enabled.get();
    }

    public void setEnabled(boolean on) {
        enabled.set(on);
    }

    public boolean isRunning() {
        return !closed.get() && workerThread.isAlive();
    }

    public long enqueuedCount() { return enqueuedCount.get(); }
    public long processedCount() { return processedCount.get(); }
    public long droppedCount() { return droppedCount.get(); }
    public long ruleErrorCount() { return ruleErrorCount.get(); }
    public long emittedCount() { return emittedCount.get(); }
    public long deduplicatedCount() { return deduplicatedCount.get(); }
    public int queuedCount() { return queue.size(); }
    public long queuedBytes() { synchronized (idleMonitor) { return queuedBytes; } }

    /**
     * Discard queued items and tracked exchange IDs when switching or closing a project.
     */
    public void resetForProject() {
        cancelPendingWork();
        if (!closed.get()) {
            ctx.registerWorker(projectWorker);
        }
    }

    private void cancelPendingWork() {
        synchronized (idleMonitor) {
            generation.incrementAndGet();
            stats = new AnalysisStats();
            queue.clear();
            queuedBytes = 0L;
            idleMonitor.notifyAll();
            analyzedExchangeIds.clear();
        }
    }

    /**
     * Wait up to {@code timeoutMs} until the queue is empty and no item is currently executing.
     */
    public boolean awaitIdle(long timeoutMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, timeoutMs));
        synchronized (idleMonitor) {
            while ((!queue.isEmpty() || processing.get()) && workerThread.isAlive()) {
                long remNs = deadline - System.nanoTime();
                if (remNs <= 0L) {
                    return false;
                }
                long waitMs = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remNs));
                idleMonitor.wait(Math.min(waitMs, 100L));
            }
            return queue.isEmpty() && !processing.get();
        }
    }

    /**
     * Shut down the background worker cleanly and unregister all context listeners.
     */
    public void shutdown() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        enabled.set(false);
        ctx.store().removeListener(storeListener);
        ctx.unregisterWorker(projectWorker);
        cancelPendingWork();
        workerThread.interrupt();
        try {
            workerThread.join(2000L);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void close() {
        shutdown();
    }

    private void onEntry(LogEntry e) {
        if (closed.get() || !enabled.get() || ctx.restoring() || ctx.isTransitionBlocked()) {
            return;
        }
        if (e == null || e.service() == null) {
            return;
        }
        String tool = e.tool();
        if (!"proxy".equalsIgnoreCase(tool)
                && !"repeater".equalsIgnoreCase(tool)
                && !"discovery".equalsIgnoreCase(tool)) {
            return;
        }
        // Fast metadata-only admission on caller thread: no disk reads, body copies, or gzip decoding.
        if (!e.hasRequest() || !e.hasResponse()) {
            return;
        }
        if (e.status() == 101) {
            return;
        }
        if (ctx.settings().getBool(PassiveProfile.SETTING_IN_SCOPE_ONLY, false) && ctx.scope().isEmpty()) {
            return;
        }
        HttpService svc = e.service();
        String rawPath = e.requestPath();
        String path = rawPath == null || rawPath.isEmpty() ? "/" : rawPath;
        if (!ctx.evaluateScope(Scope.Operation.PASSIVE_COLLECTION, svc, path).allowed()) {
            return;
        }

        long exchangeId = e.number();
        AnalysisStats session = stats;
        long gen = generation.get();
        long epoch = ctx.projectEpoch();
        long contentVersion = e.effectiveContentVersion();
        long reqEst = (long) Math.max(0, e.requestHeaderBytes())
                + Math.min(MAX_SNAPSHOT_BODY_BYTES, Math.max(0, e.requestBodyBytes()));
        long respEst = (long) Math.max(0, e.responseHeaderBytes())
                + Math.min(MAX_SNAPSHOT_BODY_BYTES, Math.max(0, e.responseBodyBytes()));
        long totalEst = Math.max(reqEst + respEst,
                Math.min(2L * MAX_SNAPSHOT_BODY_BYTES, Math.max(0L, e.bytes())));
        int estimatedBytes = (int) Math.max(256L,
                Math.min(2L * MAX_SNAPSHOT_BODY_BYTES + 65536L, totalEst + 4096L));
        WorkItem work = new WorkItem(gen, epoch, exchangeId, tool, e, svc, path, contentVersion, estimatedBytes, session);

        boolean offered;
        synchronized (idleMonitor) {
            if (session != stats || isStale(work)) return;
            Long previous = analyzedExchangeIds.putIfAbsent(exchangeId, contentVersion);
            if (previous != null) {
                if (previous != contentVersion && previous != Long.MIN_VALUE) {
                    session.changed.increment();
                    analyzedExchangeIds.put(exchangeId, Long.MIN_VALUE);
                }
                return;
            }
            while (analyzedExchangeIds.size() > MAX_TRACKED_EXCHANGES) {
                var it = analyzedExchangeIds.keySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            if (!queue.isEmpty() && queuedBytes + estimatedBytes > maxQueuedBytes) {
                offered = false;
            } else {
                offered = queue.offer(work);
                if (offered) {
                    queuedBytes += estimatedBytes;
                    enqueuedCount.incrementAndGet();
                    session.accepted.increment();
                    idleMonitor.notifyAll();
                }
            }
            if (!offered) analyzedExchangeIds.remove(exchangeId);
        }
        if (!offered) {
            session.dropped.increment();
            long drops = droppedCount.incrementAndGet();
            if (drops == 1L || drops == 10L || drops == 50L || drops == 100L || drops % 500L == 0L) {
                ctx.alert("passive", "Native passive analysis queue full; " + drops + " exchange(s) dropped");
            }
            return;
        }
    }

    private void runLoop() {
        while (!closed.get()) {
            WorkItem work = null;
            synchronized (idleMonitor) {
                while (!closed.get() && queue.isEmpty()) {
                    try {
                        idleMonitor.wait(100L);
                    } catch (InterruptedException e) {
                        if (closed.get()) break;
                    }
                }
                if (!closed.get() && !queue.isEmpty()) {
                    processing.set(true);
                    work = queue.poll();
                    if (work != null) {
                        queuedBytes = Math.max(0L, queuedBytes - work.estimatedBytes());
                    }
                }
            }
            if (work == null) {
                continue;
            }
            try {
                executeWorkItem(work);
            } catch (OutOfMemoryError oom) {
                throw oom;
            } catch (Throwable t) {
                ruleErrorCount.incrementAndGet();
                work.stats().errors.increment();
                Debug.error("passive engine work item failed on exchange #" + work.exchangeId(), t);
            } finally {
                synchronized (idleMonitor) {
                    processing.set(false);
                    idleMonitor.notifyAll();
                }
            }
        }
        synchronized (idleMonitor) {
            processing.set(false);
            idleMonitor.notifyAll();
        }
    }

    private boolean isEligible(WorkItem work, LogEntry entry, HttpService svc, String path) {
        if (!enabled.get() || isStale(work) || entry == null || svc == null) {
            return false;
        }
        if (entry.effectiveContentVersion() != work.admittedContentVersion()) {
            return false;
        }
        if (ctx.settings().getBool(PassiveProfile.SETTING_IN_SCOPE_ONLY, false) && ctx.scope().isEmpty()) {
            return false;
        }
        return ctx.evaluateScope(Scope.Operation.PASSIVE_COLLECTION, svc, path).allowed();
    }

    private void executeWorkItem(WorkItem work) {
        long deadlineNs = System.nanoTime() + MAX_EXCHANGE_NANOS;
        var session = work.stats();
        var run = new Run();
        try {
            evaluate(work, deadlineNs, run);
        } finally {
            if (run.context != null && run.context.windowLimited()) session.shortened.increment();
            if (run.completed) session.completed.increment();
            else if (run.started) session.partial.increment();
            else session.skipped.increment();
            if (!run.completed && System.nanoTime() > deadlineNs) session.timedOut.increment();
        }
    }

    private static final class Run {
        boolean started, incomplete, completed;
        PassiveContext context;
    }

    private void evaluate(WorkItem work, long deadlineNs, Run run) {
        if (!enabled.get() || isStale(work)) return;
        LogEntry entry = work.entry();
        if (entry == null || entry.service() == null) return;
        if (entry.effectiveContentVersion() != work.admittedContentVersion()) return;
        HttpMessage req = entry.request();
        // Always prefer the server's original response before proxy Match/Replace or header stripping.
        HttpMessage resp = entry.responseForScanning();
        if (req == null || resp == null || resp.statusCode() == 101) return;
        if (!enabled.get() || isStale(work) || entry.effectiveContentVersion() != work.admittedContentVersion()) return;

        HttpService svc = entry.service();
        String actualRawPath = req.path();
        String actualPath = actualRawPath == null || actualRawPath.isEmpty() ? "/" : actualRawPath;
        if (!svc.equals(work.admittedService()) || !actualPath.equals(work.admittedPath())) return;
        if (!isEligible(work, entry, svc, actualPath)) return;
        if (System.nanoTime() > deadlineNs) {
            Debug.log("passive engine exchange #" + work.exchangeId()
                    + " exceeded per-exchange time budget during preparation");
            return;
        }

        Prepared prepared = prepare(work.exchangeId(), ProvenanceSource.fromTool(work.tool()), svc, req, resp, deadlineNs);
        boolean bodyOmitted = prepared.omitted();
        PassiveContext pctx = prepared.context();
        run.context = pctx;
        if (prepared.undecoded()) work.stats().undecoded.increment();
        if (bodyOmitted) work.stats().omitted.increment();

        List<PassiveRule> rules = registry.enabledRules();
        if (rules.isEmpty()) work.stats().noRules.increment();
        HttpMessage issueReq = null;
        HttpMessage issueResp = null;
        for (PassiveRule rule : rules) {
            if (!isEligible(work, entry, svc, actualPath)) return;
            if (System.nanoTime() > deadlineNs) {
                Debug.log("passive engine exchange #" + pctx.exchangeId()
                        + " exceeded per-exchange time budget; skipping remaining rules");
                run.incomplete = true;
                break;
            }
            var counts = work.stats().rule(rule.id());
            if (bodyOmitted && rule.needsBody()) {
                counts.omitted.increment();
                run.incomplete = true;
                continue;
            }
            run.started = true;
            long priorStops = pctx.budgetStops();
            long allocationStart = AnalysisStats.allocated();
            long start = System.nanoTime();
            List<Finding> emitted;
            try {
                emitted = rule.analyze(pctx);
            } catch (OutOfMemoryError oom) {
                throw oom;
            } catch (Throwable t) {
                ruleErrorCount.incrementAndGet();
                run.incomplete = true;
                counts.failures.increment();
                work.stats().errors.increment();
                Debug.error("native passive rule '" + rule.id() + "' failed on exchange #"
                        + pctx.exchangeId(), t);
                continue;
            } finally {
                long end = System.nanoTime();
                long allocationEnd = AnalysisStats.allocated();
                if (allocationStart >= 0 && allocationEnd >= allocationStart) {
                    counts.allocated.add(allocationEnd - allocationStart);
                    counts.samples.increment();
                }
                counts.nanos.add(end - start);
                counts.calls.increment();
                if (pctx.budgetStops() != priorStops) {
                    counts.limited.increment();
                    run.incomplete = true;
                }
                if (end > deadlineNs) counts.late.increment();
            }
            if (!isEligible(work, entry, svc, actualPath)) return;
            if (System.nanoTime() > deadlineNs) {
                Debug.log("passive engine exchange #" + pctx.exchangeId()
                        + " exceeded per-exchange time budget during rule execution; discarding late results");
                return;
            }
            if (emitted == null || emitted.isEmpty()) continue;
            for (Finding candidate : emitted) {
                if (candidate == null) continue;
                Finding finding = candidate.forPublication(pctx, rule.kind());
                if (finding == null) continue;
                if (!isEligible(work, entry, svc, actualPath) || System.nanoTime() > deadlineNs) return;
                if (issueReq == null) {
                    issueReq = new HttpMessage(pctx.boundedRequestBytes(MAX_BRIDGED_ISSUE_BODY_BYTES)).freeze();
                    issueResp = new HttpMessage(pctx.boundedResponseBytes(MAX_BRIDGED_ISSUE_BODY_BYTES)).freeze();
                }
                CanonicalFinding cf = canonicalize(rule, finding);
                boolean originScoped = rule.dedupeScope() == PassiveRule.DedupeScope.ORIGIN;
                if (ctx.addPassiveFinding(cf.finding(), issueReq, issueResp,
                        finding.effectiveKind(rule.kind()), rule.category(), rule.testHint(),
                        cf.insertionPoint(), cf.locationDetail(), originScoped,
                        evidenceSource(entry, work.admittedContentVersion(), finding))) {
                    emittedCount.incrementAndGet();
                    counts.results.increment();
                } else {
                    deduplicatedCount.incrementAndGet();
                    counts.duplicates.increment();
                }
            }
        }
        run.completed = run.started && !run.incomplete && System.nanoTime() <= deadlineNs;
        processedCount.incrementAndGet();
    }

    private java.util.function.Supplier<HttpMessage> evidenceSource(LogEntry entry, long version, Finding finding) {
        var section = finding.evidence().section();
        boolean request = section == opensuite.analysis.api.EvidenceSection.REQUEST_BODY;
        if ((!request && section != opensuite.analysis.api.EvidenceSection.RESPONSE_BODY)
                || finding.evidence().endOffset() <= MAX_BRIDGED_ISSUE_BODY_BYTES) return null;
        var ref = new java.lang.ref.WeakReference<>(entry);
        long number = finding.evidence().exchangeId();
        return () -> {
            LogEntry source = ref.get();
            if (source == null || source != ctx.store().byNumber(number)
                    || source.effectiveContentVersion() != version) return null;
            byte[] raw = request ? boundedSnapshotBytes(source.request(), false)
                    : decodedBoundedSnapshotBytes(source.responseForScanning());
            if (source.effectiveContentVersion() != version || source != ctx.store().byNumber(number)) return null;
            return new HttpMessage(raw).freeze();
        };
    }

    private record CanonicalFinding(Finding finding, String insertionPoint, String locationDetail) {}

    /**
     * Canonicalize a finding's deduplication key purely from {@link PassiveRule#dedupeScope()} and
     * the finding's own metadata, preventing hidden discriminators from producing duplicate table rows.
     */
    static CanonicalFinding canonicalize(PassiveRule rule, Finding finding) {
        String rawKey = finding.dedupeKey();
        int firstBar = rawKey.indexOf('|');
        int secondBar = firstBar >= 0 ? rawKey.indexOf('|', firstBar + 1) : -1;
        String rawDiscriminator = (secondBar >= 0 && secondBar + 1 < rawKey.length())
                ? rawKey.substring(secondBar + 1).trim()
                : "";
        String originPrefix = finding.ruleId() + "|"
                + (finding.secure() ? "https" : "http") + "://"
                + finding.host().trim().toLowerCase(Locale.ROOT) + ":"
                + finding.port();
        boolean rawRequestedOrigin = rawKey.startsWith(originPrefix + "/|")
                || rawKey.equals(originPrefix + "/");
        String normalizedTitle = finding.title().trim().toLowerCase(Locale.ROOT);

        PassiveRule.DedupeScope scope = rule == null || rule.dedupeScope() == null
                ? PassiveRule.DedupeScope.PATH
                : rule.dedupeScope();
        String scopePath;
        String insertionPoint;
        String canonDisc;
        switch (scope) {
            case ORIGIN -> {
                scopePath = "/";
                insertionPoint = "";
                canonDisc = normalizedTitle;
            }
            case PARAMETER -> {
                scopePath = finding.path();
                insertionPoint = rawDiscriminator;
                canonDisc = rawDiscriminator.isEmpty()
                        ? normalizedTitle
                        : normalizedTitle + "|" + rawDiscriminator.toLowerCase(Locale.ROOT);
            }
            default -> {
                scopePath = rawRequestedOrigin ? "/" : finding.path();
                insertionPoint = "";
                canonDisc = normalizedTitle;
            }
        }
        String observation = rule == null ? "" : rule.observationKey(finding);
        if (!finding.kindOverride().isEmpty())
            observation = finding.kindOverride() + (observation.isEmpty() ? "" : ":" + observation);
        if (!observation.isEmpty()) canonDisc += "|obs:" + observation;
        String canonicalKey = Finding.buildDedupeKey(
                finding.ruleId(),
                finding.host(),
                finding.port(),
                finding.secure(),
                scopePath,
                canonDisc);
        return new CanonicalFinding(finding.withDedupeKey(canonicalKey), insertionPoint, observation.isEmpty() ? rawDiscriminator : "");
    }

    private boolean isStale(WorkItem work) {
        return closed.get()
                || work.generation() != generation.get()
                || work.epoch() != ctx.projectEpoch()
                || ctx.restoring()
                || ctx.isTransitionBlocked();
    }

    record Prepared(PassiveContext context, boolean omitted, boolean undecoded) {}

    static Prepared prepare(long id, ProvenanceSource source, HttpService svc, HttpMessage req, HttpMessage resp, long deadline) {
        boolean omitted = isBinaryMediaType(resp.contentType());
        byte[] request = boundedSnapshotBytes(req, false);
        byte[] response = omitted ? headersOnlySnapshotBytes(resp) : decodedBoundedSnapshotBytes(resp);
        PassiveContext context = PassiveContext.of(id, source, svc.host(), svc.port(), svc.secure(),
                true, request, response, deadline);
        String encoding = context.responseHeader("Content-Encoding");
        boolean undecoded = context.responseBodyLength() > 0 && encoding != null && !encoding.isBlank()
                && !encoding.equalsIgnoreCase("identity");
        if (req.length() > request.length || (!omitted && (undecoded || resp.header("Content-Encoding") == null)
                && resp.length() > response.length)) context.recordWindowLimit();
        return new Prepared(context, omitted, undecoded);
    }

    private static boolean isBinaryMediaType(String contentType) {
        if (contentType == null || contentType.isBlank()) return false;
        String mime = contentType.trim().toLowerCase(Locale.ROOT);
        int semi = mime.indexOf(';');
        if (semi >= 0) mime = mime.substring(0, semi).trim();
        return mime.startsWith("image/")
                || mime.startsWith("audio/")
                || mime.startsWith("video/")
                || mime.startsWith("font/")
                || mime.equals("application/octet-stream")
                || mime.equals("application/pdf")
                || mime.equals("application/zip")
                || mime.equals("application/gzip")
                || mime.equals("application/x-gzip")
                || mime.equals("application/x-tar")
                || mime.equals("application/x-7z-compressed")
                || mime.equals("application/wasm")
                || mime.equals("application/protobuf")
                || mime.equals("application/x-protobuf");
    }

    private static byte[] headersOnlySnapshotBytes(HttpMessage msg) {
        if (msg == null || msg.length() == 0) return new byte[0];
        return msg.rawSlice(Math.min(msg.length(), msg.bodyOffset()));
    }

    private static byte[] decodedBoundedSnapshotBytes(HttpMessage msg) {
        if (msg == null) return new byte[0];
        String ce = msg.header("Content-Encoding");
        if (ce != null && !ce.isBlank()) {
            int bodyLen = msg.length() - msg.bodyOffset();
            if (bodyLen > 0) {
                try {
                    byte[] plain = HttpClient.decodeBody(ce, msg.body(), MAX_SNAPSHOT_BODY_BYTES);
                    if (plain != null) {
                        HttpMessage copy = msg.copy();
                        copy.removeHeader("Content-Encoding");
                        copy.setBody(plain);
                        copy.setHeader("Content-Length", String.valueOf(plain.length));
                        return copy.raw();
                    }
                } catch (IOException | RuntimeException | LinkageError e) {
                    Debug.log("passive engine could not decode " + ce.trim() + " body: " + e);
                }
            }
        }
        return boundedSnapshotBytes(msg, false);
    }

    private static byte[] boundedSnapshotBytes(HttpMessage msg, boolean ignored) {
        if (msg == null || msg.length() == 0) return new byte[0];
        int headEnd = msg.bodyOffset();
        int maxLen = headEnd + MAX_SNAPSHOT_BODY_BYTES;
        if (maxLen < 0 || msg.length() <= maxLen) {
            return msg.raw();
        }
        return msg.rawSlice(maxLen);
    }
}
