package opensuite.intruder;

import opensuite.core.*;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs one Intruder attack on a bounded thread pool. It expands the payload
 * sets into request combinations according to the attack type, substitutes
 * them into the marked request, sends each, records the exchange into history
 * and feeds the result to the {@link ResultsWindow}.
 */
public class AttackEngine {

    /** Maximum ordinary combinations before an optional baseline and retries. */
    static final int MAX_REQUESTS = 50_000;

    private final SuiteContext ctx;
    private final HttpService svc;
    private final String markedText;
    private final AttackType type;
    private final int positions;
    private final List<List<String>> payloadsPerSet;
    private final ResponseGrep grep;
    private final int threads;
    private final boolean followRedirects;
    private final long throttleMs;
    private final HttpMode mode;
    private final ResultsWindow window;

    private final Options opts;
    private final PoolGuard.Run guard;
    private final RunMemory preparation;
    private final RunMemory results = new RunMemory(RunMemory.RESULTS);
    private volatile String memoryStop;

    private volatile ExecutorService pool;
    /** Set when a payload set takes each payload from the answer to the one before: one request at a time on one thread. */
    private volatile java.util.function.IntFunction<PayloadChain> chains;
    private volatile Thread chainThread;
    private volatile boolean stopped;
    private volatile boolean paused;
    private final long authorizedEpoch;
    private volatile SuiteContext.ProjectWorker registeredWorker;
    /** The sends in flight right now, one cancel handle each, so stop() can close every socket they are reading from. */
    private final java.util.Set<HttpClient.Cancel> inFlight = ConcurrentHashMap.newKeySet();

    /** How much of a payload is kept in a result when full payloads are not stored. */
    static final int PAYLOAD_KEPT = 100;

    /** The payload as a result keeps it: whole, or its first {@value #PAYLOAD_KEPT} characters and a mark that more followed. */
    static String storedPayload(String payload, boolean full) {
        if (full || payload == null || payload.length() <= PAYLOAD_KEPT) return payload;
        return payload.substring(0, PAYLOAD_KEPT) + "\u2026";
    }

    /** The error-handling, header and result-capture options for an attack. */
    public static class Options {
        ResourcePool resourcePool;
        long preparationRemaining = RunMemory.PREPARATION;
        public boolean updateContentLength = true;
        public boolean setConnectionHeader = true;
        public int retries = 0;
        public int retryPauseMs = 2000;
        public boolean storeRequests = true;
        public boolean storeResponses = true;
        /** Keep each result's payload whole; otherwise a long payload is kept by its start only. */
        public boolean storeFullPayloads = false;
        /** Auto-pause looks for these, as plain text or as regular expressions. */
        public java.util.List<String> pauseExpressions = java.util.List.of();
        public boolean pauseRegex, pauseCaseSensitive;
        /** Which redirections are followed: {@code never}, {@code onsite}, {@code inscope} or {@code always}. */
        public String redirects = "always";
        public boolean cookiesInRedirects;
        /** Whether HTTP/1 connections are kept for the next request; null leaves it to the project's setting. */
        public Boolean keepAlive;
        /** Write the attack beside the project file when it finishes. */
        public boolean saveToProject = false;
        public boolean baselineRequest = false;
        public boolean dosMode = false;
        public boolean autoPause = false;
        public boolean pauseOnMissing = false;   // else pause when a flag expression appears
    }

    public AttackEngine(SuiteContext ctx, HttpService svc, String markedText, AttackType type,
                        int positions, List<List<String>> payloadsPerSet, ResponseGrep grep,
                        int threads, boolean followRedirects, long throttleMs, HttpMode mode,
                        ResultsWindow window) {
        this(ctx, svc, markedText, type, positions, payloadsPerSet, grep, threads,
                followRedirects, throttleMs, mode, window, new Options());
    }

    public AttackEngine(SuiteContext ctx, HttpService svc, String markedText, AttackType type,
                        int positions, List<List<String>> payloadsPerSet, ResponseGrep grep,
                        int threads, boolean followRedirects, long throttleMs, HttpMode mode,
                        ResultsWindow window, Options opts) {
        this.ctx = ctx;
        this.svc = svc;
        this.markedText = markedText;
        this.type = type;
        this.positions = positions;
        this.payloadsPerSet = payloadsPerSet;
        this.grep = grep == null ? ResponseGrep.none() : grep;
        this.threads = Math.max(1, threads);
        this.followRedirects = followRedirects;
        this.throttleMs = Math.max(0, throttleMs);
        this.mode = mode == null ? HttpMode.HTTP_1 : mode;
        this.window = window;
        this.opts = opts == null ? new Options() : opts;
        preparation = new RunMemory(this.opts.preparationRemaining);
        ResourcePool selected = this.opts.resourcePool;
        guard = selected == null ? null : PoolGuard.forPool(selected).new Run(selected, status -> {
            if (!paused && !stopped) {
                setPaused(true);
                window.pausedBy("Pool paused after HTTP " + status + " · Review before resuming");
            }
        });
        this.authorizedEpoch = ctx == null ? 0L : ctx.projectEpoch();
    }

    private boolean isStale() {
        return ctx != null && (ctx.restoring() || ctx.isTransitionBlocked() || ctx.projectEpoch() != authorizedEpoch);
    }

    private void registerWorker() {
        if (ctx == null) return;
        SuiteContext.ProjectWorker w = new SuiteContext.ProjectWorker() {
            @Override public String name() { return "intruder-attack"; }
            @Override public void cancel() { stop(); }
            @Override public boolean awaitTermination(long timeoutMs) throws InterruptedException {
                long rem = Math.max(1L, timeoutMs);
                ExecutorService p = pool;
                if (p != null && !p.isTerminated()) {
                    if (!p.awaitTermination(rem, java.util.concurrent.TimeUnit.MILLISECONDS)) return false;
                }
                Thread t = chainThread;
                if (t != null && t.isAlive() && t != Thread.currentThread()) {
                    t.join(rem);
                    if (t.isAlive()) return false;
                }
                return true;
            }
        };
        registeredWorker = w;
        ctx.registerWorker(w);
    }

    private void unregisterWorker() {
        SuiteContext.ProjectWorker w = registeredWorker;
        registeredWorker = null;
        if (ctx != null && w != null) ctx.unregisterWorker(w);
    }

    /** Pause or resume the attack; running threads wait between requests while paused. */
    public void setPaused(boolean p) { this.paused = p; }
    public boolean isPaused() { return paused; }

    /** One request: the per-position payloads (null = keep base) and a label. */
    private record Combo(String[] values, String label) {}

    /** Run the attack as a chain: {@code chains} gives a new chain for a position (its index; -1 for all positions at once). */
    public void setChain(java.util.function.IntFunction<PayloadChain> chains) { this.chains = chains; }

    public void start() {
        if (isStale()) { finish(); return; }
        if (guard != null) guard.register();
        registerWorker();
        List<Combo> combos;
        try {
            if (chains != null) {
                preparation.charge(256L * Math.max(1, positions));
                startChain();
                return;
            }
            preparation.combinations(type, positions, payloadsPerSet, opts.baselineRequest);
            combos = buildCombos();
        } catch (RunMemory.Limit limit) {
            memoryStop = "memory limit during preparation. No requests sent";
            window.setSaveToProject(false);
            finish();
            return;
        }
        // An unmodified baseline request goes first, so results can be compared to it.
        if (opts.baselineRequest) combos.add(0, new Combo(new String[positions], ""));
        window.setTotal(combos.size());

        ThreadFactory tf = r -> {
            Thread t = new Thread(r, "intruder-attack");
            t.setDaemon(true);
            return t;
        };
        // shutdownNow discards queued work. Termination is the completion signal
        // for both a normal run and a stop with outstanding work.
        pool = new ThreadPoolExecutor(threads, threads, 0L, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(), tf) {
            @Override protected void terminated() { finish(); }
        };
        // The baseline is request 0; the payloads count from 1.
        AtomicInteger counter = new AtomicInteger(opts.baselineRequest ? -1 : 0);

        try {
            for (Combo combo : combos) {
                if (stopped || isStale()) break;
                pool.submit(() -> {
                    if (stopped || Thread.currentThread().isInterrupted()) return;
                    try {
                        runOne(counter.incrementAndGet(), combo);
                    } catch (Exception e) {
                        Debug.log("intruder request: " + e);
                        window.completed(null, 0, "Processing error", null);
                    }
                });
            }
        } catch (java.util.concurrent.RejectedExecutionException e) {
            if (!stopped) throw e;
        } finally {
            pool.shutdown();
        }
    }

    /**
     * Stop the attack and release the pool. Interrupting the workers cannot
     * unblock a socket read, so each in-flight send is cancelled as well:
     * closing its socket is what ends it now rather than at the read timeout.
     */
    public void stop() {
        stopped = true;
        for (HttpClient.Cancel cancel : inFlight) cancel.cancel();
        if (pool != null) pool.shutdownNow();
        Thread t = chainThread;
        if (t != null) t.interrupt();
    }

    /**
     * A chain attack: the baseline if asked for, then for each position in turn (Sniper) or for all of them at
     * once (Battering ram) a chain run, one request at a time. The window is told how each chain ended.
     */
    private void startChain() {
        boolean sniper = type == AttackType.SNIPER;
        int targets = sniper ? Math.max(1, positions) : 1;
        // Built here, where the panels may be read, so that the chain thread never touches them.
        List<PayloadChain> runs = new ArrayList<>();
        for (int k = 0; k < targets; k++) runs.add(chains.apply(sniper ? k : -1));
        window.setTotal((opts.baselineRequest ? 1 : 0) + targets * runs.get(0).limit(), true);
        Thread t = new Thread(() -> {
            StringBuilder ended = new StringBuilder();
            try {
                int[] number = {0};
                if (opts.baselineRequest) runOne(number[0], new Combo(new String[positions], ""));
                for (int k = 0; k < targets && !stopped; k++) {
                    int target = sniper ? k : -1;
                    ChainRun.Ran ran = ChainRun.run(runs.get(k), payload -> runOne(++number[0], chainCombo(target, payload)), () -> stopped);
                    if (ended.length() > 0) ended.append("; ");
                    if (sniper && positions > 1) ended.append("position ").append(k + 1).append(": ");
                    ended.append(endText(ran));
                }
            } catch (Exception e) {
                Debug.log("intruder chain: " + e);
            } finally {
                window.note("chain " + ended);
                finish();
            }
        }, "intruder-chain");
        t.setDaemon(true);
        chainThread = t;
        t.start();
    }

    private Combo chainCombo(int target, String payload) {
        String[] values = new String[positions];
        if (target < 0) java.util.Arrays.fill(values, payload); else values[target] = payload;
        return new Combo(values, payload);
    }

    private static String endText(ChainRun.Ran ran) {
        String requests = ran.sent() + (ran.sent() == 1 ? " request" : " requests");
        return switch (ran.end()) {
            case NOTHING_FOUND -> "ended after " + requests + ": no next payload was found, it repeated, or a rule dropped it";
            case LIMIT -> "ended at the maximum of " + requests;
            case STOPPED -> "stopped after " + requests;
            case FAILED -> "ended after " + requests + ": a request failed";
        };
    }

    private void finish() {
        if (guard != null) guard.close();
        unregisterWorker();
        if (memoryStop != null) window.note(memoryStop);
        else if (stopped || isStale()) window.note("stopped");
        window.finished();
    }

    /** Send one request and record it; the response, or null when none came (or the attack was stopped first). */
    private HttpMessage runOne(int number, Combo combo) {
        // Honour pause (and throttle) before issuing the request.
        while (paused && !stopped && !isStale() && !Thread.currentThread().isInterrupted()) {
            try { Thread.sleep(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return null; }
        }
        if (stopped || isStale()) return null;
        if (throttleMs > 0) { try { Thread.sleep(throttleMs); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return null; } }
        if (stopped || isStale()) return null;

        long chars = markedText.length();
        for (String value : combo.values()) if (value != null) chars += value.length();
        // Bound temporary copies of one message, even if a value is repeated across positions.
        if (chars > RunMemory.PREPARATION / 8) {
            memoryStop = "stopped at the request memory limit";
            stop();
            return null;
        }
        String substituted = substitute(markedText, combo.values());
        HttpMessage req = new HttpMessage(Bytes.bytes(substituted));
        boolean keep = opts.keepAlive != null ? opts.keepAlive : HttpClient.defaultKeepAlive;
        if (opts.setConnectionHeader) req.setHeader("Connection", keep ? "keep-alive" : "close");
        if (opts.updateContentLength) req.updateContentLength();

        HttpClient.Options opt = new HttpClient.Options();
        opt.updateContentLength = false;   // already applied above
        opt.unpackGzip = true;
        opt.followRedirects = followRedirects && !"never".equals(opts.redirects);
        if ("onsite".equals(opts.redirects)) {
            opt.redirectFilter = (from, to) -> from.host().equalsIgnoreCase(to.host()) && from.port() == to.port();
        } else if ("inscope".equals(opts.redirects)) {
            opt.redirectFilter = (from, to) -> ctx.scope().isInScope(to, "/");
            opt.redirectPathFilter = (to, path) -> ctx.scope().isInScope(to, path);
        }
        opt.cookiesInRedirects = opts.cookiesInRedirects;
        opt.keepAlive = keep;
        opt.session = ctx.sessions();
        opt.sessionTool = "intruder";
        opt.mode = mode;
        HttpClient.Cancel cancel = new HttpClient.Cancel();
        opt.cancel = cancel;
        inFlight.add(cancel);

        // Retry a network failure the configured number of times, pausing between tries.
        long nanos = 0;
        HttpClient.Result r;
        try {
            int attempt = 0;
            do {
                if (attempt > 0 && opts.retryPauseMs > 0) Thread.sleep(opts.retryPauseMs);
                if (guard != null && !guard.acquire(this::isPaused, () -> stopped || isStale())) return null;
                int code = 0;
                try {
                    if (stopped || isStale() || cancel.cancelled()) return null;
                    long start = System.nanoTime();
                    r = new HttpClient().send(svc, req, opt);
                    nanos += System.nanoTime() - start;
                    if (r.ok()) code = r.response.statusCode();
                } finally {
                    if (guard != null) guard.release(code);
                }
            } while (!r.ok() && !stopped && ++attempt <= opts.retries);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            inFlight.remove(cancel);
        }
        // Stopped (or cancelled or superseded by project transition) while this send was in flight:
        // it is not recorded, neither as a result nor in the history.
        if (stopped || cancel.cancelled() || isStale()) return null;

        long ms = TimeUnit.NANOSECONDS.toMillis(nanos);
        HttpMessage resp = r.ok() ? r.response : null;
        int status = resp != null ? resp.statusCode() : 0;
        int length = resp != null ? resp.length() : 0;
        String error = r.ok() ? null : (r.error == null || r.error.isBlank() ? "No response" : r.error);
        Object[] extra = grep.evaluate(resp, combo.values());

        // Denial-of-service mode sends the request but keeps no result.
        ResultsWindow.Result row = null;
        if (!opts.dosMode) {
            HttpMessage storedResp = opts.storeResponses ? resp : null;
            row = new ResultsWindow.Result(number, storedPayload(combo.label(), opts.storeFullPayloads), svc,
                    opts.storeRequests ? req : null, storedResp, status, length, ms, error, extra,
                    r.sentAt, r.firstByteMillis, r.headersMillis, r.responseProtocol);
        }
        if (opts.autoPause && !paused && grepFlagged(resp) == !opts.pauseOnMissing) {
            setPaused(true);
            window.autoPaused(number);
        }
        try {
            results.result(req.length(), length, row == null ? null : row.payload(), extra);
        } catch (RunMemory.Limit limit) {
            memoryStop = "stopped at the results memory limit. Only earlier results were kept";
            stop();
            return null;
        }
        record(row, req, resp, r.remoteIp, ms, error);
        return resp;
    }

    /** Whether any of auto-pause's own expressions appears in the response. */
    private boolean grepFlagged(HttpMessage resp) {
        if (resp == null) return false;
        if (pauseGrep == null) {
            pauseGrep = new ResponseGrep(new ResponseGrep.Match(opts.pauseExpressions, opts.pauseRegex,
                    opts.pauseCaseSensitive, false), null, null);
        }
        Object[] cols = pauseGrep.evaluate(resp, null);
        for (Object c : cols) if (c instanceof Boolean b && b) return true;
        return false;
    }

    private volatile ResponseGrep pauseGrep;

    private void record(ResultsWindow.Result row, HttpMessage req, HttpMessage resp, String remoteIp, long ms, String error) {
        window.completed(row, ms, error, () -> {
            if (stopped || isStale()) return;
            LogEntry entry = new LogEntry("intruder", svc, req);
            if (resp != null) entry.setResponse(resp);
            if (error != null) entry.setError(error);
            if (remoteIp != null) entry.setRemoteIp(remoteIp);
            entry.setDurationMillis(ms);
            ctx.store().add(entry);
            ctx.siteMapChanged(entry);
        });
    }

    // ---------------- combination expansion ----------------

    private List<Combo> buildCombos() {
        List<Combo> out = new ArrayList<>();
        if (positions <= 0 || payloadsPerSet.isEmpty()) return out;

        switch (type) {
            case SNIPER -> {
                // One list for every position, or a list for each where the payloads depend on the position.
                for (int p = 0; p < positions && out.size() < MAX_REQUESTS; p++) {
                    List<String> set = payloadsPerSet.get(payloadsPerSet.size() == positions ? p : 0);
                    for (String payload : set) {
                        if (out.size() >= MAX_REQUESTS) break;
                        String[] values = new String[positions];
                        values[p] = payload;
                        out.add(new Combo(values, payload));
                    }
                }
            }
            case BATTERING_RAM -> {
                for (String payload : payloadsPerSet.get(0)) {
                    if (out.size() >= MAX_REQUESTS) break;
                    String[] values = new String[positions];
                    for (int p = 0; p < positions; p++) values[p] = payload;
                    out.add(new Combo(values, payload));
                }
            }
            case PITCHFORK -> {
                int n = Integer.MAX_VALUE;
                for (int p = 0; p < positions; p++) n = Math.min(n, set(p).size());
                if (n == Integer.MAX_VALUE) n = 0;
                for (int i = 0; i < n && out.size() < MAX_REQUESTS; i++) {
                    String[] values = new String[positions];
                    for (int p = 0; p < positions; p++) values[p] = set(p).get(i);
                    preparation.joinedLabel(values);
                    out.add(new Combo(values, String.join(", ", values)));
                }
            }
            case CLUSTER_BOMB -> cluster(out);
        }
        return out;
    }

    private void cluster(List<Combo> out) {
        int[] idx = new int[positions];
        for (int p = 0; p < positions; p++) if (set(p).isEmpty()) return;
        while (out.size() < MAX_REQUESTS) {
            String[] values = new String[positions];
            for (int p = 0; p < positions; p++) values[p] = set(p).get(idx[p]);
            preparation.joinedLabel(values);
            out.add(new Combo(values, String.join(", ", values)));
            // increment the odometer
            int p = positions - 1;
            while (p >= 0) {
                if (++idx[p] < set(p).size()) break;
                idx[p] = 0;
                p--;
            }
            if (p < 0) break;
        }
    }

    private List<String> set(int p) {
        return p < payloadsPerSet.size() ? payloadsPerSet.get(p) : List.of();
    }

    /** Replace each {@code §…§} region with its payload, dropping all markers. */
    static String substitute(String marked, String[] values) {
        StringBuilder out = new StringBuilder(marked.length());
        int pos = 0, i = 0;
        while (i < marked.length()) {
            char c = marked.charAt(i);
            if (c == PositionsPanel.MARK) {
                int end = marked.indexOf(PositionsPanel.MARK, i + 1);
                if (end < 0) { out.append(marked, i + 1, marked.length()); break; }
                String base = marked.substring(i + 1, end);
                String v = (pos < values.length && values[pos] != null) ? values[pos] : base;
                out.append(v);
                pos++;
                i = end + 1;
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }
}
