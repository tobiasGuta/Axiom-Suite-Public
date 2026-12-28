package opensuite.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import opensuite.proxy.WebSocketConnection;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.SettingsHost;

/**
 * Shared services every tool reaches for: history, scope, alerts, settings,
 * and the routes that move a message from one tool to another.
 */
public class SuiteContext implements SettingsHost {

    @Override public CapabilitySet capabilities() { return CapabilitySet.all(); }

    public interface MessageSink {
        /** Receive a message sent from another tool. */
        void receive(HttpService service, HttpMessage request, HttpMessage response, String caption);

        /**
         * Receive a WebSocket frame sent from another tool's view, carrying the
         * connection the frame rode, so a tool that edits frames can load it.
         * The default takes the send through the connection's handshake, as any
         * other send would.
         */
        default void receiveFrame(WebSocketMessage frame, WebSocketConnection conn) {
            receive(conn == null ? null : conn.service, conn == null ? null : conn.handshakeRequest(), null, null);
        }

        /**
         * True when the tool stores one blob per send rather than a
         * request/response pair, so the sender must pick exactly one of the two
         * and leave the other null. The comparer is the only such tool: it
         * compares two items the user chose, so handing it both halves of one
         * exchange loads two items from a single click and makes a pair the user
         * never asked for.
         */
        default boolean singleItem() { return false; }
    }

    public interface AlertListener { void alertRaised(Alert a); }

    public interface ScopeListener { void scopeChanged(); }

    public interface SiteMapListener {
        void siteMapChanged(LogEntry e);
        /** A request that was seen to be wanted and was not made: listed in the map as unrequested. */
        default void siteMapSeen(LogEntry e) {}
        /** The whole history was replaced (a project was restored): rebuild once from {@code all}. */
        default void siteMapReloaded(List<LogEntry> all) {}
    }

    public interface IssueListener {
        void issueAdded(Issue i);
        /** An existing finding gained another affected location (de-dup hit). */
        default void issueUpdated(Issue i) {}
        /** All issues were replaced at once (a project was restored): refresh once. */
        default void issuesReloaded() {}
    }

    public interface PassiveFindingListener {
        void findingAdded(opensuite.analysis.api.Finding f);
        default void findingUpdated(opensuite.analysis.api.Finding f) {}
        default void findingsReloaded() {}
    }

    public interface TaskListener { void taskChanged(ScanTask t); }

    private final MessageStore store = new MessageStore();

    // Bumped on every change worth saving, so the autosave can skip a write
    // when nothing has happened since the last one.
    private final java.util.concurrent.atomic.AtomicLong changes = new java.util.concurrent.atomic.AtomicLong();
    { store.addListener(new MessageStore.Listener() {
        @Override public void entryAdded(LogEntry e)   { changes.incrementAndGet(); }
        @Override public void entryUpdated(LogEntry e) { changes.incrementAndGet(); }
    }); }

    /** A counter that moves whenever the session changes in a way a project file records. */
    public long changeStamp() { return changes.get(); }
    public void touch() { changes.incrementAndGet(); }
    private final WebSocketStore wsStore = new WebSocketStore();
    private final Scope scope = new Scope();
    private final Settings settings = new Settings();
    private final opensuite.script.ScriptEngine scripts = new opensuite.script.ScriptEngine();
    // The custom scan checks: scripts of the library that run on scan, live and history messages.
    private final opensuite.script.ScanChecks scanChecks = new opensuite.script.ScanChecks(
            scripts.compiler(), new opensuite.script.ScriptLibrary(opensuite.script.ScriptKind.SCAN_CHECK.dir(opensuite.script.ScriptKind.root())),
            new opensuite.script.EnabledScripts(settings, opensuite.script.ScriptKind.SCAN_CHECK),
            new opensuite.script.ScanChecks.Findings(this::addIssue, this::countIssuesWhere, this::removeIssuesWhere),
            m -> alert("scanner", m),
            (svc, path) -> !restoring() && scope.evaluate(Scope.Operation.AUTOMATED_SCAN, svc, path).allowed(),
            store, 2000, 1000, 1000);
    // A project that is opened replaces the history; work queued for the old one is dropped.
    { store.addListener(new MessageStore.Listener() {
        @Override public void entryAdded(LogEntry e) { }
        @Override public void entryUpdated(LogEntry e) { }
        @Override public void reloaded(List<LogEntry> all) { scanChecks.generationChanged(); }
    }); }
    // Session handling: the cookie jar, macros and rules, shared by every tool
    // that sends through the HttpClient session hook.
    private final opensuite.session.SessionManager sessions = new opensuite.session.SessionManager(this);
    // Upstream proxy chaining: installed as the HttpClient's proxy provider so
    // every tool's outbound traffic can be routed through an HTTP or SOCKS proxy.
    private final UpstreamProxyManager upstreamProxies = new UpstreamProxyManager(settings);
    { HttpClient.setProxyProvider(upstreamProxies); NetworkConfig.bind(settings); PlatformAuth.bind(settings); }

    // Settings > Project > Scope, "Drop all out-of-scope requests": no tool sends
    // a request outside the scope chosen there, the suite's or a custom one.
    public static final String DROP_OUT_OF_SCOPE = "scope.dropOutOfScope", DROP_MODE = "scope.outOfScope.mode",
            DROP_CUSTOM = "scope.outOfScope.custom";
    private final StoredScope dropScope = new StoredScope(settings, DROP_CUSTOM);
    /** The URLs whose responses never end (Settings > Network > HTTP > Streaming responses). */
    private final StoredScope streaming = new StoredScope(settings, "http.streaming.scope");

    /** The custom scope of "Drop all out-of-scope requests". */
    public Scope dropScope() { return dropScope.scope(); }
    public Scope streamingScope() { return streaming.scope(); }

    /** Keep the scopes held in the settings as they now are; called when any scope is edited. */
    public void saveDropScope() { dropScope.save(); streaming.save(); }

    /** Why a request to this place is dropped, or null when it may be sent. */
    public String dropReason(HttpService svc, HttpMessage request) {
        if (!settings.getBool(DROP_OUT_OF_SCOPE, false)) return null;
        Scope sc = "custom".equals(settings.get(DROP_MODE, "suite")) ? dropScope.scope() : scope;
        String path = "/";
        try { if (request != null && request.path() != null) path = request.path(); } catch (RuntimeException ignored) { }
        try {
            Scope.Decision d = sc.evaluate(Scope.Operation.DROP_GATE, svc, path);
            if (!d.validScope()) return "dropped: invalid scope configuration (Settings > Project > Scope)";
            return d.allowed() ? null : "dropped: out of scope (Settings > Project > Scope)";
        } catch (RuntimeException e) {
            return "dropped: out of scope (Settings > Project > Scope)";
        }
    }

    /** Explicit scope evaluation for passive collection, manual proxy, rules, export, or automated scan paths. */
    public Scope.Decision evaluateScope(Scope.Operation operation, HttpService svc, String path) {
        return scope.evaluate(operation, svc, path);
    }

    /**
     * Authorize an automated scan against {@code targetScope} bound to {@code expectedEpoch}.
     * Fails closed during project restore, epoch mismatch, invalid scope rules, or empty scope.
     */
    public Scope.Decision authorizeScan(Scope targetScope, long expectedEpoch, HttpService svc, String path) {
        if (restoring) {
            return new Scope.Decision(false, "project restore is in progress", scope.revision(), true, false);
        }
        if (transitionBlocked) {
            return new Scope.Decision(false, "project transition is blocked after worker quiescence failure", scope.revision(), true, false);
        }
        if (projectEpoch.get() != expectedEpoch) {
            return new Scope.Decision(false, "stale scan authorization after project change", scope.revision(), true, false);
        }
        if (targetScope == null) {
            return new Scope.Decision(false, "no scan scope defined", scope.revision(), true, false);
        }
        Scope.Decision d = targetScope.evaluate(Scope.Operation.AUTOMATED_SCAN, svc, path);
        if (!d.allowed()) return d;
        if (svc != null && dropReason(svc, null) != null) {
            return new Scope.Decision(false, "target is blocked by Settings > Project > Scope drop gate", d.scopeRevision(), d.emptyScope(), d.validScope());
        }
        return d;
    }

    {
        HttpClient.setGate(this::dropReason);
        NetworkConfig.setStreamTest((svc, path) -> streaming.scope().evaluate(Scope.Operation.PROXY_RULE, svc, path).allowed());
    }
    private final List<Alert> alerts = new ArrayList<>();
    private final Object findingsLock = new Object();
    private final List<Issue> issues = new ArrayList<>();
    private final java.util.concurrent.ConcurrentHashMap<String, Issue> issueByKey =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final List<opensuite.analysis.api.Finding> passiveFindings = new ArrayList<>();
    private final Map<String, opensuite.analysis.api.Finding> passiveFindingsByKey = new LinkedHashMap<>();
    private final Map<String, List<opensuite.analysis.api.Finding>> legacyFindingsIndex = new java.util.HashMap<>();
    private final Map<String, String> primaryPassiveVariant = new java.util.HashMap<>();
    private final Map<String, String> passiveKeyAliases = new java.util.HashMap<>();
    private final List<PassiveFindingListener> passiveFindingListeners = new CopyOnWriteArrayList<>();
    private volatile opensuite.analysis.PassiveEngine passiveEngine;
    private final List<ScanTask> tasks = new ArrayList<>();

    // Read from the thread that saves a project while the window thread may be
    // changing it, so access is synchronized and sinkNames() copies.
    private final Map<String, MessageSink> sinks = java.util.Collections.synchronizedMap(new LinkedHashMap<>());
    private final List<AlertListener> alertListeners = new CopyOnWriteArrayList<>();
    private final List<ScopeListener> scopeListeners = new CopyOnWriteArrayList<>();
    private final List<SiteMapListener> siteMapListeners = new CopyOnWriteArrayList<>();
    private final List<IssueListener> issueListeners = new CopyOnWriteArrayList<>();
    private final List<TaskListener> taskListeners = new CopyOnWriteArrayList<>();
    // The autosave and restore threads walk this list while a tool loaded at run
    // time may be registered or removed from another thread.
    private final List<ToolModule> tools = new CopyOnWriteArrayList<>();
    // State saved for a tool that was not registered when its project was opened
    // (an extension that loads later), by tool name, until the tool registers.
    private final java.util.concurrent.ConcurrentHashMap<String, java.io.Serializable> heldToolStates =
            new java.util.concurrent.ConcurrentHashMap<>();

    private java.awt.Frame frame;
    // The project file this session is bound to, chosen at startup. Null for a
    // temporary in-memory project; used as the default target for "save state".
    private volatile java.io.File projectFile;
    private volatile int proxyPort = -1;
    private volatile String caSpki = "";
    private volatile String browserBinary = "";

    public MessageStore store()   { return store; }
    public WebSocketStore wsStore() { return wsStore; }
    public Scope scope()          { return scope; }
    public Settings settings()    { return settings; }

    private final TrafficLog trafficLog = new TrafficLog(settings);
    { store.addListener(trafficLog); }
    private final RestApi restApi = new RestApi(this);
    /** The service of Settings > Suite > REST API. */
    public RestApi restApi() { return restApi; }

    /** The log files of Settings > Project > Logging. */
    public TrafficLog trafficLog() { return trafficLog; }
    /** Compiles and runs the script library's scripts, one run at a time. */
    public opensuite.script.ScriptEngine scripts() { return scripts; }
    public opensuite.script.ScanChecks scanChecks() { return scanChecks; }
    public opensuite.session.SessionManager sessions() { return sessions; }
    public UpstreamProxyManager upstreamProxies() { return upstreamProxies; }
    public List<ToolModule> tools(){ return tools; }

    public java.awt.Frame frame() { return frame; }
    public void setFrame(java.awt.Frame f) { this.frame = f; }

    private final java.util.concurrent.atomic.AtomicLong projectEpoch = new java.util.concurrent.atomic.AtomicLong();
    public long projectEpoch() { return projectEpoch.get(); }
    // Notify presentation owners even for a Save As, which changes identity without a restore.
    private final List<Runnable> epochListeners = new CopyOnWriteArrayList<>();
    public void addProjectEpochListener(Runnable listener) {
        epochListeners.add(java.util.Objects.requireNonNull(listener));
    }
    public long advanceProjectEpoch() {
        long next = projectEpoch.incrementAndGet();
        scanChecks.generationChanged();
        opensuite.analysis.PassiveEngine pe = passiveEngine;
        if (pe != null) pe.resetForProject();
        for (Runnable listener : epochListeners) {
            try { listener.run(); } catch (RuntimeException ignored) {}
        }
        return next;
    }

    public java.io.File projectFile() { return projectFile; }
    public void setProjectFile(java.io.File f) {
        if (!java.util.Objects.equals(this.projectFile, f)) {
            advanceProjectEpoch();
        }
        this.projectFile = f;
        Runnable r = onProjectFile;
        if (r != null) r.run();
    }
    private volatile Runnable onProjectFile;
    /** Told whenever the session is bound to another project file, or to none. */
    public void onProjectFile(Runnable r) { this.onProjectFile = r; }

    // True while a project is being opened, so a listener can tell a scope
    // that arrived from the file apart from one the user just added.
    private volatile boolean restoring;
    public boolean restoring() { return restoring; }
    public void setRestoring(boolean b) {
        if (this.restoring != b) {
            this.restoring = b;
            notifyTransitionStateChanged();
        }
    }

    /** Fail-closed latch set when worker quiescence fails during transition until recovered cleanly. */
    private volatile boolean transitionBlocked;
    public boolean isTransitionBlocked() { return transitionBlocked; }
    public void setTransitionBlocked(boolean blocked) {
        if (this.transitionBlocked != blocked) {
            this.transitionBlocked = blocked;
            notifyTransitionStateChanged();
        }
    }

    private final List<Runnable> transitionStateListeners = new CopyOnWriteArrayList<>();

    /** Register a listener notified when {@link #restoring()} or {@link #isTransitionBlocked()} changes. */
    public void addTransitionStateListener(Runnable listener) {
        if (listener != null) transitionStateListeners.add(listener);
    }

    private void notifyTransitionStateChanged() {
        for (Runnable listener : transitionStateListeners) {
            try { listener.run(); } catch (RuntimeException ignored) {}
        }
    }

    /**
     * Project-bound background worker tracked for deterministic cancellation and bounded
     * termination during project open, switch, or close transitions.
     */
    public interface ProjectWorker {
        String name();
        void cancel();
        boolean awaitTermination(long timeoutMs) throws InterruptedException;
    }

    private final java.util.Set<ProjectWorker> workers = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final List<Runnable> authorityRevokedListeners = new CopyOnWriteArrayList<>();
    private volatile long workerQuiesceTimeoutMs = 2000L;

    public long workerQuiesceTimeoutMs() { return workerQuiesceTimeoutMs; }
    public void setWorkerQuiesceTimeoutMs(long timeoutMs) { this.workerQuiesceTimeoutMs = Math.max(10L, timeoutMs); }

    public void registerWorker(ProjectWorker worker) {
        if (worker != null) workers.add(worker);
    }

    public void unregisterWorker(ProjectWorker worker) {
        if (worker != null) workers.remove(worker);
    }

    /** Convenience registration wrapping a daemon worker thread with cancellation hook. */
    public ProjectWorker registerThread(String name, Thread thread, Runnable onCancel) {
        String label = (name == null || name.isBlank()) ? "worker" : name;
        ProjectWorker w = new ProjectWorker() {
            @Override public String name() { return label; }
            @Override public void cancel() {
                if (onCancel != null) {
                    try { onCancel.run(); } catch (RuntimeException ignored) {}
                }
                if (thread != null) thread.interrupt();
            }
            @Override public boolean awaitTermination(long timeoutMs) throws InterruptedException {
                if (thread == null || !thread.isAlive() || thread == Thread.currentThread()) return true;
                thread.join(Math.max(1L, timeoutMs));
                return !thread.isAlive();
            }
        };
        registerWorker(w);
        return w;
    }

    public void addAuthorityRevokedListener(Runnable r) {
        if (r != null) authorityRevokedListeners.add(r);
    }

    public void removeAuthorityRevokedListener(Runnable r) {
        authorityRevokedListeners.remove(r);
    }

    /**
     * Revoke operational authorization for the current project generation before
     * draining background workers or mutating project state.
     */
    public long revokeProjectAuthority() {
        long next = advanceProjectEpoch();
        synchronized (tasks) {
            for (ScanTask t : tasks) {
                if (t.type() != ScanTask.Type.LIVE_PASSIVE) t.cancel();
            }
        }
        for (Runnable r : authorityRevokedListeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
        return next;
    }

    /**
     * Cancel all registered project workers and wait up to {@code timeoutMs} total for them
     * to become quiescent. Returns the names of workers that failed to terminate in budget.
     */
    public java.util.List<String> cancelAndAwaitWorkers(long timeoutMs) {
        java.util.List<ProjectWorker> snapshot = new ArrayList<>(workers);
        for (ProjectWorker w : snapshot) {
            try { w.cancel(); } catch (RuntimeException ignored) {}
        }
        java.util.List<String> nonResponsive = new ArrayList<>();
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(Math.max(1L, timeoutMs));
        for (ProjectWorker w : snapshot) {
            long remMs = Math.max(1L, java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
            boolean stopped;
            try {
                stopped = w.awaitTermination(remMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                stopped = false;
            }
            if (stopped) {
                workers.remove(w);
            } else {
                nonResponsive.add(w.name());
            }
        }
        return nonResponsive;
    }

    // ---- per-context save & backup coordination (used under StateIO SAVE_LOCK) ----

    private final java.util.concurrent.atomic.AtomicLong savedChangeStamp = new java.util.concurrent.atomic.AtomicLong(-1L);
    private long lastBackupEpoch = -1L;
    private long lastBackupStamp = -1L;

    public long savedStamp() { return savedChangeStamp.get(); }
    public void markSavedStamp(long stamp) { savedChangeStamp.set(stamp); }

    public synchronized boolean shouldSkipBackup(long epoch, long stamp) {
        if (epoch < lastBackupEpoch) return true;
        return epoch == lastBackupEpoch && stamp <= lastBackupStamp;
    }

    public synchronized void recordBackup(long epoch, long stamp) {
        if (epoch > lastBackupEpoch || (epoch == lastBackupEpoch && stamp > lastBackupStamp)) {
            lastBackupEpoch = epoch;
            lastBackupStamp = stamp;
        }
    }

    /** Reset project-generation backup cursor cleanly without dropping monotonic guard against stale backups. */
    public synchronized void resetBackupBaselineForEpoch(long epoch) {
        if (epoch > lastBackupEpoch) {
            lastBackupEpoch = epoch;
            lastBackupStamp = -1L;
        }
    }

    public int proxyPort()            { return proxyPort; }
    public void setProxyPort(int p)   { this.proxyPort = p; }
    public String caSpki()            { return caSpki; }
    public void setCaSpki(String s)   { this.caSpki = s == null ? "" : s; }
    public String browserBinary()     { return browserBinary; }
    public void setBrowserBinary(String b) { this.browserBinary = b == null ? "" : b; }

    /** Enter a tool in the suite. A tool entered twice is entered once. */
    public void registerTool(ToolModule t) {
        if (!tools.contains(t)) tools.add(t);
    }

    /** Take a tool away: one loaded at run time, when it is removed. It gets no more saved-state questions and no restore. */
    public void unregisterTool(ToolModule t) {
        while (tools.remove(t)) { }
    }

    /**
     * Keep a tool's saved state until the tool registers, for a tool that was not
     * loaded when its project was opened. Nothing is kept for a null name or state.
     */
    public void holdToolState(String toolName, java.io.Serializable state) {
        if (toolName != null && state != null) heldToolStates.put(toolName, state);
    }

    /** The state held for {@code toolName}, and forget it; null when none is held. */
    public java.io.Serializable takeHeldToolState(String toolName) {
        return toolName == null ? null : heldToolStates.remove(toolName);
    }

    /** Discard any held tool states belonging to a previous project. */
    public void clearHeldToolStates() { heldToolStates.clear(); }

    // ---- routing between tools ----

    /**
     * Register a destination for "send to <name>". One registered by an
     * extension is not kept raw: a stand-in is kept that offers each message
     * to the extension's own thread.
     */
    public void registerSink(String toolName, MessageSink sink) {
        ExtensionRunner r = ExtensionCaller.calling();
        if (r == null) {
            sinks.put(toolName, sink);
            return;
        }
        MessageSink standIn = r.sink(sink);
        r.onUnload(() -> { synchronized (sinks) { sinks.remove(toolName, standIn); } });
        sinks.put(toolName, standIn);
    }

    /** Take the destination for "send to <name>" away: it leaves the Send to menus at once, and sends to it do nothing. */
    public void unregisterSink(String toolName) { sinks.remove(toolName); }

    // ---- what extensions add to the suite's own screens and traffic (ExtensionHooks) ----

    private record OwnedMenu(String owner, ExtensionHooks.MenuItemsProvider provider) {}
    private final List<ExtensionHooks.EditorTabFactory> editorTabFactories = new CopyOnWriteArrayList<>();
    private final List<OwnedMenu> menuProviders = new CopyOnWriteArrayList<>();
    /** What was put on a list in place of what an extension registered, so it can be taken off again. */
    private final Map<Object, Object> hookStandIns = java.util.Collections.synchronizedMap(new java.util.IdentityHashMap<>());

    /**
     * Add a tab to every message editor made from now on, beside Pretty, Raw
     * and Hex. An extension's factory, and each tab it makes, are called on its
     * own thread within {@link ExtensionHooks#EDITOR_MILLIS}.
     */
    public void registerEditorTab(ExtensionHooks.EditorTabFactory factory) {
        ExtensionRunner r = ExtensionCaller.calling();
        if (r == null) { editorTabFactories.add(factory); return; }
        ExtensionHooks.EditorTabFactory waited = r.waitedOn(ExtensionHooks.EditorTabFactory.class, factory, ExtensionHooks.EDITOR_MILLIS);
        ExtensionHooks.EditorTabFactory standIn = (request, editable) -> {
            ExtensionHooks.EditorTab tab = waited.create(request, editable);
            return tab == null ? null : r.waitedOn(ExtensionHooks.EditorTab.class, tab, ExtensionHooks.EDITOR_MILLIS);
        };
        hookStandIns.put(factory, standIn);
        editorTabFactories.add(standIn);
        r.onUnload(() -> editorTabFactories.remove(standIn));
    }

    public void unregisterEditorTab(ExtensionHooks.EditorTabFactory factory) {
        Object standIn = hookStandIns.remove(factory);
        editorTabFactories.remove(standIn != null ? standIn : factory);
    }

    /** The factories of the tabs extensions add to message editors. */
    public List<ExtensionHooks.EditorTabFactory> editorTabFactories() { return List.copyOf(editorTabFactories); }

    /**
     * Add items to the right-click menus of the history, the site map and the
     * message editors, under Extensions and the extension's name. An extension's
     * provider is asked on its own thread within {@link ExtensionHooks#MENU_MILLIS},
     * and an item it gives runs on its thread when it is chosen.
     */
    public void registerMenuItems(ExtensionHooks.MenuItemsProvider provider) {
        ExtensionRunner r = ExtensionCaller.calling();
        if (r == null) { menuProviders.add(new OwnedMenu("", provider)); return; }
        ExtensionHooks.MenuItemsProvider waited = r.waitedOn(ExtensionHooks.MenuItemsProvider.class, provider, ExtensionHooks.MENU_MILLIS);
        ExtensionHooks.MenuItemsProvider offered = context -> {
            List<ExtensionHooks.MenuItem> given = waited.menuItems(context);
            List<ExtensionHooks.MenuItem> out = new ArrayList<>();
            if (given != null) for (ExtensionHooks.MenuItem i : given) {
                if (i == null || i.label() == null || i.action() == null) continue;
                Runnable act = i.action();
                out.add(new ExtensionHooks.MenuItem(i.label(), () -> r.offer(act)));
            }
            return out;
        };
        OwnedMenu owned = new OwnedMenu(r.name(), offered);
        hookStandIns.put(provider, owned);
        menuProviders.add(owned);
        r.onUnload(() -> menuProviders.remove(owned));
    }

    public void unregisterMenuItems(ExtensionHooks.MenuItemsProvider provider) {
        Object owned = hookStandIns.remove(provider);
        if (owned != null) { menuProviders.remove(owned); return; }
        menuProviders.removeIf(m -> m.provider() == provider);
    }

    /** Each extension's items for a menu opened on {@code context}, in the order they registered; none that are empty. */
    public List<ExtensionHooks.MenuGroup> menuItemsFor(ExtensionHooks.MenuContext context) {
        List<ExtensionHooks.MenuGroup> out = new ArrayList<>();
        for (OwnedMenu m : menuProviders) {
            List<ExtensionHooks.MenuItem> items;
            try { items = m.provider().menuItems(context); }
            catch (RuntimeException e) { Debug.error("menu items of " + m.owner() + " failed", e); continue; }
            if (items != null && !items.isEmpty()) out.add(new ExtensionHooks.MenuGroup(m.owner(), List.copyOf(items)));
        }
        return out;
    }

    /**
     * See and change every request the suite sends and every response it gets,
     * from any tool, the proxy included. An extension's handler is called on
     * its own thread within {@link ExtensionHooks#TRAFFIC_MILLIS}; one that is
     * late leaves the message unchanged.
     */
    public void registerTrafficHandler(ExtensionHooks.TrafficHandler handler) {
        ExtensionRunner r = ExtensionCaller.calling();
        if (r == null) { HttpClient.addTrafficHandler(handler); return; }
        ExtensionHooks.TrafficHandler standIn = r.waitedOn(ExtensionHooks.TrafficHandler.class, handler, ExtensionHooks.TRAFFIC_MILLIS);
        hookStandIns.put(handler, standIn);
        HttpClient.addTrafficHandler(standIn);
        r.onUnload(() -> HttpClient.removeTrafficHandler(standIn));
    }

    public void unregisterTrafficHandler(ExtensionHooks.TrafficHandler handler) {
        Object standIn = hookStandIns.remove(handler);
        HttpClient.removeTrafficHandler(standIn instanceof ExtensionHooks.TrafficHandler h ? h : handler);
    }

    public boolean hasSink(String toolName) { return sinks.containsKey(toolName); }

    /** See {@link MessageSink#singleItem()}. False for an unknown tool. */
    public boolean sinkTakesSingleItem(String toolName) {
        MessageSink s = sinks.get(toolName);
        return s != null && s.singleItem();
    }

    /**
     * The tools a message can be sent to from a "Send to" menu. The scanner is
     * left out: it is reached through the menus' own Scan entries.
     */
    public List<String> sinkNames() {
        List<String> out;
        synchronized (sinks) { out = new ArrayList<>(sinks.keySet()); }
        out.remove("scanner");
        return out;
    }

    public void sendTo(String toolName, HttpService svc, HttpMessage req, HttpMessage resp, String caption) {
        MessageSink s = sinks.get(toolName);
        if (s != null) s.receive(svc, req, resp, caption);
        for (java.util.function.Consumer<String> l : sendListeners) l.accept(toolName);
    }

    /**
     * Send a WebSocket frame to a tool that owns frames, such as the Repeater's
     * WebSocket tab. The send badges the tool's tab like any other send; the sink
     * decides what to do with the frame.
     */
    public void sendFrame(String toolName, WebSocketMessage frame, WebSocketConnection conn) {
        MessageSink s = sinks.get(toolName);
        if (s != null) s.receiveFrame(frame, conn);
        for (java.util.function.Consumer<String> l : sendListeners) l.accept(toolName);
    }

    private final List<java.util.function.Consumer<String>> sendListeners = new java.util.concurrent.CopyOnWriteArrayList<>();
    /** Be told the tool name whenever something is sent to a tool, so the shell can badge its tab. */
    public void addSendListener(java.util.function.Consumer<String> l) {
        sendListeners.add(ExtensionCaller.admit(sendListeners, java.util.function.Consumer.class, l));
    }
    /** Stop being told what is sent; a tool that leaves takes its listener with it. */
    public void removeSendListener(java.util.function.Consumer<String> l) { ExtensionCaller.withdraw(sendListeners, l); }

    private final List<java.util.function.BiConsumer<String, Integer>> countListeners = new java.util.concurrent.CopyOnWriteArrayList<>();
    /** Be told a tool's count of things not yet looked at, so the shell can show it on the tool's tab. */
    public void addCountListener(java.util.function.BiConsumer<String, Integer> l) { countListeners.add(l); }
    /** Say how many things in a tool have not been looked at yet. Nought takes the count off its tab. */
    public void setToolCount(String toolName, int count) {
        for (java.util.function.BiConsumer<String, Integer> l : countListeners) l.accept(toolName, Math.max(0, count));
    }

    // ---- scan launcher ----
    // Starting a scan lives in the dashboard; a right-click in the site map or
    // history starts one through here without those tools depending on each other.

    /** Starts a crawl (and, when {@code audit}, an audit) of a URL. */
    public interface ScanLauncher {
        void launch(String url, boolean audit);
        /**
         * The same with a named scan configuration and a username and password to log in with; either may be
         * null or empty. A launcher that knows neither starts the plain scan.
         */
        default void launch(String url, boolean audit, String configuration, String username, String password) { launch(url, audit); }
        /** Whether a scan configuration of this name can be run. A launcher that takes no names knows none to refuse. */
        default boolean knows(String configuration) { return true; }
    }

    private volatile ScanLauncher scanLauncher;

    public void setScanLauncher(ScanLauncher l) { this.scanLauncher = l; }

    private volatile Runnable pauseAll;
    /** The task owner (the dashboard) says how every running task is paused. */
    public void setPauseAll(Runnable r) { this.pauseAll = r; }

    /** Pause every running task; returns false when nothing owns the tasks yet. */
    public boolean pauseAllTasks() {
        Runnable r = pauseAll;
        if (r == null) return false;
        r.run();
        return true;
    }

    private volatile Runnable resumeAll;
    /** The task owner says how every paused task is set running again. */
    public void setResumeAll(Runnable r) { this.resumeAll = r; }

    /** Resume every paused task; returns false when nothing owns the tasks yet. */
    public boolean resumeAllTasks() {
        Runnable r = resumeAll;
        if (r == null) return false;
        r.run();
        return true;
    }

    private volatile java.util.function.Consumer<String> scanWindow;
    /** The scan owner says how the new scan window is opened on an address. */
    public void setScanWindow(java.util.function.Consumer<String> w) { this.scanWindow = w; }

    /** Open the new scan window with {@code url} filled in; nothing starts until the user says so. */
    public void openScan(String url) {
        java.util.function.Consumer<String> w = scanWindow;
        if (w != null) w.accept(url);
    }

    /** True once a scan engine owner (the dashboard) has registered a launcher and the project is operational. */
    public boolean canScan() { return scanLauncher != null && !restoring && !transitionBlocked; }

    /** Start a scan of {@code url}; crawl and audit when {@code audit}, crawl only otherwise. */
    public void launchScan(String url, boolean audit) {
        if (restoring || transitionBlocked) return;
        ScanLauncher l = scanLauncher;
        if (l != null && url != null && !url.isBlank()) l.launch(url, audit);
    }

    /** Start a scan of {@code url} with a named configuration and a login; either may be null or empty. */
    public void launchScan(String url, boolean audit, String configuration, String username, String password) {
        if (restoring || transitionBlocked) return;
        ScanLauncher l = scanLauncher;
        if (l != null && url != null && !url.isBlank()) l.launch(url, audit, configuration, username, password);
    }

    /** Whether a scan can be started with the configuration of this name. */
    public boolean knowsScanConfiguration(String configuration) {
        ScanLauncher l = scanLauncher;
        return l != null && configuration != null && l.knows(configuration);
    }

    // ---- history ----

    public LogEntry record(String tool, HttpService svc, HttpMessage req) {
        LogEntry e = new LogEntry(tool, svc, req);
        store.add(e);
        return e;
    }

    public void siteMapChanged(LogEntry e) {
        for (SiteMapListener l : siteMapListeners) l.siteMapChanged(e);
    }

    /** List in the site map a request that was seen to be wanted (a link, a call a page tried to make) and was not made. */
    public void siteMapSeen(LogEntry e) {
        for (SiteMapListener l : siteMapListeners) l.siteMapSeen(e);
    }

    /** Tell the site map listeners the history was replaced wholesale. */
    public void siteMapReloaded(List<LogEntry> all) {
        for (SiteMapListener l : siteMapListeners) l.siteMapReloaded(all);
    }

    public void addSiteMapListener(SiteMapListener l) { siteMapListeners.add(ExtensionCaller.admit(siteMapListeners, SiteMapListener.class, l)); }
    /** Stop being told of site map changes; a tool that leaves takes its listener with it. */
    public void removeSiteMapListener(SiteMapListener l) { ExtensionCaller.withdraw(siteMapListeners, l); }

    // ---- issues ----

    /**
     * Add a scanner issue, de-duplicated. Returns true if newly added. When the
     * same finding is seen again (a de-dup hit), its new location is recorded on
     * the existing issue rather than dropped, so a site-wide finding keeps every
     * affected path without being stored once per URL.
     */
    public boolean addIssue(Issue i) {
        if (i == null) return false;
        Issue updated = null;
        boolean added = false;
        synchronized (findingsLock) {
            Issue existing = issueByKey.putIfAbsent(i.dedupeKey(), i);
            if (existing != null) {
                boolean changed = existing.addLocation(i.path(), i.param());
                changed |= existing.addFoundBy(i.source());
                if (changed) {
                    updated = existing;
                }
            } else {
                issues.add(i);
                added = true;
            }
        }
        if (added) {
            touch();
            notifyIssueAdded(i);
            return true;
        }
        if (updated != null) {
            touch();
            notifyIssueUpdated(updated);
        }
        return false;
    }

    /** Reject stale dialogs, including edits made across project transitions. */
    public boolean updateReview(Issue issue, Issue.Review expected, Issue.Review next) {
        synchronized (findingsLock) {
            if (next == null || restoring() || isTransitionBlocked() || issue.review() != expected
                    || !issues.contains(issue)) return false;
            issue.setReview(next);
        }
        touch();
        notifyIssueUpdated(issue);
        return true;
    }

    /** The issue already held for the same finding as {@code i}, or null. */
    public Issue existingIssue(Issue i) {
        return i == null ? null : issueByKey.get(i.dedupeKey());
    }

    /** How many issues match {@code p}; the set is not copied. */
    public int countIssuesWhere(java.util.function.Predicate<Issue> p) {
        int n = 0;
        synchronized (findingsLock) { for (Issue i : issues) if (p.test(i)) n++; }
        return n;
    }

    /** Remove the issues matching {@code p}; returns how many were removed. */
    public int removeIssuesWhere(java.util.function.Predicate<Issue> p) {
        java.util.List<Issue> removed = new ArrayList<>();
        boolean passiveRemoved = false;
        synchronized (findingsLock) {
            issues.removeIf(i -> {
                if (p.test(i)) { issueByKey.remove(i.dedupeKey()); removed.add(i); return true; }
                return false;
            });
            if (!removed.isEmpty()) {
                for (Issue i : removed) {
                    String pk = i.passiveDedupeKey();
                    if (pk != null && !pk.isBlank()) {
                        primaryPassiveVariant.remove(pk);
                        passiveKeyAliases.values().removeIf(pk::equals);
                        if (passiveFindingsByKey.remove(pk) != null) {
                            passiveFindings.removeIf(f -> pk.equals(f.dedupeKey()));
                            passiveRemoved = true;
                        }
                    }
                }
                if (passiveRemoved) {
                    rebuildLegacyIndexLocked();
                }
            }
        }
        if (!removed.isEmpty()) {
            touch();
            notifyIssuesReloaded();
            if (passiveRemoved) {
                notifyFindingsReloaded();
            }
        }
        return removed.size();
    }

    /** Issues were edited in place (not added): refresh the views once. */
    public void issuesChanged() {
        touch();
        notifyIssuesReloaded();
    }

    public List<Issue> issues() {
        synchronized (findingsLock) { return new ArrayList<>(issues); }
    }

    /** Atomic paired snapshot of issues and passive findings for project persistence. */
    public record IssueAndPassiveSnapshot(List<Issue> issues, List<opensuite.analysis.api.Finding> passiveFindings) {}

    public IssueAndPassiveSnapshot snapshotIssuesAndPassive() {
        synchronized (findingsLock) {
            Map<HttpMessage, HttpMessage> snapMsgCache = new java.util.IdentityHashMap<>();
            List<Issue> detached = new ArrayList<>(issues.size());
            for (Issue i : issues) {
                if (i != null) detached.add(i.snapshotCopy(snapMsgCache));
            }
            return new IssueAndPassiveSnapshot(List.copyOf(detached), List.copyOf(passiveFindings));
        }
    }

    /**
     * Replace all issues (used when restoring a saved project). Listeners get
     * one {@code issuesReloaded} rather than an event per issue.
     */
    public void restoreIssues(List<Issue> saved) {
        synchronized (findingsLock) {
            issues.clear();
            issueByKey.clear();
            primaryPassiveVariant.clear();
            passiveKeyAliases.clear();
            if (saved != null) {
                for (Issue i : saved) {
                    if (i != null && issueByKey.putIfAbsent(i.dedupeKey(), i) == null) issues.add(i);
                }
            }
        }
        notifyIssuesReloaded();
    }

    /**
     * Atomically restore both issues and passive findings, reconciling orphaned records in both
     * directions, recovering missing legacy classification metadata, and harmonizing conflicting
     * triage states.
     */
    public void restoreSessionIssuesAndFindings(
            List<Issue> savedIssues, List<opensuite.analysis.api.Finding> savedFindings) {
        synchronized (findingsLock) {
            issues.clear();
            issueByKey.clear();
            passiveFindings.clear();
            passiveFindingsByKey.clear();
            legacyFindingsIndex.clear();
            primaryPassiveVariant.clear();
            passiveKeyAliases.clear();
            if (savedIssues != null) {
                for (Issue i : savedIssues) {
                    if (i == null) continue;
                    recoverLegacyIssueMetadata(i);
                    // Normalize oversized legacy location lists (> MAX_STORED_LOCATIONS) on restore.
                    i.locations();
                    if (issueByKey.putIfAbsent(i.dedupeKey(), i) == null) {
                        issues.add(i);
                    }
                }
            }
            if (savedFindings != null) {
                for (opensuite.analysis.api.Finding f : savedFindings) {
                    if (f != null && passiveFindingsByKey.putIfAbsent(f.dedupeKey(), f) == null) {
                        passiveFindings.add(f);
                    }
                }
            }
            // Reconcile triage conflicts and orphan passive findings (Finding without Issue).
            for (int idx = 0; idx < passiveFindings.size(); idx++) {
                opensuite.analysis.api.Finding f = passiveFindings.get(idx);
                String issueKey = "passive:" + f.dedupeKey();
                Issue matched = issueByKey.get(issueKey);
                if (matched == null) {
                    String[] meta = resolveRuleMetadata(f.ruleId());
                    Issue synthesized = toBridgedIssue(f, null, null, meta[0], meta[1], meta[2], "");
                    if (issueByKey.putIfAbsent(synthesized.dedupeKey(), synthesized) == null) {
                        issues.add(synthesized);
                    }
                } else {
                    opensuite.analysis.api.TriageState iState = parseTriageState(matched.triageState());
                    if (iState == null) iState = opensuite.analysis.api.TriageState.OPEN;
                    opensuite.analysis.api.TriageState fState = f.triageState();
                    if (iState != fState) {
                        opensuite.analysis.api.TriageState winner =
                                triagePrecedence(iState) >= triagePrecedence(fState) ? iState : fState;
                        if (iState != winner) {
                            matched.setTriageState(winner.name());
                        }
                        if (fState != winner) {
                            opensuite.analysis.api.Finding updated = f.withTriageState(winner);
                            passiveFindings.set(idx, updated);
                            passiveFindingsByKey.put(updated.dedupeKey(), updated);
                        }
                    }
                }
            }
            // Reconcile inverse orphans (passive Issue without matching Finding).
            for (Issue i : issues) {
                String pk = i.passiveDedupeKey();
                if (pk == null || pk.isBlank() || passiveFindingsByKey.containsKey(pk)) continue;
                opensuite.analysis.api.Finding synthesized = synthesizeFindingFromIssue(i, pk);
                if (synthesized != null && passiveFindingsByKey.putIfAbsent(pk, synthesized) == null) {
                    passiveFindings.add(synthesized);
                }
            }
            rebuildLegacyIndexLocked();
        }
        notifyIssuesReloaded();
        notifyFindingsReloaded();
    }

    private void recoverLegacyIssueMetadata(Issue i) {
        if (i.hasExplicitKind()) return;
        String ruleId = i.ruleId();
        if (ruleId == null || ruleId.isBlank()) return;
        String[] meta = resolveRuleMetadata(ruleId);
        i.setKind(meta[0]);
        if (i.category().isBlank() && !meta[1].isBlank()) i.setCategory(meta[1]);
        if (i.testHint().isBlank() && !meta[2].isBlank()) i.setTestHint(meta[2]);
    }

    private String[] resolveRuleMetadata(String ruleId) {
        var eng = this.passiveEngine;
        if (eng != null) {
            var ruleOpt = eng.registry().find(ruleId);
            if (ruleOpt.isPresent()) {
                var r = ruleOpt.get();
                return new String[] { r.kind(), r.category(), r.testHint() };
            }
        }
        var meta = opensuite.analysis.DefaultPassiveRules.builtinRuleMeta(ruleId);
        if (meta != null) {
            return new String[] { meta.kind(), meta.category(), meta.testHint() };
        }
        return new String[] { "FINDING", "", "" };
    }

    private static int triagePrecedence(opensuite.analysis.api.TriageState s) {
        if (s == null) return 0;
        return switch (s) {
            case FALSE_POSITIVE -> 3;
            case SUPPRESSED -> 2;
            case CONFIRMED -> 1;
            case OPEN -> 0;
        };
    }

    private static opensuite.analysis.api.TriageState parseTriageState(String name) {
        if (name == null || name.isBlank()) return null;
        try {
            return opensuite.analysis.api.TriageState.valueOf(name.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static opensuite.analysis.api.Finding synthesizeFindingFromIssue(Issue i, String pk) {
        String ruleId = (i.ruleId() == null || i.ruleId().isBlank()) ? "LEGACY-PASSIVE" : i.ruleId();
        String host = i.host() == null ? "" : i.host();
        int port = i.service() == null ? 0 : Math.max(0, i.service().port());
        boolean secure = i.service() != null && i.service().secure();
        String path = (i.path() == null || i.path().isBlank()) ? "/" : i.path();
        String scheme = secure ? "https" : "http";
        String url = host.isEmpty() ? path : (scheme + "://" + host + (port > 0 ? ":" + port : "") + path);
        opensuite.analysis.api.FindingSeverity sev = switch (i.severity()) {
            case HIGH -> opensuite.analysis.api.FindingSeverity.HIGH;
            case MEDIUM -> opensuite.analysis.api.FindingSeverity.MEDIUM;
            case LOW -> opensuite.analysis.api.FindingSeverity.LOW;
            case INFORMATION -> opensuite.analysis.api.FindingSeverity.INFO;
        };
        opensuite.analysis.api.FindingConfidence conf = switch (i.confidence()) {
            case CERTAIN -> opensuite.analysis.api.FindingConfidence.CERTAIN;
            case FIRM -> opensuite.analysis.api.FindingConfidence.FIRM;
            case TENTATIVE -> opensuite.analysis.api.FindingConfidence.TENTATIVE;
        };
        opensuite.analysis.api.TriageState ts = parseTriageState(i.triageState());
        if (ts == null) ts = opensuite.analysis.api.TriageState.OPEN;
        opensuite.analysis.api.EvidenceSection sec = parseEvidenceSection(i.evidenceSection());
        int so = i.hasEvidenceSpan() ? Math.max(-1, i.evidenceStartOffset()) : -1;
        int eo = so >= 0 ? Math.max(so, i.evidenceEndOffset()) : -1;
        int sl = i.hasEvidenceSpan() ? Math.max(-1, i.evidenceStartLine()) : -1;
        int el = sl >= 0 ? Math.max(sl, i.evidenceEndLine()) : -1;
        opensuite.analysis.api.EvidenceRef ev = opensuite.analysis.api.EvidenceRef.of(
                Math.max(0L, i.exchangeId()), sec, so, eo, sl, el, i.evidence());
        return new opensuite.analysis.api.Finding(
                ruleId, i.title(), sev, conf, url, host, port, secure, path,
                i.detail(), i.remediation(), pk, ts, ev,
                opensuite.analysis.api.ProvenanceSource.PROXY, Math.max(0L, i.time()), i.isInventory() ? "INVENTORY" : "");
    }

    private static opensuite.analysis.api.EvidenceSection parseEvidenceSection(String label) {
        if (label != null) {
            for (var s : opensuite.analysis.api.EvidenceSection.values()) {
                if (s.label().equalsIgnoreCase(label) || s.name().equalsIgnoreCase(label)) return s;
            }
        }
        return opensuite.analysis.api.EvidenceSection.RESPONSE_HEADER;
    }

    public void addIssueListener(IssueListener l) { issueListeners.add(ExtensionCaller.admit(issueListeners, IssueListener.class, l)); }
    /** Stop being told of issues; a tool that leaves takes its listener with it. */
    public void removeIssueListener(IssueListener l) { ExtensionCaller.withdraw(issueListeners, l); }

    // ---- native passive findings ----

    public opensuite.analysis.PassiveEngine passiveEngine() { return passiveEngine; }
    public void setPassiveEngine(opensuite.analysis.PassiveEngine engine) { this.passiveEngine = engine; }

    /** Re-read passive profile and rule overrides from {@link #settings()} into the live engine registry. */
    public void rebindPassiveSettings() {
        opensuite.analysis.PassiveEngine eng = this.passiveEngine;
        if (eng != null) {
            eng.registry().bindSettings(settings);
        }
    }

    /**
     * Record a native passive {@link opensuite.analysis.api.Finding}, deduplicated by
     * {@link opensuite.analysis.api.Finding#dedupeKey()}, and bridge it into the shared {@link Issue}
     * list for Dashboard / Issues presentation. Returns {@code true} if newly recorded.
     */
    public boolean addPassiveFinding(
            opensuite.analysis.api.Finding finding,
            HttpMessage requestCopy,
            HttpMessage responseCopy) {
        return addPassiveFinding(finding, requestCopy, responseCopy, "FINDING", "", "");
    }

    /**
     * Record a native passive {@link opensuite.analysis.api.Finding}, deduplicated by
     * {@link opensuite.analysis.api.Finding#dedupeKey()}, and bridge it into the shared {@link Issue}
     * list with classification metadata ({@code kind}, {@code category}, {@code testHint}).
     * On duplicate hits, records the additional path on the existing bridged {@link Issue}.
     */
    public boolean addPassiveFinding(
            opensuite.analysis.api.Finding finding,
            HttpMessage requestCopy,
            HttpMessage responseCopy,
            String kind,
            String category,
            String testHint) {
        return addPassiveFinding(finding, requestCopy, responseCopy, kind, category, testHint, "", "");
    }

    /**
     * Record a native passive {@link opensuite.analysis.api.Finding}, deduplicated by
     * {@link opensuite.analysis.api.Finding#dedupeKey()}, and bridge it into the shared {@link Issue}
     * list with classification metadata, optional {@code insertionPoint}, and same-path variant detail.
     */
    public boolean addPassiveFinding(
            opensuite.analysis.api.Finding finding,
            HttpMessage requestCopy,
            HttpMessage responseCopy,
            String kind,
            String category,
            String testHint,
            String insertionPoint,
            String locationDetail) {
        return addPassiveFinding(finding, requestCopy, responseCopy, kind, category, testHint,
                insertionPoint, locationDetail, false);
    }

    /**
     * Atomically record a native passive finding and its bridged {@link Issue} under one lock.
     * Supports legacy key aliasing (preserving dismissals across upgrades), highest-severity
     * retention on duplicate merge, and duplicate-free location folding.
     */
    public boolean addPassiveFinding(
            opensuite.analysis.api.Finding finding,
            HttpMessage requestCopy,
            HttpMessage responseCopy,
            String kind,
            String category,
            String testHint,
            String insertionPoint,
            String locationDetail,
            boolean originScoped) {
        return addPassiveFinding(finding, requestCopy, responseCopy, kind, category, testHint,
                insertionPoint, locationDetail, originScoped, null);
    }

    public boolean addPassiveFinding(opensuite.analysis.api.Finding finding,
            HttpMessage requestCopy, HttpMessage responseCopy, String kind, String category, String testHint,
            String insertionPoint, String locationDetail, boolean originScoped,
            java.util.function.Supplier<HttpMessage> evidenceSource) {
        if (finding == null) return false;
        boolean added = false;
        boolean issueUpdatedFlag = false;
        boolean findingUpdatedFlag = false;
        Issue issueToNotify = null;
        opensuite.analysis.api.Finding findingToNotify = null;

        synchronized (findingsLock) {
            String canonKey = finding.dedupeKey();
            String key = passiveKeyAliases.getOrDefault(canonKey, canonKey);
            opensuite.analysis.api.Finding existingFinding = passiveFindingsByKey.get(key);

            if (existingFinding == null && !canonKey.contains("|obs:")) {
                opensuite.analysis.api.Finding legacy = findLegacyMatch(finding, insertionPoint, originScoped);
                if (legacy != null) {
                    key = legacy.dedupeKey();
                    passiveKeyAliases.put(canonKey, key);
                    existingFinding = legacy;
                }
            }

            if (existingFinding != null) {
                Issue existingIssue = issueByKey.get("passive:" + key);
                var incoming = finding.evidence();
                boolean betterCopy = existingIssue != null && finding.severity() == existingFinding.severity()
                        && finding.confidence() == existingFinding.confidence()
                        && existingIssue.prefersStoredEvidence(requestCopy, responseCopy,
                                incoming.section().label(), incoming.startOffset(), incoming.endOffset());
                if (betterCopy || isStrictlyMoreSevere(finding, existingFinding)) {
                    opensuite.analysis.api.Finding upgraded = finding
                            .withDedupeKey(key)
                            .withTriageState(existingFinding.triageState());
                    passiveFindingsByKey.put(key, upgraded);
                    for (int i = 0; i < passiveFindings.size(); i++) {
                        if (key.equals(passiveFindings.get(i).dedupeKey())) {
                            passiveFindings.set(i, upgraded);
                            break;
                        }
                    }
                    replaceInLegacyIndexLocked(existingFinding, upgraded);
                    findingToNotify = upgraded;
                    findingUpdatedFlag = true;
                    if (existingIssue != null) {
                        existingIssue.bindEvidenceSource(evidenceSource);
                        var ev = upgraded.evidence();
                        issueUpdatedFlag |= existingIssue.upgradeIfMoreSevere(
                                toIssueSeverity(upgraded.severity()),
                                toIssueConfidence(upgraded.confidence()),
                                upgraded.detail(),
                                ev.snippet(),
                                upgraded.path(),
                                requestCopy,
                                responseCopy,
                                ev.exchangeId(),
                                ev.section().label(),
                                ev.hasLineSpan() || ev.hasByteSpan(),
                                ev.startOffset(),
                                ev.endOffset(),
                                ev.startLine(),
                                ev.endLine());
                    }
                }
                if (existingIssue != null) {
                    String safeLocDetail = locationDetail == null ? "" : opensuite.analysis.api.EvidenceRef.redactUrl(locationDetail);
                    String primaryVar = primaryPassiveVariant.getOrDefault(key, "");
                    String locParam;
                    if (insertionPoint != null && !insertionPoint.isBlank()) {
                        locParam = insertionPoint;
                    } else if (finding.path().equals(existingIssue.path())
                            && !safeLocDetail.isBlank()
                            && (primaryVar.isEmpty() || !safeLocDetail.equalsIgnoreCase(primaryVar))) {
                        if (primaryVar.isEmpty()) {
                            primaryPassiveVariant.put(key, safeLocDetail);
                            locParam = null;
                        } else {
                            locParam = safeLocDetail;
                        }
                    } else {
                        locParam = null;
                    }
                    issueUpdatedFlag |= existingIssue.addLocation(finding.path(), locParam);
                    if (issueUpdatedFlag) {
                        issueToNotify = existingIssue;
                    }
                }
            } else {
                String safeLocDetail = locationDetail == null ? "" : opensuite.analysis.api.EvidenceRef.redactUrl(locationDetail);
                passiveFindingsByKey.put(key, finding);
                passiveFindings.add(finding);
                addToLegacyIndexLocked(finding);
                primaryPassiveVariant.put(key, safeLocDetail);
                Issue bridged = toBridgedIssue(finding, requestCopy, responseCopy, kind, category, testHint, insertionPoint);
                bridged.bindEvidenceSource(evidenceSource);
                issueByKey.put(bridged.dedupeKey(), bridged);
                issues.add(bridged);
                added = true;
                issueToNotify = bridged;
                findingToNotify = finding;
            }
        }

        if (added) {
            touch();
            notifyIssueAdded(issueToNotify);
            notifyFindingAdded(findingToNotify);
            return true;
        }
        if (issueUpdatedFlag || findingUpdatedFlag) {
            touch();
            if (issueUpdatedFlag && issueToNotify != null) {
                notifyIssueUpdated(issueToNotify);
            }
            if (findingUpdatedFlag && findingToNotify != null) {
                notifyFindingUpdated(findingToNotify);
            }
        }
        return false;
    }

    private static String legacyBucketKey(String ruleId, boolean secure, String host, int port, String title) {
        return (ruleId == null ? "" : ruleId.trim())
                + "|" + (secure ? "https" : "http")
                + "://" + (host == null ? "" : host.trim().toLowerCase(java.util.Locale.ROOT))
                + ":" + port
                + "|" + (title == null ? "" : title.trim().toLowerCase(java.util.Locale.ROOT));
    }

    private void addToLegacyIndexLocked(opensuite.analysis.api.Finding f) {
        if (f == null) return;
        String bucket = legacyBucketKey(f.ruleId(), f.secure(), f.host(), f.port(), f.title());
        legacyFindingsIndex.computeIfAbsent(bucket, k -> new ArrayList<>(1)).add(f);
    }

    private void replaceInLegacyIndexLocked(
            opensuite.analysis.api.Finding oldF, opensuite.analysis.api.Finding newF) {
        String bucket = legacyBucketKey(oldF.ruleId(), oldF.secure(), oldF.host(), oldF.port(), oldF.title());
        List<opensuite.analysis.api.Finding> list = legacyFindingsIndex.get(bucket);
        if (list != null) {
            for (int i = 0; i < list.size(); i++) {
                if (oldF.dedupeKey().equals(list.get(i).dedupeKey())) {
                    list.set(i, newF);
                    return;
                }
            }
            list.add(newF);
        } else {
            addToLegacyIndexLocked(newF);
        }
    }

    private void rebuildLegacyIndexLocked() {
        legacyFindingsIndex.clear();
        for (opensuite.analysis.api.Finding f : passiveFindings) {
            addToLegacyIndexLocked(f);
        }
    }

    private opensuite.analysis.api.Finding findLegacyMatch(
            opensuite.analysis.api.Finding incoming, String insertionPoint, boolean originScoped) {
        String ruleId = incoming.ruleId();
        String host = incoming.host();
        int port = incoming.port();
        boolean secure = incoming.secure();
        String path = incoming.path();
        String insLower = insertionPoint == null ? "" : insertionPoint.trim().toLowerCase(java.util.Locale.ROOT);
        String titleLower = incoming.title().trim().toLowerCase(java.util.Locale.ROOT);

        List<opensuite.analysis.api.Finding> bucket =
                legacyFindingsIndex.get(legacyBucketKey(ruleId, secure, host, port, incoming.title()));
        if (bucket == null || bucket.isEmpty()) return null;

        String ruleLower = ruleId.trim().toLowerCase(java.util.Locale.ROOT);
        String origin = (secure ? "https" : "http") + "://"
                + host.trim().toLowerCase(java.util.Locale.ROOT) + ":" + port;
        for (opensuite.analysis.api.Finding candidate : bucket) {
            if (candidate.dedupeKey().contains("|obs:")) continue;
            if (originScoped) {
                String canonicalOriginKey = ruleLower + "|" + origin + "/|" + titleLower;
                if (!candidate.dedupeKey().toLowerCase(java.util.Locale.ROOT).equals(canonicalOriginKey)) {
                    return candidate;
                }
                continue;
            }
            if (!path.equals(candidate.path())) continue;
            if (insLower.isEmpty()) {
                return candidate;
            }
            String candKey = candidate.dedupeKey().toLowerCase(java.util.Locale.ROOT);
            if (candKey.endsWith("|" + insLower) || candKey.contains("|" + insLower + "|")) {
                return candidate;
            }
        }
        return null;
    }

    private static int findingSeverityOrder(opensuite.analysis.api.FindingSeverity s) {
        if (s == null) return 4;
        return switch (s) {
            case HIGH -> 0;
            case MEDIUM -> 1;
            case LOW -> 2;
            case INFO -> 3;
        };
    }

    private static int findingConfidenceOrder(opensuite.analysis.api.FindingConfidence c) {
        if (c == null) return 3;
        return switch (c) {
            case CERTAIN -> 0;
            case FIRM -> 1;
            case TENTATIVE -> 2;
        };
    }

    private static boolean isStrictlyMoreSevere(
            opensuite.analysis.api.Finding incoming, opensuite.analysis.api.Finding existing) {
        int inS = findingSeverityOrder(incoming.severity());
        int exS = findingSeverityOrder(existing.severity());
        if (inS < exS) return true;
        if (inS > exS) return false;
        return findingConfidenceOrder(incoming.confidence()) < findingConfidenceOrder(existing.confidence());
    }

    private static Issue.Severity toIssueSeverity(opensuite.analysis.api.FindingSeverity s) {
        return switch (s) {
            case HIGH -> Issue.Severity.HIGH;
            case MEDIUM -> Issue.Severity.MEDIUM;
            case LOW -> Issue.Severity.LOW;
            case INFO -> Issue.Severity.INFORMATION;
        };
    }

    private static Issue.Confidence toIssueConfidence(opensuite.analysis.api.FindingConfidence c) {
        return switch (c) {
            case CERTAIN -> Issue.Confidence.CERTAIN;
            case FIRM -> Issue.Confidence.FIRM;
            case TENTATIVE -> Issue.Confidence.TENTATIVE;
        };
    }

    /** Immutable snapshot list of persisted/detected native passive findings. */
    public List<opensuite.analysis.api.Finding> passiveFindings() {
        synchronized (findingsLock) {
            return List.copyOf(passiveFindings);
        }
    }

    /** Replace all native passive findings on project open, switch, or close. */
    public void restorePassiveFindings(List<opensuite.analysis.api.Finding> saved) {
        synchronized (findingsLock) {
            passiveFindings.clear();
            passiveFindingsByKey.clear();
            legacyFindingsIndex.clear();
            primaryPassiveVariant.clear();
            passiveKeyAliases.clear();
            if (saved != null) {
                for (opensuite.analysis.api.Finding f : saved) {
                    if (f != null && passiveFindingsByKey.putIfAbsent(f.dedupeKey(), f) == null) {
                        passiveFindings.add(f);
                        addToLegacyIndexLocked(f);
                    }
                }
            }
        }
        notifyFindingsReloaded();
    }

    /** Atomically update triage state for one or more issues (and paired passive findings). */
    public boolean updateIssuesTriage(List<Issue> targets, opensuite.analysis.api.TriageState state) {
        if (targets == null || targets.isEmpty() || state == null) return false;
        boolean anyChanged = false;
        List<opensuite.analysis.api.Finding> updatedFindings = new ArrayList<>();
        synchronized (findingsLock) {
            for (Issue target : targets) {
                if (target == null) continue;
                String nextName = state.name();
                if (!nextName.equals(target.triageState())) {
                    target.setTriageState(nextName);
                    anyChanged = true;
                }
                String pk = target.passiveDedupeKey();
                if (pk != null && !pk.isBlank()) {
                    String key = passiveKeyAliases.getOrDefault(pk, pk);
                    opensuite.analysis.api.Finding cur = passiveFindingsByKey.get(key);
                    if (cur != null && cur.triageState() != state) {
                        opensuite.analysis.api.Finding updated = cur.withTriageState(state);
                        passiveFindingsByKey.put(key, updated);
                        for (int i = 0; i < passiveFindings.size(); i++) {
                            if (key.equals(passiveFindings.get(i).dedupeKey())) {
                                passiveFindings.set(i, updated);
                                break;
                            }
                        }
                        replaceInLegacyIndexLocked(cur, updated);
                        updatedFindings.add(updated);
                        anyChanged = true;
                    }
                    Issue canonical = issueByKey.get("passive:" + key);
                    if (canonical != null && canonical != target && !nextName.equals(canonical.triageState())) {
                        canonical.setTriageState(nextName);
                        anyChanged = true;
                    }
                }
            }
        }
        if (anyChanged) {
            touch();
            notifyIssuesReloaded();
            for (opensuite.analysis.api.Finding f : updatedFindings) {
                notifyFindingUpdated(f);
            }
        }
        return anyChanged;
    }

    /** Update the triage state of a stored passive finding by its deterministic dedupe key. */
    public boolean updatePassiveFindingTriage(String dedupeKey, opensuite.analysis.api.TriageState state) {
        if (dedupeKey == null || dedupeKey.isBlank() || state == null) return false;
        opensuite.analysis.api.Finding updated = null;
        Issue bridged = null;
        synchronized (findingsLock) {
            String key = passiveKeyAliases.getOrDefault(dedupeKey, dedupeKey);
            opensuite.analysis.api.Finding cur = passiveFindingsByKey.get(key);
            if (cur == null) return false;
            if (cur.triageState() == state) return false;
            updated = cur.withTriageState(state);
            passiveFindingsByKey.put(key, updated);
            for (int i = 0; i < passiveFindings.size(); i++) {
                if (key.equals(passiveFindings.get(i).dedupeKey())) {
                    passiveFindings.set(i, updated);
                    break;
                }
            }
            replaceInLegacyIndexLocked(cur, updated);
            bridged = issueByKey.get("passive:" + key);
            if (bridged != null) {
                bridged.setTriageState(state.name());
            }
        }
        touch();
        if (bridged != null) {
            notifyIssueUpdated(bridged);
        }
        notifyFindingUpdated(updated);
        return true;
    }

    private void notifyIssueAdded(Issue issue) {
        for (IssueListener l : issueListeners) {
            try { l.issueAdded(issue); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { Debug.error("issueAdded listener failed", t); }
        }
    }

    private void notifyIssueUpdated(Issue issue) {
        for (IssueListener l : issueListeners) {
            try { l.issueUpdated(issue); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { Debug.error("issueUpdated listener failed", t); }
        }
    }

    private void notifyIssuesReloaded() {
        for (IssueListener l : issueListeners) {
            try { l.issuesReloaded(); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { Debug.error("issuesReloaded listener failed", t); }
        }
    }

    private void notifyFindingAdded(opensuite.analysis.api.Finding finding) {
        for (PassiveFindingListener l : passiveFindingListeners) {
            try { l.findingAdded(finding); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { Debug.error("findingAdded listener failed", t); }
        }
    }

    private void notifyFindingUpdated(opensuite.analysis.api.Finding finding) {
        for (PassiveFindingListener l : passiveFindingListeners) {
            try { l.findingUpdated(finding); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { Debug.error("findingUpdated listener failed", t); }
        }
    }

    private void notifyFindingsReloaded() {
        for (PassiveFindingListener l : passiveFindingListeners) {
            try { l.findingsReloaded(); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { Debug.error("findingsReloaded listener failed", t); }
        }
    }

    public void addPassiveFindingListener(PassiveFindingListener l) {
        if (l != null) passiveFindingListeners.add(l);
    }

    public void removePassiveFindingListener(PassiveFindingListener l) {
        if (l != null) passiveFindingListeners.remove(l);
    }

    private static Issue toBridgedIssue(
            opensuite.analysis.api.Finding f,
            HttpMessage requestCopy,
            HttpMessage responseCopy,
            String kind,
            String category,
            String testHint,
            String insertionPoint) {
        Issue.Severity sev = switch (f.severity()) {
            case HIGH -> Issue.Severity.HIGH;
            case MEDIUM -> Issue.Severity.MEDIUM;
            case LOW -> Issue.Severity.LOW;
            case INFO -> Issue.Severity.INFORMATION;
        };
        Issue.Confidence conf = switch (f.confidence()) {
            case CERTAIN -> Issue.Confidence.CERTAIN;
            case FIRM -> Issue.Confidence.FIRM;
            case TENTATIVE -> Issue.Confidence.TENTATIVE;
        };
        HttpService svc = f.host().isEmpty()
                ? null
                : new HttpService(f.host(), f.port() > 0 ? f.port() : (f.secure() ? 443 : 80), f.secure());
        var ev = f.evidence();
        Issue issue = Issue.builder(f.title())
                .severity(sev)
                .confidence(conf)
                .service(svc)
                .path(f.path())
                .param(insertionPoint == null ? "" : insertionPoint)
                .detail(f.detail())
                .remediation(f.remediation())
                .evidence(ev.snippet())
                .request(requestCopy)
                .response(responseCopy)
                .dedupe(Issue.Dedupe.PATH)
                .build();
        issue.setSource("Passive (" + f.source().label() + ")");
        issue.setKind(f.effectiveKind(kind));
        issue.setCategory(category);
        issue.setTestHint(testHint);
        issue.setTriageState(f.triageState().name());
        issue.setPassiveProvenance(
                f.ruleId(),
                ev.exchangeId(),
                ev.section().label(),
                ev.hasLineSpan() || ev.hasByteSpan(),
                ev.startOffset(),
                ev.endOffset(),
                ev.startLine(),
                ev.endLine(),
                f.dedupeKey());
        return issue;
    }

    // ---- scan tasks ----

    public void addTask(ScanTask t) {
        synchronized (tasks) { tasks.add(t); }
        taskChanged(t);
    }

    public void removeTask(ScanTask t) {
        synchronized (tasks) { tasks.remove(t); }
        taskChanged(t);
    }

    public List<ScanTask> tasks() {
        synchronized (tasks) { return new ArrayList<>(tasks); }
    }

    /** The scans worth saving: everything but the always-present live passive audit. */
    public List<ScanTask.Snapshot> taskSnapshots() {
        List<ScanTask.Snapshot> out = new ArrayList<>();
        for (ScanTask t : tasks()) {
            if (t.type() != ScanTask.Type.LIVE_PASSIVE) out.add(t.snapshot());
        }
        return out;
    }

    /**
     * Put a project's saved scans back on the dashboard, replacing any scans of
     * this session; the live passive audit stays. Each comes back finished.
     */
    public void restoreTasks(List<ScanTask.Snapshot> saved) {
        List<ScanTask> restored = new ArrayList<>();
        if (saved != null) for (ScanTask.Snapshot s : saved) if (s != null) restored.add(ScanTask.fromSnapshot(s));
        synchronized (tasks) {
            tasks.removeIf(t -> t.type() != ScanTask.Type.LIVE_PASSIVE);
            tasks.addAll(restored);
        }
        for (ScanTask t : restored) taskChanged(t);
    }

    public void taskChanged(ScanTask t) {
        touch();
        for (TaskListener l : taskListeners) l.taskChanged(t);
    }

    public void addTaskListener(TaskListener l) { taskListeners.add(ExtensionCaller.admit(taskListeners, TaskListener.class, l)); }
    /** Stop being told of scan tasks; a tool that leaves takes its listener with it. */
    public void removeTaskListener(TaskListener l) { ExtensionCaller.withdraw(taskListeners, l); }

    // ---- alerts ----

    public synchronized void alert(String tool, String message) {
        if (!alerts.isEmpty()) {
            Alert last = alerts.get(alerts.size() - 1);
            if (last.tool.equals(tool == null ? "suite" : tool) && last.message.equals(message)) {
                last.repeats++;
                for (AlertListener l : alertListeners) l.alertRaised(last);
                return;
            }
        }
        Alert a = new Alert(tool, message);
        alerts.add(a);
        for (AlertListener l : alertListeners) l.alertRaised(a);
    }

    public synchronized List<Alert> alerts() { return new ArrayList<>(alerts); }
    public synchronized void clearAlerts()   { alerts.clear(); }
    public void addAlertListener(AlertListener l) { alertListeners.add(ExtensionCaller.admit(alertListeners, AlertListener.class, l)); }
    /** Stop being told of events; a tool that leaves takes its listener with it. */
    public void removeAlertListener(AlertListener l) { ExtensionCaller.withdraw(alertListeners, l); }

    // ---- scope ----

    public void scopeChanged() {
        scope.markChanged();
        touch();
        for (ScopeListener l : scopeListeners) l.scopeChanged();
    }
    public void addScopeListener(ScopeListener l) { scopeListeners.add(ExtensionCaller.admit(scopeListeners, ScopeListener.class, l)); }
    /** Stop being told of scope changes; a tool that leaves takes its listener with it. */
    public void removeScopeListener(ScopeListener l) { ExtensionCaller.withdraw(scopeListeners, l); }
}
