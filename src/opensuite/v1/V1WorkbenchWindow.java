package opensuite.v1;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.ui.*;
import opensuite.ui.api.*;
import opensuite.ui.api.DashboardHost.EvidenceProvenance;
import opensuite.ui.api.SettingsDialogHost.PageSpec;
import opensuite.ui.api.SettingsDialogHost.ScopeKind;
import opensuite.ui.api.WorkbenchHost.ExecutionProfile;
import opensuite.ui.api.WorkbenchHost.TelemetrySnapshot;
import opensuite.ui.api.WorkbenchHost.ToolDescriptor;
import opensuite.ui.settings.AppearancePage;
import opensuite.ui.settings.SidePanelSettings;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Hardened V1 Desktop composition root binding the canonical {@link WorkbenchShell},
 * {@link SettingsWindow}, {@link DashboardView}, {@link ProxyView}, {@link TargetView},
 * {@link RepeaterView}, {@link HttpEditor}, and {@link EditorPair}.
 *
 * <p>Operates strictly over {@code opensuite.ui.api} capability-gated contracts without
 * constructing {@code SuiteContext}, {@code RestApi}, {@code ZapEngine}, {@code ExtensionLoader},
 * {@code ScriptRuntime}, or {@code EmbeddedBrowser}.
 */
public final class V1WorkbenchWindow {

    public static final String[] TOOLS = {
            "Dashboard", "Target", "Proxy", "Intruder", "Repeater",
            "Decoder", "Comparer", "Logger", "Extensions"
    };

    private final V1ConsentGate consentGate;
    private final SettingsHost settingsHost;
    private final Settings settings;
    private final CapabilitySet capabilities;
    private final Path customThemesDir;
    private final V1ListenerPolicy.ListenerActivator listenerActivator;

    public final WorkbenchShell shell;
    public final SettingsDialogHost settingsDialogHost;
    public final DashboardView dashboardView;
    public final ProxyView proxyView;
    public final TargetView targetView;
    public final RepeaterView repeaterView;

    private final V1BoundedExchangeStore exchangeStore;
    private volatile V1RepeaterTransportAdapter repeaterAdapter;
    private volatile java.util.function.Supplier<V1ConsentGate.ConsentToken> tokenSupplier;
    private volatile V1TransportConfig transportConfig;
    private final DashboardHost dashboardHost;
    private final WorkbenchHost workbenchHost;
    private final List<Runnable> proxyListeners = new CopyOnWriteArrayList<>();
    private final List<Runnable> targetListeners = new CopyOnWriteArrayList<>();
    private final List<Runnable> dashboardListeners = new CopyOnWriteArrayList<>();
    private final List<Runnable> repeaterListeners = new CopyOnWriteArrayList<>();
    private final List<Runnable> telemetryListeners = new CopyOnWriteArrayList<>();
    private volatile boolean disposed;

    public static V1WorkbenchWindow openInert(
            V1ConsentGate consentGate,
            Settings settings,
            Path customThemesDir,
            List<HttpRecord> initialRecords,
            V1ListenerPolicy.ListenerActivator listenerActivator,
            Runnable onClose) {
        Objects.requireNonNull(consentGate, "consentGate");
        Objects.requireNonNull(settings, "settings");
        if (consentGate.state() == V1ConsentGate.State.UNINITIALIZED) {
            consentGate.openApplicationInert();
        }
        V1DefaultAppearance.install(settings, customThemesDir);
        V1ListenerPolicy.rejectInheritedBroadeningSettings(settings);
        V1TlsRoutePolicy.enforceV1RuntimeLockdown(consentGate, settings, null);
        return new V1WorkbenchWindow(consentGate, settings, customThemesDir,
                new V1BoundedExchangeStore(V1TransportConfig.DEFAULT_MAX_HISTORY_RECORDS, V1TransportConfig.DEFAULT_MAX_HISTORY_BYTES),
                initialRecords, listenerActivator, onClose);
    }

    /** Operational composition constructor used only after {@link V1OperationalGrant} admission. */
    static V1WorkbenchWindow openWithPreboundGate(
            V1ConsentGate consentGate,
            Settings settings,
            Path customThemesDir,
            List<HttpRecord> initialRecords,
            V1ListenerPolicy.ListenerActivator listenerActivator,
            V1BoundedExchangeStore sharedStore,
            Runnable onClose) {
        Objects.requireNonNull(consentGate, "consentGate");
        Objects.requireNonNull(settings, "settings");
        Objects.requireNonNull(sharedStore, "sharedStore");
        return new V1WorkbenchWindow(consentGate, settings, customThemesDir,
                sharedStore, initialRecords, listenerActivator, onClose);
    }

    private V1WorkbenchWindow(
            V1ConsentGate consentGate,
            Settings settings,
            Path customThemesDir,
            V1BoundedExchangeStore exchangeStore,
            List<HttpRecord> initialRecords,
            V1ListenerPolicy.ListenerActivator listenerActivator,
            Runnable onClose) {
        this.consentGate = consentGate;
        this.settings = settings;
        this.customThemesDir = customThemesDir == null ? ThemeManager.defaultProfilesDir() : customThemesDir;
        this.capabilities = V1Profile.capabilities();
        this.settingsHost = SettingsHost.nullable(settings, capabilities);
        this.exchangeStore = exchangeStore;
        this.exchangeStore.seedOfflineFixtures(initialRecords);
        this.listenerActivator = listenerActivator == null
                ? new V1ListenerPolicy.InertStageAActivator()
                : listenerActivator;

        this.settingsDialogHost = new V1SettingsDialogHost();
        this.dashboardHost = new V1DashboardHost();
        this.workbenchHost = new V1WorkbenchHost(onClose);
        this.dashboardView = new DashboardView(this.dashboardHost);
        this.proxyView = new ProxyView(new V1ProxyHost(), pair(true));
        this.targetView = new TargetView(new V1TargetHost(), pair(false));
        this.repeaterView = new RepeaterView(new V1RepeaterHost());

        this.shell = new WorkbenchShell(this.workbenchHost);
        this.exchangeStore.addChangeListener(this::notifyViewsOfStoreChange);
        this.consentGate.addStateListener(this::notifySessionListeners);
        this.listenerActivator.addStatusListener(this::notifySessionListeners);
        consentGate.registerCleanup(this::disposeInert);
    }

    public V1BoundedExchangeStore exchangeStore() { return exchangeStore; }

    public void attachRepeaterTransport(
            V1RepeaterTransportAdapter adapter,
            java.util.function.Supplier<V1ConsentGate.ConsentToken> tokenSupplier,
            V1TransportConfig config) {
        this.repeaterAdapter = Objects.requireNonNull(adapter, "adapter");
        this.tokenSupplier = Objects.requireNonNull(tokenSupplier, "tokenSupplier");
        this.transportConfig = Objects.requireNonNull(config, "config");
        Runnable syncRefresh = () -> {
            // Rebuild an untouched pre-attachment starter tab so bounded Repeater controls become active.
            List<RepeaterTabView> tabs = repeaterView.openTabs();
            if (tabs.size() == 1 && tabs.get(0).unused() && tabs.get(0).methodCombo() == null) {
                repeaterView.closeAllTabs();
            }
            for (Runnable r : repeaterListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : dashboardListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : telemetryListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            shell.setTitle(workbenchHost.windowTitle());
        };
        if (SwingUtilities.isEventDispatchThread()) {
            syncRefresh.run();
        } else {
            try {
                SwingUtilities.invokeAndWait(syncRefresh);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                SwingUtilities.invokeLater(syncRefresh);
            } catch (java.lang.reflect.InvocationTargetException ite) {
                Throwable cause = ite.getCause();
                if (cause instanceof RuntimeException re) throw re;
                throw new IllegalStateException("Failed to refresh bounded Repeater view on EDT", cause);
            }
        }
    }

    private void notifyViewsOfStoreChange() {
        Runnable task = () -> {
            for (Runnable r : proxyListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : targetListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : dashboardListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : telemetryListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
        };
        if (SwingUtilities.isEventDispatchThread()) task.run();
        else SwingUtilities.invokeLater(task);
    }

    private void notifySessionListeners() {
        Runnable task = () -> {
            for (Runnable r : repeaterListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : dashboardListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            for (Runnable r : telemetryListeners) { try { r.run(); } catch (RuntimeException ignored) {} }
            shell.setTitle(workbenchHost.windowTitle());
        };
        if (SwingUtilities.isEventDispatchThread()) task.run();
        else SwingUtilities.invokeLater(task);
    }

    private EditorPair pair(boolean allowSendToRepeater) {
        EditorHost host = new V1EditorHost(allowSendToRepeater);
        HttpEditor req = new HttpEditor(host, HttpEditor.REQUEST, false);
        HttpEditor resp = new HttpEditor(host, HttpEditor.RESPONSE, false);
        return new EditorPair(settingsHost, req, resp);
    }

    public WorkbenchShell shell() { return shell; }
    public V1ConsentGate consentGate() { return consentGate; }
    public SettingsHost settingsHost() { return settingsHost; }
    public SettingsDialogHost settingsDialogHost() { return settingsDialogHost; }
    public DashboardView dashboardView() { return dashboardView; }
    public ProxyView proxyView() { return proxyView; }
    public TargetView targetView() { return targetView; }
    public RepeaterView repeaterView() { return repeaterView; }
    DashboardHost dashboardHost() { return dashboardHost; }
    WorkbenchHost workbenchHost() { return workbenchHost; }

    public void disposeInert() {
        disposed = true;
        V1RepeaterTransportAdapter rep = this.repeaterAdapter;
        if (rep != null) rep.cancelAll();
        exchangeStore.closeSession();
        listenerActivator.deactivate();
        repeaterView.dispose();
        shell.dispose();
        for (Runnable r : dashboardListeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
        for (Runnable r : telemetryListeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
    }

    private void openSettings(String path) {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        SettingsWindow.open(shell, settingsDialogHost, path);
    }

    private final class V1EditorHost implements EditorHost {
        private final boolean allowSendToRepeater;

        V1EditorHost(boolean allowSendToRepeater) {
            this.allowSendToRepeater = allowSendToRepeater;
        }

        @Override public SettingsHost settingsHost() { return settingsHost; }

        @Override public boolean canOpenSettings(String page) {
            return capabilities.has(Capability.APPEARANCE_SETTINGS) && "User interface > Side panel".equals(page);
        }

        @Override public void openSettings(Component anchor, String page) {
            capabilities.require(Capability.APPEARANCE_SETTINGS);
            if (!"User interface > Side panel".equals(page)) {
                throw new SecurityException("Settings section unavailable in V1 profile: " + page);
            }
            V1WorkbenchWindow.this.openSettings(page);
        }

        @Override public List<String> sendSinks() {
            return allowSendToRepeater && capabilities.has(Capability.MANUAL_REPEATER) ? List.of("repeater") : List.of();
        }

        @Override public void sendTo(String sink, HttpService svc, HttpMessage req, HttpMessage resp) {
            if (!allowSendToRepeater || !"repeater".equals(sink)) {
                throw new SecurityException("Send-to sink unavailable in V1 profile: " + sink);
            }
            capabilities.require(Capability.MANUAL_REPEATER);
            if (req == null) return;
            repeaterView.receiveHandoff(svc, req, null, null);
            shell.selectToolById("Repeater");
        }
    }

    private final class V1ProxyHost implements ProxyHost {
        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public EditorHost editorHost() { return new V1EditorHost(true); }
        @Override public List<HttpRecord> history() { return exchangeStore.recordsSnapshot(); }
        @Override public void onHistoryChanged(Runnable listener) { if (listener != null) proxyListeners.add(listener); }
        @Override public boolean canCopyRichActions() { return false; }

        @Override public void sendToRepeater(HttpRecord item) {
            capabilities.require(Capability.MANUAL_REPEATER);
            if (item == null || !item.hasRequest()) return;
            repeaterView.receiveHandoff(item);
            shell.selectToolById("Repeater");
        }
    }

    private final class V1TargetHost implements TargetHost {
        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public EditorHost editorHost() { return new V1EditorHost(false); }
        @Override public List<HttpRecord> siteMapRecords() { return exchangeStore.recordsSnapshot(); }
        @Override public void onSiteMapChanged(Runnable listener) { if (listener != null) targetListeners.add(listener); }
        @Override public boolean canCopyRichActions() { return false; }

        @Override public void sendToRepeater(HttpRecord item) {
            capabilities.require(Capability.MANUAL_REPEATER);
            if (item == null || !item.hasRequest()) return;
            repeaterView.receiveHandoff(item);
            shell.selectToolById("Repeater");
        }
    }

    private final class V1RepeaterHost implements RepeaterHost {
        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public EditorHost editorHost() { return new V1EditorHost(false); }
        @Override public long sessionEpoch() { return consentGate.epoch(); }
        @Override public boolean sessionActive() { return !disposed && consentGate.isListenerAuthorized() && repeaterAdapter != null; }
        @Override public boolean isTransitionBlocked() { return disposed || !consentGate.isListenerAuthorized() || consentGate.isCleanupQuarantined(); }
        @Override public void onSessionChanged(Runnable listener) { if (listener != null) repeaterListeners.add(listener); }
        @Override public String unavailableReason() { return "Network transmission requires Stage B authorization"; }

        @Override public List<String> allowedMethods() {
            V1TransportConfig cfg = transportConfig;
            return cfg == null ? List.of() : List.copyOf(cfg.allowedMethods());
        }

        @Override public List<String> allowedPaths() {
            V1TransportConfig cfg = transportConfig;
            return cfg == null ? List.of() : List.copyOf(cfg.allowedPaths());
        }

        @Override public HttpService fixedTarget() {
            V1TransportConfig cfg = transportConfig;
            if (cfg == null || cfg.allowedOrigins().size() != 1) return null;
            return HttpService.parse(cfg.allowedOrigins().iterator().next());
        }

        private V1TransportConfig requireValidatedConfig() {
            V1TransportConfig cfg = transportConfig;
            if (disposed || consentGate.isCleanupQuarantined()
                    || !consentGate.isListenerAuthorized() || repeaterAdapter == null
                    || cfg == null || cfg.allowedOrigins().size() != 1
                    || cfg.allowedMethods().isEmpty() || cfg.allowedPaths().isEmpty()) {
                throw new SecurityException(unavailableReason());
            }
            return cfg;
        }

        @Override public byte[] composeBoundedRequest(String method, String path) {
            capabilities.require(Capability.MANUAL_REPEATER);
            V1TransportConfig cfg = requireValidatedConfig();
            if (method == null || method.isBlank()) {
                throw new SecurityException("HTTP method is required for bounded V1 request composition.");
            }
            String normMethod = method.strip().toUpperCase(Locale.ROOT);
            if (!cfg.isMethodAllowed(normMethod)) {
                throw new SecurityException("HTTP method not permitted by V1 transport policy: " + method);
            }
            if (path == null || !path.startsWith("/") || path.startsWith("//") || !cfg.isPathAllowed(path)) {
                throw new SecurityException("Request path not permitted by V1 transport policy: " + path);
            }
            String approvedOrigin = cfg.allowedOrigins().iterator().next();
            HttpService approvedSvc = HttpService.parse(approvedOrigin);
            if (approvedSvc == null || approvedSvc.host() == null || approvedSvc.host().isBlank()) {
                throw new SecurityException("Configured V1 origin is invalid.");
            }
            String authority = approvedSvc.host() + ":" + approvedSvc.port();
            byte[] wire = new V1RestrictedHttpCodec.CanonicalRequest(normMethod, path, authority, approvedOrigin)
                    .canonicalWire()
                    .getBytes(StandardCharsets.US_ASCII);
            try {
                V1RestrictedHttpCodec.validateRepeaterRequestBytes(wire, approvedSvc, normMethod, path, cfg);
            } catch (V1RestrictedHttpCodec.HttpRejectException ex) {
                throw new SecurityException("Bounded V1 request failed wire codec validation: " + ex.getMessage(), ex);
            }
            return wire;
        }

        @Override public boolean permitsHandoff(HttpService svc, String method, String path) {
            if (!capabilities.has(Capability.MANUAL_REPEATER)) {
                return false;
            }
            V1TransportConfig cfg = transportConfig;
            if (disposed || consentGate.isCleanupQuarantined()
                    || !consentGate.isListenerAuthorized() || repeaterAdapter == null
                    || cfg == null || cfg.allowedOrigins().size() != 1
                    || cfg.allowedMethods().isEmpty() || cfg.allowedPaths().isEmpty()) {
                return false;
            }
            if (svc == null || svc.host() == null || svc.host().isBlank()) {
                return false;
            }
            String approvedOrigin = cfg.allowedOrigins().iterator().next();
            if (!approvedOrigin.equals(V1TransportConfig.canonicalOrigin(svc))) {
                return false;
            }
            if (method == null || method.isBlank()) {
                return false;
            }
            String normMethod = method.strip().toUpperCase(Locale.ROOT);
            if (!cfg.isMethodAllowed(normMethod)) {
                return false;
            }
            return path != null && path.startsWith("/") && !path.startsWith("//") && cfg.isPathAllowed(path);
        }

        @Override public CancelHandle send(SendRequest request, Consumer<SendOutcome> completion) {
            capabilities.require(Capability.MANUAL_REPEATER);
            if (disposed || consentGate.isCleanupQuarantined() || !consentGate.isListenerAuthorized()) {
                throw new SecurityException("Cannot send request before V1 listener authorization.");
            }
            V1RepeaterTransportAdapter adapter = repeaterAdapter;
            java.util.function.Supplier<V1ConsentGate.ConsentToken> supplier = tokenSupplier;
            if (adapter == null || supplier == null || transportConfig == null) {
                throw new SecurityException("Live network send is disabled in inert V1 Stage A profile.");
            }
            return adapter.send(supplier.get(), request, completion);
        }
    }

    private record OperationalPosture(
            String windowTitle,
            String sessionSummary,
            String telemetryStatus,
            String consentLabel,
            String taskTitle,
            String taskSubtitle,
            String taskStateLabel,
            String taskScopeLabel,
            String taskProfileBadge,
            EvidenceProvenance provenance,
            DashboardHost.TaskState taskState,
            String taskBadge,
            boolean taskActive,
            String listenerRowState,
            String listenerRowNote,
            String listenerBindingDetail,
            String protocolProfileDetail,
            String caCustodyRowNote,
            String detailHeading,
            String detailNote) {}

    private OperationalPosture deriveOperationalPosture() {
        V1ConsentGate.SessionSnapshot snap = consentGate.snapshot();
        boolean isDisposed = disposed;
        V1ListenerPolicy.RuntimeStatusSnapshot st = listenerActivator.statusSnapshot();
        V1TransportConfig cfg = transportConfig;
        String endpoint = (cfg != null) ? cfg.listenerCopy().interfaceLabel() : st.bindEndpoint();
        if (st.listenerActive() || !st.bindEndpoint().isEmpty()) {
            endpoint = st.bindEndpoint();
        }
        String proto = st.protocolProfile();
        if ((proto == null || proto.isEmpty() || "Stage A offline".equals(proto)) && cfg != null) {
            boolean https = cfg.allowedOrigins().stream().anyMatch(o -> o.startsWith("https://"));
            if (https) {
                proto = cfg.isTlsInterceptionEnabled() ? "HTTPS (Disposable CA)" : "HTTPS (Direct TLS)";
            } else {
                proto = "HTTP/1.1";
            }
        }
        boolean zeroVerified = st.verifiedZeroListeners();

        // 1. Cleanup Quarantined (highest precedence)
        if (snap.cleanupQuarantined()) {
            return new OperationalPosture(
                    "Axiom Suite · V1 Hardened Desktop (Cleanup Quarantined)",
                    zeroVerified
                            ? "Cleanup Quarantined · Fail-Closed (listener closed)"
                            : "Cleanup Quarantined · Fail-Closed (listener termination unverified)",
                    zeroVerified ? "V1 Quarantined · Fail-Closed" : "V1 Quarantined · Listener unverified",
                    "QUARANTINED (" + snap.state().name() + ")",
                    "V1 Workbench (Quarantined)",
                    "Teardown cleanup fault detected · Transport refused · Capabilities fail-closed",
                    "Quarantined · Fail-Closed",
                    "Transport refused",
                    "V1 Hardened Profile",
                    EvidenceProvenance.SYNTHETIC_TRANSPORT,
                    DashboardHost.TaskState.UNAVAILABLE,
                    "Quarantined",
                    false,
                    zeroVerified ? "Quarantined (listener closed)" : "Quarantined (handle unreleased)",
                    "Refuses reactivation until cleanup succeeds",
                    zeroVerified ? "Cleanup quarantined (listener closed)" : "Cleanup quarantined (handle unreleased)",
                    "Transport refused",
                    "Quarantined; SecretBackend required",
                    "Cleanup quarantine active",
                    "Prior cleanup failed; transport stays fail-closed.");
        }

        // 2. Closed Session
        if (snap.state() == V1ConsentGate.State.CLOSED || isDisposed) {
            String reason = snap.listenerFailed() ? "Listener failed" : "Closed";
            String summary = snap.listenerFailed() ? "Listener failed · Session Closed" : "Session Closed";
            return new OperationalPosture(
                    "Axiom Suite · V1 Hardened Desktop (" + summary + ")",
                    zeroVerified
                            ? summary + " · 0 active listeners (verified)"
                            : summary + " · Listener termination unverified",
                    zeroVerified
                            ? "V1 " + reason + " · 0 active listeners (verified)"
                            : "V1 " + reason + " · Listener unverified",
                    "CLOSED",
                    "V1 Hardened Workbench (" + reason + ")",
                    zeroVerified
                            ? "Session terminated · 0 active listeners verified"
                            : "Session closed · Physical listener termination unverified",
                    reason,
                    "No transport",
                    "V1 Hardened Profile",
                    EvidenceProvenance.SYNTHETIC_TRANSPORT,
                    snap.listenerFailed() ? DashboardHost.TaskState.UNAVAILABLE : DashboardHost.TaskState.FINISHED,
                    reason,
                    false,
                    zeroVerified ? "Closed (0 active listeners verified)" : "Closed (listener unverified)",
                    zeroVerified ? "Session closed and verified idle" : "Physical listener handle unverified",
                    zeroVerified ? "Closed (0 active listeners verified)" : "Closed (listener termination unverified)",
                    "No transport",
                    snap.listenerFailed() ? "Verify teardown" : "Cleared / inactive",
                    snap.listenerFailed() ? "Listener failed" : "Session closed",
                    zeroVerified ? "All listeners closed and verified." : "Gate closed; listener termination unverified.");
        }

        // 3. Active Authorized Transport (requires BOTH consent authorization AND verified open physical handle)
        if (snap.state() == V1ConsentGate.State.LISTENER_AUTHORIZED
                && !snap.authorizedListenerFingerprint().isEmpty()
                && st.listenerActive()
                && st.physicalHandleOpen()) {
            String originSuffix = st.approvedOrigin().isEmpty() ? "" : " · " + st.approvedOrigin();
            boolean disposableCa = proto.contains("Disposable CA");
            return new OperationalPosture(
                    "Axiom Suite · V1 Hardened Desktop (Active · " + proto + ")",
                    "Active (" + proto + ") · Listener " + endpoint,
                    "V1 Active (" + proto + ") · " + endpoint,
                    "LISTENER_AUTHORIZED",
                    "V1 Restricted Transport (" + proto + ")",
                    "Bounded loopback active (" + endpoint + ") · " + proto + originSuffix,
                    "Active · " + proto,
                    proto + originSuffix,
                    "V1 Restricted Profile",
                    EvidenceProvenance.SYNTHETIC_TRANSPORT,
                    DashboardHost.TaskState.RUNNING,
                    "Active · " + proto,
                    true,
                    "Active (" + endpoint + ")",
                    proto + originSuffix,
                    endpoint + " (active)",
                    proto + originSuffix,
                    disposableCa ? "Disposable lab CA active (in-memory backend)" : "Pinned fixture trust only (no proxy CA)",
                    "Active bounded transport",
                    "Admission, resource ceilings, and excluded engines enforced.");
        }

        // 4. Consented / authorized without verified active transport
        if (snap.state() == V1ConsentGate.State.PROJECT_CONSENTED
                || snap.state() == V1ConsentGate.State.LISTENER_AUTHORIZED) {
            String bindingMsg = zeroVerified ? endpoint + " (inactive)" : endpoint + " (unverified handle)";
            String configured = zeroVerified ? "Configured; listener stopped" : "Listener state unverified";
            return new OperationalPosture(
                    zeroVerified ? "Axiom Suite · V1 Hardened Desktop (Consented · Listener Inactive)"
                            : "Axiom Suite · V1 Hardened Desktop (Consented · Listener Unverified)",
                    zeroVerified
                            ? "Consent: " + snap.state().name() + " · Listener inactive"
                            : "Consent: " + snap.state().name() + " · Listener handle unreleased",
                    zeroVerified
                            ? "V1 Ready (" + snap.state().name() + ") · Listener inactive"
                            : "V1 " + snap.state().name() + " · Listener unverified",
                    snap.state().name(),
                    zeroVerified ? "V1 Hardened Workbench (Ready)"
                            : "V1 Hardened Workbench (Listener Unverified)",
                    zeroVerified ? "Project consent granted · Loopback listener inactive · Excluded subsystems disabled"
                            : "Project consent granted · Listener state unverified · Excluded subsystems disabled",
                    "Consent: " + snap.state().name(),
                    configured,
                    "V1 Hardened Profile",
                    EvidenceProvenance.SYNTHETIC_TRANSPORT,
                    DashboardHost.TaskState.PAUSED,
                    (zeroVerified ? "Ready · " : "Listener unverified · ") + snap.state().name(),
                    false,
                    zeroVerified ? "Inactive (" + endpoint + ")" : "Unverified (" + endpoint + ")",
                    zeroVerified ? "Configured (" + proto + "); listener stopped"
                            : "Listener termination unverified",
                    bindingMsg,
                    configured,
                    zeroVerified ? "SecretBackend required (inactive)"
                            : "SecretBackend required",
                    zeroVerified ? "Consented (listener inactive)"
                            : "Consented (listener unverified)",
                    zeroVerified ? "Physical listener is not open."
                            : "Physical listener closure has not been verified.");
        }

        // 5. Inert (APP_OPEN_INERT / UNINITIALIZED)
        return new OperationalPosture(
                zeroVerified ? "Axiom Suite · V1 Hardened Desktop (Inert / Offline)"
                        : "Axiom Suite · V1 Hardened Desktop (Inert / Listener unverified)",
                zeroVerified
                        ? "Consent: " + snap.state().name() + " · Loopback inactive"
                        : "Consent: " + snap.state().name() + " · Listener state unverified",
                zeroVerified
                        ? "V1 Inert (" + snap.state().name() + ") · No listeners"
                        : "V1 Inert (" + snap.state().name() + ") · Listener unverified",
                snap.state().name(),
                "V1 Hardened Workbench (Inert)",
                zeroVerified ? "Consent-gated startup · Loopback listener inactive · Excluded subsystems disabled"
                        : "Consent-gated startup · Listener state unverified · Excluded subsystems disabled",
                "Consent: " + snap.state().name(),
                zeroVerified ? "Stage A offline · No network transport" : "Listener state unverified",
                "V1 Hardened Profile",
                zeroVerified ? EvidenceProvenance.SYNTHETIC_FIXTURE : EvidenceProvenance.SYNTHETIC_TRANSPORT,
                DashboardHost.TaskState.PAUSED,
                "Inert · " + snap.state().name(),
                false,
                zeroVerified ? "Inactive (Loopback 127.0.0.1)" : "Unverified (Loopback 127.0.0.1)",
                zeroVerified ? "Stage A offline; RestApi excluded" : "Listener unverified; RestApi excluded",
                endpoint + (zeroVerified ? " (inactive)" : " (unverified)"),
                zeroVerified ? "Stage A offline" : "Listener state unverified",
                "SecretBackend required",
                zeroVerified ? "V1 Stage A inert offline mode" : "Inert · Listener unverified",
                "Capabilities enforced fail-closed.");
    }

    private final class V1DashboardHost implements DashboardHost {
        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public void onDashboardChanged(Runnable listener) { if (listener != null) dashboardListeners.add(listener); }
        @Override public boolean canOpenSummaryAction(String taskId) { return "v1-proxy".equals(taskId); }
        @Override public void onSummaryAction(String taskId) {
            if ("v1-proxy".equals(taskId)) shell.selectToolById("Proxy");
            else throw new SecurityException("Action unavailable in current V1 profile");
        }

        @Override public List<TaskDescriptor> tasks() {
            return List.of(taskFor(deriveOperationalPosture()));
        }

        private TaskDescriptor taskFor(OperationalPosture p) {
            return new TaskDescriptor(
                    "v1-proxy", 1, p.taskTitle(),
                    p.taskSubtitle(),
                    p.taskStateLabel(),
                    p.taskScopeLabel(), p.taskProfileBadge(),
                    p.taskState(), p.taskBadge(),
                    TaskCategory.LIVE_TASK, p.provenance(),
                    -1.0, false, false, false, false, 0, 0, 0, 0,
                    recordsCountLabel(),
                    "", "", "", false, p.taskActive(), null, null);
        }

        private String recordsCountLabel() {
            V1BoundedExchangeStore.Metrics m = exchangeStore.metrics();
            return m.currentRecords() + " bounded records (" + m.currentBytes() + " B)";
        }

        @Override public TaskDetailSnapshot detailFor(String taskId) {
            OperationalPosture p = deriveOperationalPosture();
            TaskDescriptor td = taskFor(p);
            List<Object[]> liveBoundaryRows = List.of(
                    new Object[]{"Startup consent gate", p.consentLabel(), "No service/listener before consent"},
                    new Object[]{"Proxy listener", p.listenerRowState(), p.listenerRowNote()},
                    new Object[]{"Scanner / Extensions / Chromium", "Excluded in V1", "Fail-closed at API and build boundary"},
                    new Object[]{"CA custody", p.caCustodyRowNote(), "No hardcoded keystore password"});
            SummaryTableData table = new SummaryTableData(
                    "V1 execution boundaries", "folder", "Open Proxy",
                    new String[]{"Control", "State", "Guarantee"},
                    new int[]{220, 170, 260}, liveBoundaryRows, List.of(),
                    "No boundaries", "");
            List<EventRow> evs = List.of(new EventRow("00:00:00", "Info", "V1ConsentGate",
                    "Posture: " + p.consentLabel() + " · " + p.listenerBindingDetail()));
            V1BoundedExchangeStore.Metrics m = exchangeStore.metrics();
            return new TaskDetailSnapshot(
                    td, table, "Profile posture", "",
                    List.of(
                            new KeyValue("Execution profile", ExecutionProfile.V1_DESKTOP.label()),
                            new KeyValue("Consent state", p.consentLabel()),
                            new KeyValue("Listener binding", p.listenerBindingDetail()),
                            new KeyValue("Protocol profile", p.protocolProfileDetail()),
                            new KeyValue("Excluded engines", "ZAP, Extensions, Scripts, Chromium, RestApi")),
                    false, false, "Session counters",
                    List.of(new KeyValue("Bounded records", m.currentRecords() + " / " + m.maxRecords())),
                    p.detailHeading(), p.detailNote(),
                    evs, false, false, null);
        }
    }

    private final class V1SettingsDialogHost implements SettingsDialogHost {
        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public String dialogTitle() { return "Axiom Suite Settings (V1 Hardened)"; }
        @Override public String unavailableReason() { return "Excluded or disabled in V1 hardened Stage A profile"; }

        @Override public List<PageSpec> pages() {
            List<PageSpec> out = new ArrayList<>();
            out.add(new PageSpec("User interface", "Appearance", ScopeKind.USER,
                    capabilities.has(Capability.APPEARANCE_SETTINGS), unavailableReason(),
                    () -> new AppearancePage(settingsHost, customThemesDir, capabilities)));
            out.add(new PageSpec("User interface", "Side panel", ScopeKind.USER,
                    capabilities.has(Capability.APPEARANCE_SETTINGS), unavailableReason(),
                    () -> SidePanelSettings.sidePanel(settings)));
            out.add(new PageSpec("Tools", "Proxy", ScopeKind.PROJECT, false, unavailableReason(), null));
            out.add(new PageSpec("Tools", "Repeater", ScopeKind.PROJECT, false, unavailableReason(), null));
            out.add(new PageSpec("Tools", "Browser", ScopeKind.USER, false, "Embedded Chromium excluded in V1", null));
            out.add(new PageSpec("Project", "Scope", ScopeKind.PROJECT, false, unavailableReason(), null));
            out.add(new PageSpec("Suite", "REST API", ScopeKind.USER, false, "RestApi excluded in V1", null));
            out.add(new PageSpec("Extensions", "Core extension settings", ScopeKind.USER, false, "Extensions/scripts excluded in V1", null));
            return out;
        }
    }

    private final class V1WorkbenchHost implements WorkbenchHost {
        private final Runnable onClose;

        V1WorkbenchHost(Runnable onClose) {
            this.onClose = onClose;
        }

        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public SettingsDialogHost settingsDialogHost() { return settingsDialogHost; }
        @Override public ExecutionProfile executionProfile() { return ExecutionProfile.V1_DESKTOP; }
        @Override public String windowTitle() { return deriveOperationalPosture().windowTitle(); }
        @Override public String sessionSummary() { return deriveOperationalPosture().sessionSummary(); }
        @Override public String unavailableReason() { return "Capability excluded or requires Stage B authorization"; }

        @Override public List<ToolDescriptor> tools() {
            List<ToolDescriptor> list = new ArrayList<>();
            for (String title : TOOLS) {
                switch (title) {
                    case "Dashboard" -> list.add(new ToolDescriptor("dashboard", title, true, "", dashboardView));
                    case "Target" -> list.add(new ToolDescriptor("target", title, true, "", targetView));
                    case "Proxy" -> list.add(new ToolDescriptor("proxy", title, true, "", proxyView));
                    case "Repeater" -> list.add(new ToolDescriptor("repeater", title, true, "", repeaterView));
                    default -> list.add(new ToolDescriptor(title.toLowerCase(java.util.Locale.ROOT), title,
                            false, "Excluded in V1 hardened profile", null));
                }
            }
            return list;
        }

        @Override public void openSettings(Window owner, String initialPath) {
            V1WorkbenchWindow.this.openSettings(initialPath);
        }

        @Override public void requestClose() {
            disposeInert();
            if (onClose != null) onClose.run();
        }

        @Override public TelemetrySnapshot readTelemetry() {
            Runtime vm = Runtime.getRuntime();
            long max = vm.maxMemory();
            long used = vm.totalMemory() - vm.freeMemory();
            double frac = max <= 0 ? 0.0 : (double) used / max;
            String label = "JVM heap: " + (used >> 20) + " / " + (max >> 20) + " MiB";
            OperationalPosture p = deriveOperationalPosture();
            return new TelemetrySnapshot(p.telemetryStatus(),
                    label, frac, label + " (JVM heap only)", true);
        }

        @Override public void onTelemetryChanged(Runnable listener) {
            if (listener != null) telemetryListeners.add(listener);
        }
    }
}
