package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.proxy.ProxyListener;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Theme;
import opensuite.ui.ThemeManager;
import opensuite.ui.ThemeProfile;
import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.RepeaterHost;
import opensuite.ui.api.WorkbenchHost;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.swing.SwingUtilities;
import java.io.EOFException;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Offline verification of Checkpoint B-2A.3:
 * Canonical HTTPS Repeater handoff/send correlation, UI freeze invariants,
 * truthful 5-state Dashboard/Workbench operational reporting, and
 * {@link V1OperationalEntryPoint#runStageB2Session} startup-failure cleanup.
 *
 * <p>Uses zero OS sockets, zero operational approvals, and headless Swing execution.
 */
public final class V1StageB2UiAndStateTest {

    private static final HttpService HTTPS_ORIGIN = new HttpService("127.0.0.1", 48171, true);
    private static final HttpService HTTP_ORIGIN = new HttpService("127.0.0.1", 48171, false);
    private static final SecureRandom RNG = new SecureRandom();

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public static void main(String[] args) {
        new V1StageB2UiAndStateTest().run();
        System.exit(Harness.report());
    }

    private void run() {
        Harness.suite("AX-V1-TRANSPORT-STAGE-B2A.3 canonical HTTPS UI, 5-state reporting, and session lifecycle");

        checkedTest("B2A3-01 Copy-only HTTPS handoff, scheme downgrade refusal, manual Send, and Swing correlation", () -> {
            X509Certificate fixtureCa = generateCaCert("CN=UI Handoff Fixture CA");
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa);
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticHttpsLabProfile(pin);

            Settings s = new Settings();
            V1DefaultAppearance.install(s, null);
            V1ConsentGate gate = new V1ConsentGate();
            V1WorkbenchWindow[] winRef = new V1WorkbenchWindow[1];
            try {
                onEdt(() -> winRef[0] = V1WorkbenchWindow.openInert(gate, s, null, List.of(), null, null));
                V1WorkbenchWindow win = winRef[0];

                // Canonical 9-tool layout & Slate Teal 13px/15px appearance preserved
                List<WorkbenchHost.ToolDescriptor> tools = win.workbenchHost().tools();
                Expect.equal(tools.size(), 9, "Canonical 9 horizontal tools preserved");
                Expect.equal(tools.get(0).title(), "Dashboard", "Tool 0");
                Expect.equal(tools.get(1).title(), "Target", "Tool 1");
                Expect.equal(tools.get(2).title(), "Proxy", "Tool 2");
                Expect.equal(tools.get(4).title(), "Repeater", "Tool 4");
                Expect.equal(tools.get(8).title(), "Extensions", "Tool 8");
                ThemeProfile activeTheme = ThemeManager.resolveV1StartupProfile(s, null);
                Expect.equal(activeTheme.id(), ThemeProfile.v1Default().id(), "Default V1 Slate Teal profile preserved");
                Expect.equal(Theme.FONT.getSize(), 13, "13px application typography preserved");
                Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "15px HTTP editor typography preserved");

                V1ConsentGate.ConsentToken projTok = gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
                Expect.isTrue(projTok != null && tok != null, "Consent tokens issued");

                Scope scope = new Scope();
                scope.includeSite(HTTPS_ORIGIN);
                V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
                V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
                win.exchangeStore().bindAdmission(admission);
                win.exchangeStore().bindSession(gate.gateId(), tok.sessionId());

                AtomicInteger dispatches = new AtomicInteger(0);
                V1RepeaterTransportAdapter adapter = new V1RepeaterTransportAdapter(admission, win.exchangeStore(), (r, req, cancel, cb) -> {
                    dispatches.incrementAndGet();
                    HttpClient.Result res = new HttpClient.Result();
                    res.response = new HttpMessage(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nSynthetic catalog"
                                    .getBytes(StandardCharsets.US_ASCII));
                    res.millis = 4L;
                    cb.accept(res);
                }, accountant);
                win.attachRepeaterTransport(adapter, () -> tok, cfg);

                // Verify permitsHandoff refuses plain http:// scheme downgrade in HTTPS profile
                Expect.isFalse(win.repeaterView().host().permitsHandoff(HTTP_ORIGIN, "GET", "/catalog"),
                        "HTTPS Repeater host refuses http:// scheme downgrade");
                Expect.isTrue(win.repeaterView().host().permitsHandoff(HTTPS_ORIGIN, "GET", "/catalog"),
                        "HTTPS Repeater host permits exact https://127.0.0.1:48171 GET /catalog");

                // Seed https://127.0.0.1:48171 GET /catalog into shared store
                byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII);
                byte[] respBytes = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nhistory"
                        .getBytes(StandardCharsets.US_ASCII);
                win.exchangeStore().publish(
                        gate.gateId(), tok.sessionId(), tok.epoch(),
                        V1BoundedExchangeStore.Provenance.V1_PROXY,
                        V1BoundedExchangeStore.Disposition.COMPLETE, 48172, HTTPS_ORIGIN,
                        new HttpMessage(reqBytes), new HttpMessage(respBytes), "");

                // Copy-only Target HistoryMenu -> Send to Repeater (zero dispatches)
                onEdt(() -> {
                    win.shell().setSize(1366, 768);
                    win.shell().setVisible(true);
                    win.shell().validate();
                });
                onEdt(() -> V1StageB2Controls.performTargetCatalogHandoff(win, win.exchangeStore()));
                Expect.equal(dispatches.get(), 0, "HTTPS Send to Repeater handoff is strictly copy-only");

                // Bounded request editor: raw text editing disabled, explicit manual Send dispatches once
                onEdt(() -> {
                    var tab = win.repeaterView().selectedTab();
                    Expect.isFalse(tab.requestEditor().prettyPane().isEditable(), "Bounded Repeater disables raw request editing");
                    tab.sendButton().doClick(0);
                });
                V1StageB2Controls.waitForRepeaterCompletion(win, 3000L);
                Expect.equal(dispatches.get(), 1, "Manual Send dispatched exactly once");
                Expect.equal(win.exchangeStore().metrics().currentRecords(), 2, "Manual Send published V1_REPEATER record");
                Expect.equal(win.exchangeStore().entriesSnapshot().get(1).provenance(),
                        V1BoundedExchangeStore.Provenance.V1_REPEATER, "Recorded provenance V1_REPEATER");
                onEdt(() -> {
                    String pretty = win.repeaterView().selectedTab().responseEditor().prettyPane().getText();
                    Expect.isTrue(pretty.contains("Synthetic catalog"), "Swing completion updated response pane: " + pretty);
                });

                gate.cancelOrClose("test cleanup");
                Expect.isTrue(accountant.verifyZeroLeaks(), "Zero accountant leaks after B2A3-01");
            } finally {
                if (winRef[0] != null) {
                    onEdt(() -> winRef[0].disposeInert());
                }
            }
        });

        checkedTest("B2A3-02 Truthful 5-state Dashboard/Workbench reporting distinguishes consent vs physical listener and quarantine", () -> {
            X509Certificate fixtureCa = generateCaCert("CN=State Reporting Fixture CA");
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa);
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticHttpsLabProfile(pin);

            Settings s = new Settings();
            V1DefaultAppearance.install(s, null);
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();

            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindAdmission(admission);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            AtomicBoolean handleOpen = new AtomicBoolean(false);
            AtomicBoolean throwOnClose = new AtomicBoolean(false);
            V1LoopbackProxyAdapter.LoopbackSocketDriver mockDriver = new V1LoopbackProxyAdapter.LoopbackSocketDriver() {
                @Override
                public V1LoopbackProxyAdapter.DriverHandle bindLoopback(String host, int port, V1TransportConfig config) {
                    handleOpen.set(true);
                    return new V1LoopbackProxyAdapter.DriverHandle() {
                        @Override public void close() {
                            if (throwOnClose.get()) {
                                throw new IllegalStateException("Simulated socket close failure");
                            }
                            handleOpen.set(false);
                        }
                        @Override public boolean isOpen() { return handleOpen.get(); }
                    };
                }
                @Override
                public HttpClient.Result forward(V1TransportAdmission.AdmissionReceipt r, HttpMessage req, HttpClient.Cancel c) {
                    throw new UnsupportedOperationException();
                }
            };
            V1LoopbackProxyAdapter proxyAdapter = new V1LoopbackProxyAdapter(admission, store, mockDriver, accountant);

            V1WorkbenchWindow[] winRef = new V1WorkbenchWindow[1];
            AtomicInteger telemetryUpdates = new AtomicInteger(0);
            AtomicInteger dashboardUpdates = new AtomicInteger(0);
            try {
                onEdt(() -> {
                    winRef[0] = V1WorkbenchWindow.openWithPreboundGate(gate, s, null, List.of(), proxyAdapter, store, null);
                    winRef[0].shell().setSize(1366, 768);
                    winRef[0].shell().setVisible(true);
                    winRef[0].workbenchHost().onTelemetryChanged(telemetryUpdates::incrementAndGet);
                    winRef[0].dashboardHost().onDashboardChanged(dashboardUpdates::incrementAndGet);
                });
                V1WorkbenchWindow win = winRef[0];

                // State 1: Inert
                assertPosture(win, "Inert / Offline", "Loopback inactive", "No listeners",
                        DashboardHost.TaskState.PAUSED, "(inactive)");
                assertDashboardBadge(win, true);

                // State 2a: Consented, listener inactive
                gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                assertPosture(win, "Consented · Listener Inactive", "Listener inactive", "Listener inactive",
                        DashboardHost.TaskState.PAUSED, "(inactive)");
                assertDashboardBadge(win, false);

                // State 2b: Authorized at gate, BEFORE proxyAdapter.activate() -> MUST NOT say Active!
                V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
                assertPosture(win, "Consented · Listener Inactive", "Listener inactive", "Listener inactive",
                        DashboardHost.TaskState.PAUSED, "(inactive)");
                Expect.isFalse(win.workbenchHost().sessionSummary().contains("Active ("),
                        "Gate authorization alone never claims Active listener");
                assertDashboardBadge(win, false);

                // State 3: Physically activated -> Active (HTTPS (Disposable CA))
                proxyAdapter.activate(cfg.listenerCopy(), gate, tok);
                onEdt(() -> {}); // drain queued invokeLater UI listener notifications
                assertPosture(win, "Active · HTTPS (Disposable CA)", "Active (HTTPS (Disposable CA)) · Listener 127.0.0.1:48172",
                        "V1 Active (HTTPS (Disposable CA))", DashboardHost.TaskState.RUNNING, "127.0.0.1:48172 (active)");
                Expect.isTrue(telemetryUpdates.get() > 0 && dashboardUpdates.get() > 0, "Activation notified UI listeners");

                // Verify live boundary rows mention disposable lab CA (no static Stage A strings)
                DashboardHost.TaskDetailSnapshot activeDetail = win.dashboardHost().detailFor("v1-proxy");
                boolean sawDisposableCa = activeDetail.leftTable().rows().stream()
                        .anyMatch(row -> String.valueOf(row[1]).contains("Disposable lab CA active"));
                Expect.isTrue(sawDisposableCa, "Active detail boundary rows report Disposable lab CA active");
                assertDashboardBadge(win, false);

                // State 4: Cleanup quarantine with unreleased open handle
                throwOnClose.set(true);
                try {
                    gate.revokeListener();
                    Expect.isTrue(false, "Expected CleanupException on failed DriverHandle close");
                } catch (V1ConsentGate.CleanupException expected) {
                    Expect.isTrue(gate.isCleanupQuarantined(), "Gate entered cleanup quarantine");
                }
                assertPosture(win, "Cleanup Quarantined", "unverified", "unverified",
                        DashboardHost.TaskState.UNAVAILABLE, "unreleased");
                // Critically: must NEVER claim 0 active listeners or No listeners while handle is unreleased
                Expect.isFalse(win.workbenchHost().sessionSummary().contains("0 active"), "Quarantined unverified never claims 0 active");
                Expect.isFalse(win.workbenchHost().readTelemetry().statusText().contains("No listeners"),
                        "Quarantined unverified never claims No listeners");
                assertDashboardBadge(win, false);

                // State 5a: Retry succeeds -> Closed cleanly -> verified 0 active listeners
                throwOnClose.set(false);
                gate.retryPendingCleanup();
                gate.cancelOrClose("clean test end");
                assertPosture(win, "Session Closed", "0 active listeners (verified)", "0 active listeners (verified)",
                        DashboardHost.TaskState.FINISHED, "0 active listeners verified");
                assertDashboardBadge(win, false);

                // State 5b: Separate gate/window closed while custom activator still has unreleased handle
                V1ConsentGate unverifiedGate = new V1ConsentGate();
                unverifiedGate.openApplicationInert();
                V1ListenerPolicy.ListenerActivator stuckActivator = new V1ListenerPolicy.ListenerActivator() {
                    @Override public void activate(ProxyListener l, V1ConsentGate g, V1ConsentGate.ConsentToken t) {}
                    @Override public void deactivate() {}
                    @Override public boolean isActive() { return false; }
                    @Override public V1ListenerPolicy.RuntimeStatusSnapshot statusSnapshot() {
                        return new V1ListenerPolicy.RuntimeStatusSnapshot(false, true, true, "127.0.0.1:48172", "HTTP/1.1", "");
                    }
                };
                V1WorkbenchWindow[] win2 = new V1WorkbenchWindow[1];
                try {
                    onEdt(() -> win2[0] = V1WorkbenchWindow.openInert(unverifiedGate, s, null, List.of(), stuckActivator, null));
                    assertDashboardBadge(win2[0], false);
                    unverifiedGate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                    assertPosture(win2[0], "Consented · Listener Unverified", "handle unreleased",
                            "Listener unverified", DashboardHost.TaskState.PAUSED, "unverified handle");
                    assertDashboardBadge(win2[0], false);
                    var pending = win2[0].dashboardHost().detailFor("v1-proxy");
                    Expect.isTrue(pending.task().description().contains("unverified"),
                            "Consent alone cannot establish listener closure");
                    Expect.isTrue(pending.task().configuration().contains("unverified"),
                            "Configuration must not report a stopped listener with an open handle");
                    unverifiedGate.cancelOrClose("close with stuck physical handle");
                    Expect.isTrue(win2[0].workbenchHost().sessionSummary().contains("unverified"),
                            "Closed gate with unreleased physical handle reports unverified: " + win2[0].workbenchHost().sessionSummary());
                    Expect.isFalse(win2[0].workbenchHost().sessionSummary().contains("0 active listeners"),
                            "Closed gate with unreleased handle never reports 0 active listeners");
                    assertDashboardBadge(win2[0], false);
                } finally {
                    if (win2[0] != null) onEdt(() -> win2[0].disposeInert());
                }
            } finally {
                if (winRef[0] != null) {
                    onEdt(() -> winRef[0].disposeInert());
                }
            }
        });

        checkedTest("B2A3-03 V1OperationalEntryPoint.runStageB2Session cleans up disposable CA on startup failure and normal close", () -> {
            X509Certificate fixtureCa = generateCaCert("CN=EntryPoint Stage B2 Fixture CA");
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(fixtureCa, pin);
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticHttpsLabProfile(pin);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);

            Settings s = new Settings();
            V1DefaultAppearance.install(s, null);
            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);

            Path root = Files.createTempDirectory("ax-b2a3-entrypoint");
            try {
                // 3a: Startup failure inside windowLauncher must delete disposable CA dir, store, lock, and PEM
                Path failCaDir = root.resolve("fail-ca");
                Path failCaPem = root.resolve("fail-proxy-ca.pem");
                AtomicReference<V1CertificateCustody> failCustodyRef = new AtomicReference<>();
                BlockingQueue<V1RestrictedHttpTransport.WireChannel> emptyQueue = new LinkedBlockingQueue<>();
                V1RestrictedHttpTransport.WireChannelFactory noopFactory = inertFactory(emptyQueue);

                boolean threw = false;
                try {
                    V1OperationalEntryPoint.runStageB2Session(
                            grant, cfg, scope, s, noopFactory, trustPolicy, failCaDir, failCaPem,
                            (g, st, proxy, rep, store, tok, c, onClose) -> {
                                throw new IllegalStateException("Simulated Swing startup failure");
                            },
                            failCustodyRef::set, new CountDownLatch(1), false);
                } catch (IllegalStateException expected) {
                    threw = expected.getMessage().contains("Simulated Swing startup failure");
                }
                Expect.isTrue(threw, "Startup failure propagated cleanly");
                V1CertificateCustody failCustody = failCustodyRef.get();
                Expect.isTrue(failCustody != null && failCustody.isTearingDown() && failCustody.activeAuthority() == null,
                        "Disposable CA tore down cleanly after startup failure");
                Expect.isFalse(Files.exists(failCaPem), "Exported proxy CA PEM deleted on startup failure");
                Expect.isFalse(Files.exists(failCaDir), "Disposable CA directory deleted on startup failure");

                // 3b: Normal lifecycle launch -> Active HTTPS state verified -> clean stop destroys CA material
                Path okCaDir = root.resolve("ok-ca");
                Path okCaPem = root.resolve("ok-proxy-ca.pem");
                AtomicReference<V1CertificateCustody> okCustodyRef = new AtomicReference<>();
                CountDownLatch stop = new CountDownLatch(1);
                V1OperationalEntryPoint.runStageB2Session(
                        grant, cfg, scope, s, noopFactory, trustPolicy, okCaDir, okCaPem,
                        (g, st, proxy, rep, store, tok, c, onClose) -> {
                            V1WorkbenchWindow[] ref = new V1WorkbenchWindow[1];
                            onEdt(() -> {
                                ref[0] = V1WorkbenchWindow.openWithPreboundGate(g, st, null, List.of(), proxy, store, onClose);
                                ref[0].attachRepeaterTransport(rep, () -> tok, c);
                            });
                            Expect.isTrue(Files.exists(okCaPem) && Files.exists(okCustodyRef.get().storePath()),
                                    "Disposable CA store and exported PEM present while active");
                            Expect.isTrue(ref[0].workbenchHost().windowTitle().contains("Active · HTTPS (Disposable CA)"),
                                    "Operational launcher window shows Active · HTTPS (Disposable CA): " + ref[0].workbenchHost().windowTitle());
                            stop.countDown();
                            return ref[0];
                        },
                        okCustodyRef::set, stop, false);
                Expect.isTrue(okCustodyRef.get().isTearingDown() && okCustodyRef.get().activeAuthority() == null,
                        "Normal close tore down disposable CA");
                Expect.isFalse(Files.exists(okCaPem), "Exported proxy CA PEM deleted on normal stop");
                Expect.isFalse(Files.exists(okCaDir), "Disposable CA dir deleted on normal stop");
            } finally {
                deleteTree(root);
            }
        });

        checkedTest("B2E-08 failed HTTPS acceptor updates the dashboard and tears down disposable custody", () -> {
            X509Certificate ca = generateCaCert("CN=Offline listener lifecycle");
            String pin = V1TlsTrustPolicy.sha256DerHex(ca);
            var settings = new Settings();
            V1DefaultAppearance.install(settings, null);
            var scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            var stop = new CountDownLatch(1);
            var listener = new V1ListenerFailureTest.Listener();
            var custody = new AtomicReference<V1CertificateCustody>();
            var proxyRef = new AtomicReference<V1LoopbackProxyAdapter>();
            var root = Files.createTempDirectory("ax-b2e-");
            Path dir = root.resolve("ca"), pem = root.resolve("proxy.pem");
            try {
                try {
                    V1OperationalEntryPoint.runStageB2Session(
                            V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin),
                            V1TransportConfig.restrictedSyntheticHttpsLabProfile(pin), scope, settings, listener,
                            V1TlsTrustPolicy.fromPinnedCertificate(ca, pin), dir, pem,
                            (gate, s, proxy, rep, store, token, cfg, close) -> {
                                proxyRef.set(proxy);
                                var win = V1OperationalEntryPoint.canonicalWindowLauncher()
                                        .launch(gate, s, proxy, rep, store, token, cfg, close);
                                Expect.isTrue(win.workbenchHost().windowTitle().contains("Active · HTTPS"), "Active before fault");
                                listener.fail();
                                Expect.equal(stop.getCount(), 0L, "Stop signaled during window launch");
                                assertPosture(win, "Listener failed", "termination unverified", "Listener failed",
                                        DashboardHost.TaskState.UNAVAILABLE, "termination unverified");
                                assertDashboardBadge(win, false);
                                Expect.isFalse(proxy.statusSnapshot().verifiedZeroListeners(), "No false zero");
                                Expect.isFalse(gate.isListenerAuthorized(), "Consent invalidated before cleanup");
                                return win;
                            }, custody::set, stop, false);
                    throw new AssertionError("Session must fail");
                } catch (IllegalStateException ex) {
                    Expect.isTrue(ex.getMessage().contains("acceptor terminated"), "Session failure reported");
                }
                Expect.isTrue(proxyRef.get().statusSnapshot().verifiedZeroListeners(), "Listener released");
                Expect.isTrue(custody.get().isTearingDown() && custody.get().activeAuthority() == null, "CA disposed");
                Expect.isFalse(Files.exists(dir) || Files.exists(pem), "No residual CA material");
            } finally { deleteTree(root); }
        });
    }

    // Inspect the actual labels following normal lifecycle notifications, before using search
    // (which rebuilds the cards and could otherwise hide a missed refresh).
    private static void assertDashboardBadge(V1WorkbenchWindow win, boolean offline) throws Exception {
        onEdt(() -> {
            var view = win.dashboardView();
            String expected = offline ? "Synthetic fixture · Offline" : "Synthetic fixture";
            for (int width : new int[]{1366, 1920}) {
                win.shell().setSize(width, width == 1366 ? 768 : 1080);
                win.shell().validate();
                Expect.equal(view.provenanceLabel().getText(), expected, "Dashboard banner at " + width);
                Expect.equal(view.visibleTaskCards().size(), 1, "One synthetic task");
                var card = view.visibleTaskCards().getFirst();
                Expect.isTrue(hasBadge(card, expected), "Dashboard card at " + width);
                Expect.isTrue(card.descriptor().provenance().isSynthetic(), "Preserve synthetic provenance");
                Expect.equal(card.descriptor().state(), win.dashboardHost().tasks().getFirst().state(),
                        "Card follows the current listener posture");
            }
            try {
                view.taskSearchField().setText("offline");
                Expect.equal(view.visibleTaskCards().size(), offline ? 1 : 0, "Offline filter");
                view.taskSearchField().setText("synthetic fixture");
                Expect.equal(view.visibleTaskCards().size(), 1, "Synthetic filter");
            } finally {
                view.taskSearchField().setText("");
            }
        });
    }

    private static boolean hasBadge(java.awt.Container parent, String text) {
        for (var child : parent.getComponents()) {
            if (child instanceof javax.swing.JLabel label && text.equals(label.getText())) return true;
            if (child instanceof java.awt.Container nested && hasBadge(nested, text)) return true;
        }
        return false;
    }

    private static void assertPosture(
            V1WorkbenchWindow win,
            String titleSub,
            String summarySub,
            String telemetrySub,
            DashboardHost.TaskState expectedState,
            String bindingSub) throws Exception {
        onEdt(() -> {});
        Expect.isTrue(win.shell().getTitle().contains(titleSub),
                "Live JFrame title mismatch (" + titleSub + "): " + win.shell().getTitle());
        Expect.isTrue(win.workbenchHost().windowTitle().contains(titleSub),
                "Title mismatch (" + titleSub + "): " + win.workbenchHost().windowTitle());
        Expect.isTrue(win.workbenchHost().sessionSummary().contains(summarySub),
                "Session summary mismatch (" + summarySub + "): " + win.workbenchHost().sessionSummary());
        String tel = win.workbenchHost().readTelemetry().statusText();
        Expect.isTrue(tel.contains(telemetrySub), "Telemetry mismatch (" + telemetrySub + "): " + tel);
        DashboardHost.TaskDescriptor task = win.dashboardHost().tasks().get(0);
        Expect.equal(task.state(), expectedState, "Task state mismatch");
        DashboardHost.TaskDetailSnapshot detail = win.dashboardHost().detailFor("v1-proxy");
        boolean foundBinding = detail.configRows().stream()
                .anyMatch(kv -> "Listener binding".equals(kv.label()) && kv.value().contains(bindingSub));
        Expect.isTrue(foundBinding, "Listener binding detail mismatch (" + bindingSub + "): " + detail.configRows());
    }

    private static V1RestrictedHttpTransport.WireChannelFactory inertFactory(
            BlockingQueue<V1RestrictedHttpTransport.WireChannel> queue) {
        return new V1RestrictedHttpTransport.WireChannelFactory() {
            @Override
            public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                AtomicBoolean closed = new AtomicBoolean(false);
                return new V1RestrictedHttpTransport.WireListener() {
                    @Override public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                        if (closed.get()) throw new EOFException("closed");
                        try {
                            queue.take();
                            throw new EOFException("closed");
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            throw new EOFException("interrupted");
                        }
                    }
                    @Override public boolean isClosed() { return closed.get(); }
                    @Override public void close() {
                        closed.set(true);
                        queue.offer(new V1RestrictedHttpTransport.WireChannel() {
                            @Override public java.io.InputStream input() { return java.io.InputStream.nullInputStream(); }
                            @Override public java.io.OutputStream output() { return java.io.OutputStream.nullOutputStream(); }
                            @Override public void setTimeoutMs(int t) {}
                            @Override public boolean isClosed() { return true; }
                            @Override public void close() {}
                        });
                    }
                };
            }
            @Override
            public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(HttpService o, int ct, int rt) throws IOException {
                throw new EOFException("inert");
            }
        };
    }

    private static X509Certificate generateCaCert(String dn) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        Date from = new Date(now - 3600_000L);
        Date to = new Date(now + 24L * 3600_000L);
        X500Name name = new X500Name(dn);
        BigInteger serial = new BigInteger(128, RNG).abs().max(BigInteger.ONE);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, serial, from, to, name, kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kp.getPublic()));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(kp.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(signer));
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void checkedTest(String name, ThrowingRunnable r) {
        Harness.test(name, () -> {
            try {
                r.run();
            } catch (RuntimeException re) {
                throw re;
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }

    private static void onEdt(Runnable r) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            r.run();
        } else {
            try {
                SwingUtilities.invokeAndWait(r);
            } catch (java.lang.reflect.InvocationTargetException failure) {
                if (failure.getCause() instanceof AssertionError assertion) throw assertion;
                throw failure;
            }
        }
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var s = Files.walk(root)) {
            for (Path p : s.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }
}
