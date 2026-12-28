package opensuite.v1;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.HttpRecord;

import javax.swing.SwingUtilities;
import java.awt.Dimension;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Offline Swing EDT integration test exercising the real {@link V1StageB1Controls}
 * canonical Target-to-Repeater handoff and manual Repeater send against the actual
 * 553-class {@code v1-runtime} with inert {@link V1RestrictedHttpTransport.WireChannelFactory} doubles.
 */
public final class V1HandoffHarnessTest {

    private static final HttpService LAB_ORIGIN = new HttpService("127.0.0.1", 48171, false);

    public static void main(String[] args) {
        new V1HandoffHarnessTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("AX-V1-TRANSPORT-STAGE-B1-REPEATER-FIX Swing EDT canonical handoff and bounded host");

        Harness.test("Positive: attachRepeaterTransport converts starter tab, HistoryMenu Send to Repeater is copy-only, newBlankTab & dropdowns compose without send, manual Send dispatches", () -> {
            runWithWindow(true, (win, store, outboundCalls) -> {
                SwingUtilities.invokeAndWait(() -> {
                    var starter = win.repeaterView().selectedTab();
                    Expect.isTrue(starter != null, "Starter tab present");
                    Expect.isTrue(starter.methodCombo() != null && starter.pathCombo() != null,
                            "attachRepeaterTransport rebuilt starter tab with bounded method/path controls");
                    Expect.equal(0, outboundCalls.get(), "Starter rebuild must not dispatch");
                });

                SwingUtilities.invokeAndWait(() -> V1StageB1Controls.performTargetCatalogHandoff(win, store));
                Expect.equal(0, outboundCalls.get(), "Send to Repeater must not trigger outbound transport");

                SwingUtilities.invokeAndWait(() -> {
                    var blank = win.repeaterView().newBlankTab();
                    Expect.isTrue(blank.methodCombo() != null && blank.pathCombo() != null,
                            "Blank tab runs in bounded mode");
                    blank.methodCombo().setSelectedItem("HEAD");
                    blank.pathCombo().setSelectedItem("/status");
                    String blankWire = new String(blank.requestEditor().bytes(), StandardCharsets.US_ASCII);
                    Expect.equal("HEAD /status HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n",
                            blankWire, "Bounded blank tab method/path dropdown change composed canonical HTTP/1.1 wire");
                    Expect.isTrue(blank.requestEditor().prettyPane().getText().contains("/status"),
                            "Bounded blank tab request editor rendered updated /status request");
                    Expect.equal(2, win.repeaterView().openTabs().size(), "Handoff tab + blank tab open");
                    win.repeaterView().tabsPane().setSelectedIndex(0);
                });
                Expect.equal(0, outboundCalls.get(), "Blank tab and bounded dropdown changes must not trigger outbound transport");

                SwingUtilities.invokeAndWait(() -> {
                    var tab = win.repeaterView().selectedTab();
                    tab.methodCombo().setSelectedItem("GET");
                    tab.pathCombo().setSelectedItem("/catalog");
                    tab.sendButton().doClick(0);
                });
                V1StageB1Controls.waitForRepeaterCompletion(win, 3000L);
                Expect.equal(1, outboundCalls.get(), "Manual Send reached inert transport exactly once");

                String[] actualResp = new String[1];
                SwingUtilities.invokeAndWait(() -> actualResp[0] = win.repeaterView().selectedTab().responseEditor().prettyPane().getText());
                Expect.isTrue(actualResp[0].contains("Synthetic catalog"), "Repeater tab received synthetic catalog response");
                Expect.equal(4, store.metrics().currentRecords(), "Store holds 3 proxy + 1 repeater record");
                Expect.equal(V1BoundedExchangeStore.Provenance.V1_REPEATER, store.entriesSnapshot().get(3).provenance(), "4th record has V1 Repeater provenance");
            });
        });

        Harness.test("Negative: Missing GET /catalog in Target table fails closed", () -> {
            runWithWindow(false, (win, store, outboundCalls) -> {
                try {
                    SwingUtilities.invokeAndWait(() -> V1StageB1Controls.performTargetCatalogHandoff(win, store));
                    throw new AssertionError("Expected InvocationTargetException when GET /catalog is absent");
                } catch (java.lang.reflect.InvocationTargetException ite) {
                    Expect.isTrue(ite.getCause() instanceof IllegalStateException, "Cause is IllegalStateException");
                    Expect.isTrue(ite.getCause().getMessage().contains("GET /catalog"), "Message cites missing GET /catalog");
                }
                Expect.equal(0, outboundCalls.get(), "No outbound dispatch on failed handoff");
            });
        });

        Harness.test("Negative: V1RepeaterHost rejects invalid destinations, methods, paths, missing config, and inert or revoked sessions", () -> {
            Settings settings = new Settings();
            V1DefaultAppearance.install(settings, null);
            V1ConsentGate inertGate = new V1ConsentGate();
            V1WorkbenchWindow[] inertRef = new V1WorkbenchWindow[1];
            try {
                SwingUtilities.invokeAndWait(() -> inertRef[0] = V1WorkbenchWindow.openInert(
                        inertGate, settings, null, List.of(), null, null));
                var inertHost = inertRef[0].repeaterView().host();
                Expect.isFalse(inertHost.sessionActive(), "Inert window session is inactive");
                Expect.isFalse(inertHost.permitsHandoff(LAB_ORIGIN, "GET", "/catalog"), "Inert window rejects handoff");
                expectSecurity(() -> inertHost.composeBoundedRequest("GET", "/catalog"), "Inert window refuses request composition");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                try {
                    SwingUtilities.invokeAndWait(() -> { if (inertRef[0] != null) inertRef[0].disposeInert(); });
                } catch (Exception ignored) {}
            }

            runWithWindow(true, (win, store, outboundCalls) -> {
                var host = win.repeaterView().host();
                Expect.isTrue(host.permitsHandoff(LAB_ORIGIN, "GET", "/catalog"), "Exact approved GET /catalog permitted");
                Expect.isTrue(host.permitsHandoff(LAB_ORIGIN, "HEAD", "/status"), "Exact approved HEAD /status permitted");
                Expect.equal(
                        "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n",
                        new String(host.composeBoundedRequest("GET", "/catalog"), StandardCharsets.US_ASCII),
                        "composeBoundedRequest returns exact canonical HTTP/1.1 bytes");

                Expect.isFalse(host.permitsHandoff(null, "GET", "/catalog"), "Null service rejected");
                Expect.isFalse(host.permitsHandoff(new HttpService("127.0.0.1", 9999, false), "GET", "/catalog"), "Wrong port rejected");
                Expect.isFalse(host.permitsHandoff(new HttpService("127.0.0.1", 48171, true), "GET", "/catalog"), "HTTPS mismatch rejected");
                Expect.isFalse(host.permitsHandoff(new HttpService("example.com", 80, false), "GET", "/catalog"), "Foreign host rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "POST", "/catalog"), "POST handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "CONNECT", "/catalog"), "CONNECT handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "TRACE", "/catalog"), "TRACE handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "", "/catalog"), "Blank method handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, null, "/catalog"), "Null method handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "GET", "/admin"), "Disallowed path handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "GET", "//other"), "Double-slash path handoff rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "GET", "/catalog?x=1"), "Unstripped query path rejected");
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "GET", null), "Null path rejected");

                expectSecurity(() -> host.composeBoundedRequest("POST", "/catalog"), "POST composition rejected");
                expectSecurity(() -> host.composeBoundedRequest("CONNECT", "/catalog"), "CONNECT composition rejected");
                expectSecurity(() -> host.composeBoundedRequest("TRACE", "/catalog"), "TRACE composition rejected");
                expectSecurity(() -> host.composeBoundedRequest(" ", "/catalog"), "Blank method composition rejected");
                expectSecurity(() -> host.composeBoundedRequest("GET", "/admin"), "Disallowed path composition rejected");
                expectSecurity(() -> host.composeBoundedRequest("GET", "//other"), "Double-slash path composition rejected");
                expectSecurity(() -> host.composeBoundedRequest("GET", "/catalog?x=1"), "Query injection path composition rejected");
                expectSecurity(() -> host.composeBoundedRequest("GET", null), "Null path composition rejected");

                // Empty allowlist profile must never permit handoff or compose
                V1TransportConfig emptyCfg = V1TransportConfig.defaultSyntheticProfile();
                V1ConsentGate emptyGate = new V1ConsentGate();
                emptyGate.openApplicationInert();
                emptyGate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                V1ConsentGate.ConsentToken emptyTok = emptyGate.authorizeListener(emptyCfg.listenerCopy(), emptyCfg.configFingerprint(), true);
                V1WorkbenchWindow[] emptyWinRef = new V1WorkbenchWindow[1];
                try {
                    V1TransportAdmission emptyAdm = new V1TransportAdmission(emptyGate, emptyCfg, new Scope(), new Settings());
                    V1ResourceAccountant emptyAcc = new V1ResourceAccountant(emptyCfg);
                    V1RepeaterTransportAdapter emptyRep = new V1RepeaterTransportAdapter(emptyAdm, store, (r, req, c, cb) -> {}, emptyAcc);
                    SwingUtilities.invokeAndWait(() -> {
                        emptyWinRef[0] = V1WorkbenchWindow.openWithPreboundGate(emptyGate, new Settings(), null, List.of(), null, store, () -> {});
                        emptyWinRef[0].attachRepeaterTransport(emptyRep, () -> emptyTok, emptyCfg);
                    });
                    var emptyHost = emptyWinRef[0].repeaterView().host();
                    Expect.isFalse(emptyHost.permitsHandoff(LAB_ORIGIN, "GET", "/catalog"), "Empty allowlist profile rejects handoff");
                    expectSecurity(() -> emptyHost.composeBoundedRequest("GET", "/catalog"), "Empty allowlist profile refuses compose");
                } finally {
                    SwingUtilities.invokeAndWait(() -> { if (emptyWinRef[0] != null) emptyWinRef[0].disposeInert(); });
                }

                // Disposal immediately revokes bounded composition and handoff
                SwingUtilities.invokeAndWait(win::disposeInert);
                Expect.isFalse(host.permitsHandoff(LAB_ORIGIN, "GET", "/catalog"), "Disposed window rejects handoff");
                expectSecurity(() -> host.composeBoundedRequest("GET", "/catalog"), "Disposed window refuses compose");
                Expect.equal(0, outboundCalls.get(), "Negative controls produced zero outbound calls");
            });
        });
    }

    private static void expectSecurity(Runnable action, String message) {
        try {
            action.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected SecurityException: " + message);
    }

    @FunctionalInterface
    private interface WindowScenario {
        void accept(V1WorkbenchWindow win, V1BoundedExchangeStore store, AtomicInteger outboundCalls) throws Exception;
    }

    private static void runWithWindow(boolean includeCatalog, WindowScenario scenario) {
        try {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken token = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            Settings settings = new Settings();
            V1DefaultAppearance.install(settings, null);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, settings);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindAdmission(admission);
            store.bindSession(gate.gateId(), token.sessionId());
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            AtomicInteger outboundCalls = new AtomicInteger(0);
            byte[] respBytes = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 18\r\nConnection: close\r\n\r\nSynthetic catalog\n")
                    .getBytes(StandardCharsets.US_ASCII);

            V1RestrictedHttpTransport.WireChannelFactory inertFactory = new V1RestrictedHttpTransport.WireChannelFactory() {
                @Override public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                    throw new UnsupportedOperationException("No OS listener in offline EDT test");
                }
                @Override public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(HttpService o, int cto, int rto) {
                    outboundCalls.incrementAndGet();
                    return new V1RestrictedHttpTransport.WireChannel() {
                        private volatile boolean closed;
                        @Override public InputStream input() { return new ByteArrayInputStream(respBytes); }
                        @Override public OutputStream output() { return new ByteArrayOutputStream(); }
                        @Override public void setTimeoutMs(int timeoutMs) {}
                        @Override public boolean isClosed() { return closed; }
                        @Override public void close() { closed = true; }
                    };
                }
            };

            V1OperationalGrant offlineGrant = createOfflineGrant();
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(offlineGrant, admission, store, accountant, inertFactory);
            V1LoopbackProxyAdapter proxyAdapter = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            V1RepeaterTransportAdapter repeaterAdapter = new V1RepeaterTransportAdapter(admission, store, transport, accountant);

            seedExchange(store, admission, token, "GET", "/", "Synthetic root\n");
            seedExchange(store, admission, token, "HEAD", "/status", "");
            if (includeCatalog) {
                seedExchange(store, admission, token, "GET", "/catalog", "Synthetic catalog\n");
            }

            V1WorkbenchWindow[] winRef = new V1WorkbenchWindow[1];
            SwingUtilities.invokeAndWait(() -> {
                V1WorkbenchWindow win = V1WorkbenchWindow.openWithPreboundGate(
                        gate, settings, null, List.of(), proxyAdapter, store, () -> {});
                win.attachRepeaterTransport(repeaterAdapter, () -> token, cfg);
                win.shell().setSize(new Dimension(1366, 768));
                win.shell().setVisible(true);
                win.shell().validate();
                winRef[0] = win;
            });
            try {
                scenario.accept(winRef[0], store, outboundCalls);
            } finally {
                SwingUtilities.invokeAndWait(() -> {
                    if (winRef[0] != null) winRef[0].disposeInert();
                });
                accountant.awaitTermination(1000);
            }
        } catch (java.lang.reflect.InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause instanceof RuntimeException re) throw re;
            if (cause instanceof Error err) throw err;
            throw new RuntimeException(cause);
        } catch (RuntimeException | Error ex) {
            throw ex;
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    private static void seedExchange(
            V1BoundedExchangeStore store,
            V1TransportAdmission admission,
            V1ConsentGate.ConsentToken token,
            String method,
            String path,
            String body) {
        byte[] req = (method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] resp = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + body.length()
                + "\r\nConnection: close\r\n\r\n" + body).getBytes(StandardCharsets.US_ASCII);
        var receipt = admission.admitOutbound(token, LAB_ORIGIN, method, path, req.length, 0);
        store.publishComplete(receipt, V1BoundedExchangeStore.Provenance.V1_PROXY, 48172,
                new HttpMessage(req), new HttpMessage(resp));
    }

    private static V1OperationalGrant createOfflineGrant() throws IOException {
        if (opensuite.core.Os.WINDOWS) {
            return V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN);
        }
        Path temp = Files.createTempDirectory("ax-handoff-grant-");
        try {
            String digest = "a".repeat(64);
            Path approval = temp.resolve("approval");
            Files.writeString(approval,
                    V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                    + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                    + digest + "\nsess-handoff-edt\n");
            Files.setPosixFilePermissions(approval, Set.of(PosixFilePermission.OWNER_READ));
            return V1OperationalGrant.validateApprovalFileOfflineOnly(
                    approval, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, digest);
        } finally {
            try (var s = Files.walk(temp)) {
                for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) {
                    Files.setPosixFilePermissions(p,
                            Files.isDirectory(p)
                                    ? Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)
                                    : Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                    Files.deleteIfExists(p);
                }
            }
        }
    }
}
