package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.NetworkConfig;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.proxy.ProxyListener;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.SettingsWindow;
import opensuite.ui.api.RepeaterHost;

import javax.swing.SwingUtilities;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Focused offline verification for direct-review findings RV-08 through RV-13.
 * Uses zero live OS sockets, zero operational approval files, and zero host keyring calls.
 */
public final class V1DirectReviewCorrectionsTest {

    private static final HttpService LAB_ORIGIN = new HttpService("127.0.0.1", 48171, false);

    public static void main(String[] args) {
        if (args != null && args.length == 1 && "--test-sealed-gate".equals(args[0])) {
            runSealedGateSubprocess();
            return;
        }
        new V1DirectReviewCorrectionsTest().run();
        System.exit(Harness.report());
    }

    private static void runSealedGateSubprocess() {
        Harness.suite("RV-10 isolated sealed HttpClient gate anti-replacement verification");
        Harness.test("sealV1RuntimeLockdownPermanently prevents indirect gate replacement via V1TlsRoutePolicy", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);

            V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(gate, s, scope);
            Expect.isTrue(V1TlsRoutePolicy.isPermanentlyLocked(), "V1 lockdown permanently sealed");

            V1ConsentGate rogueGate = new V1ConsentGate();
            rogueGate.openApplicationInert();
            Scope rogueScope = new Scope();
            rogueScope.includeSite(new HttpService("example.com", 80, false));

            expectSecurity(() -> V1TlsRoutePolicy.installFailClosedGate(rogueGate, rogueScope),
                    "installFailClosedGate blocked after permanent seal");
            expectSecurity(() -> V1TlsRoutePolicy.enforceV1RuntimeLockdown(rogueGate, s, rogueScope),
                    "enforceV1RuntimeLockdown blocked after permanent seal");
            expectSecurity(() -> V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(rogueGate, s, rogueScope),
                    "second sealV1RuntimeLockdownPermanently blocked");
        });
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("AX-V1-TRANSPORT-01A.1 direct review corrections (RV-08 through RV-13)");

        // --- RV-08: Concrete restricted transport + operational grant + entry point ---
        Harness.test("RV-08 concrete restricted HTTP transport, operational grant gating, and fail-closed entry point", () -> {
            expectSecurity(() -> V1OperationalEntryPoint.main(new String[]{V1OperationalGrant.STAGE_B1_ORIGIN}),
                    "V1OperationalEntryPoint fails closed without /gate/approval");
            expectSecurity(() -> V1OperationalGrant.admitConfinedStageB1(V1OperationalGrant.STAGE_B1_ORIGIN),
                    "admitConfinedStageB1 fails closed without /gate/approval");

            if (V1LabFixtures.posix("RV-08 approval file")) {
                Path temp = createTempDir("rv08-grant");
                try {
                    String digest = "a".repeat(64);
                    Path approval = temp.resolve("approval");
                    Files.writeString(approval,
                            V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                            + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                            + digest + "\nsession-1\n");
                    Files.setPosixFilePermissions(approval, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                    expectSecurity(() -> V1OperationalGrant.validateApprovalFileOfflineOnly(
                            approval, V1OperationalGrant.STAGE_B1_MISSION_ID,
                            V1OperationalGrant.STAGE_B1_ORIGIN, digest),
                            "0600 approval file rejected (must be 0400)");
                    Files.setPosixFilePermissions(approval, Set.of(PosixFilePermission.OWNER_READ));
                    expectSecurity(() -> V1OperationalGrant.validateApprovalFileOfflineOnly(
                            approval, V1OperationalGrant.STAGE_B1_MISSION_ID,
                            "http://127.0.0.1:49999", digest),
                            "wrong origin rejected");
                    V1OperationalGrant validated = V1OperationalGrant.validateApprovalFileOfflineOnly(
                            approval, V1OperationalGrant.STAGE_B1_MISSION_ID,
                            V1OperationalGrant.STAGE_B1_ORIGIN, digest);
                    Expect.isFalse(validated.liveSocketsPermitted(), "offline validator never grants live sockets");
                } catch (IOException e) {
                    throw new RuntimeException(e);
                } finally {
                    deleteTree(temp);
                }
            }

            // Exercise concrete V1RestrictedHttpTransport over in-memory WireChannelFactory (zero OS sockets)
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            Settings s = new Settings();
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            store.bindAdmission(admission);

            V1OperationalGrant ioGrant = V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN);
            BlockingQueue<InMemoryWireChannel> clientQueue = new ArrayBlockingQueue<>(4);
            CountDownLatch proxyDone = new CountDownLatch(1);
            ByteArrayOutputStream proxyClientOut = new ByteArrayOutputStream();
            ByteArrayOutputStream upstreamCaptured = new ByteArrayOutputStream();

            V1RestrictedHttpTransport.WireChannelFactory ioFactory = new V1RestrictedHttpTransport.WireChannelFactory() {
                @Override
                public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                    AtomicBoolean closed = new AtomicBoolean(false);
                    return new V1RestrictedHttpTransport.WireListener() {
                        @Override
                        public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                            if (closed.get()) throw new EOFException("closed");
                            try {
                                InMemoryWireChannel ch = clientQueue.take();
                                if (ch.poison) throw new EOFException("closed");
                                return ch;
                            } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                                throw new EOFException("interrupted");
                            }
                        }
                        @Override public boolean isClosed() { return closed.get(); }
                        @Override public void close() {
                            closed.set(true);
                            clientQueue.offer(InMemoryWireChannel.poison());
                        }
                    };
                }

                @Override
                public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(
                        HttpService approvedOrigin, int connectTimeoutMs, int readTimeoutMs) {
                    byte[] respBytes = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                            .getBytes(StandardCharsets.US_ASCII);
                    return new InMemoryWireChannel(respBytes, upstreamCaptured, null);
                }
            };

            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(ioGrant, admission, store, accountant, ioFactory);
            V1LoopbackProxyAdapter proxyAdapter = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            proxyAdapter.activate(cfg.listenerCopy(), gate, tok);

            byte[] reqBytes = "GET http://127.0.0.1:48171/catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            clientQueue.add(new InMemoryWireChannel(reqBytes, proxyClientOut, proxyDone::countDown));
            try {
                Expect.isTrue(proxyDone.await(5, TimeUnit.SECONDS), "concrete proxy handled in-memory HTTP/1.1 request");
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            String clientReply = proxyClientOut.toString(StandardCharsets.US_ASCII);
            Expect.isTrue(clientReply.startsWith("HTTP/1.1 200 OK") && clientReply.endsWith("hello"),
                    "concrete proxy returned exact upstream response");
            Expect.equal(store.metrics().currentRecords(), 1, "concrete proxy published exchange to bounded store");

            // Also verify Repeater dispatchAsync over the same concrete transport
            V1RepeaterTransportAdapter repeaterAdapter = new V1RepeaterTransportAdapter(admission, store, transport, accountant);
            CountDownLatch repDone = new CountDownLatch(1);
            RepeaterHost.SendOutcome[] repOut = new RepeaterHost.SendOutcome[1];
            repeaterAdapter.send(tok, new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("tab-1", 1, 100, tok.epoch(), null),
                    LAB_ORIGIN, "GET", "/status",
                    "GET /status HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII),
                    "HTTP/1.1"), out -> {
                repOut[0] = out;
                repDone.countDown();
            });
            try {
                Expect.isTrue(repDone.await(5, TimeUnit.SECONDS), "concrete repeater dispatch completed");
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            Expect.isTrue(repOut[0] != null && repOut[0].ok(), "concrete repeater outcome succeeded");
            Expect.equal(store.metrics().currentRecords(), 2, "concrete repeater published exchange to bounded store");

            gate.revokeListener();
            Expect.isTrue(accountant.verifyZeroLeaks(), "zero permit/buffer leaks after concrete proxy + repeater teardown");
        });

        // --- RV-09: Actual canonical Repeater UI integration ---
        Harness.test("RV-09 V1WorkbenchWindow canonical RepeaterHost delegates to V1RepeaterTransportAdapter and keeps handoff copy-only", () -> {
            Settings s = new Settings();
            V1ConsentGate gate = new V1ConsentGate();
            V1WorkbenchWindow[] ref = new V1WorkbenchWindow[1];
            try {
                onEdt(() -> ref[0] = V1WorkbenchWindow.openInert(gate, s, null, List.of(), null, null));
                V1WorkbenchWindow win = ref[0];
                Expect.isFalse(win.repeaterView().host().canSend(), "RepeaterHost.canSend() false when inert");

                V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
                gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
                Scope scope = new Scope();
                scope.includeSite(LAB_ORIGIN);
                V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
                V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);

                AtomicInteger dispatches = new AtomicInteger(0);
                V1RepeaterTransportAdapter adapter = new V1RepeaterTransportAdapter(admission, win.exchangeStore(), (r, req, cancel, cb) -> {
                    dispatches.incrementAndGet();
                    HttpClient.Result res = new HttpClient.Result();
                    res.response = new HttpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .getBytes(StandardCharsets.US_ASCII));
                    cb.accept(res);
                }, accountant);

                // Copy-only Send to Repeater handoff must never dispatch
                byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
                win.exchangeStore().publish(gate.gateId(), tok.sessionId(), tok.epoch(),
                        V1BoundedExchangeStore.Provenance.SYNTHETIC_FIXTURE,
                        V1BoundedExchangeStore.Disposition.COMPLETE, 0, LAB_ORIGIN,
                        new HttpMessage(reqBytes),
                        new HttpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi".getBytes(StandardCharsets.US_ASCII)),
                        "");
                onEdt(() -> expectSecurity(() -> win.repeaterView().receiveHandoff(win.exchangeStore().recordsSnapshot().get(0)),
                        "Pre-attachment handoff fails closed"));
                Expect.equal(dispatches.get(), 0, "Pre-attachment Repeater handoff fails closed with zero dispatches");

                // Attach adapter, verify bounded copy-only handoff, and send through real V1RepeaterHost UI contract
                win.attachRepeaterTransport(adapter, () -> tok, cfg);
                onEdt(() -> win.repeaterView().receiveHandoff(win.exchangeStore().recordsSnapshot().get(0)));
                Expect.equal(dispatches.get(), 0, "Send to Repeater handoff is copy-only (zero dispatches)");
                Expect.isTrue(win.repeaterView().host().canSend(), "RepeaterHost.canSend() true when authorized & attached");
                List<RepeaterHost.SendOutcome> outcomes = new ArrayList<>();
                win.repeaterView().host().send(new RepeaterHost.SendRequest(
                        new RepeaterHost.SendToken("tab-ui", 1, 200, tok.epoch(), "v1-1"),
                        LAB_ORIGIN, "GET", "/catalog", reqBytes, "HTTP/1.1"), outcomes::add);
                Expect.equal(dispatches.get(), 1, "V1RepeaterHost.send invoked attached V1RepeaterTransportAdapter");
                Expect.equal(outcomes.size(), 1, "UI outcome delivered");
                Expect.isTrue(outcomes.get(0).ok(), "UI outcome succeeded");
            } finally {
                onEdt(() -> {
                    SettingsWindow.closeActiveWindow();
                    if (ref[0] != null) ref[0].disposeInert();
                });
                HttpClient.setGate(null);
                HttpClient.setStrictFailClosedMode(false);
                NetworkConfig.setStrictMandatoryTls(false);
                NetworkConfig.bind(null);
                opensuite.proxy.CertificateAuthority.setStrictCustodyOnly(false);
                opensuite.engine.FedoraSecretService.setStrictProvenanceRequired(false);
            }
        });

        // --- RV-10: Private AdmissionReceipt & immutable Scope/Settings snapshots ---
        Harness.test("RV-10 AdmissionReceipt is non-constructible and live Scope/Settings mutations fail closed", () -> {
            for (Constructor<?> c : V1TransportAdmission.AdmissionReceipt.class.getConstructors()) {
                throw new AssertionError("AdmissionReceipt must not expose public constructor: " + c);
            }
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            Settings s = new Settings();
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            V1TransportAdmission.AdmissionReceipt receipt = admission.admitOutbound(tok, LAB_ORIGIN, "GET", "/", 64, 0);

            // Mutating live Scope invalidates both verifyStillValid and admitOutbound
            scope.excludeUrl(LAB_ORIGIN, "/catalog", false);
            expectSecurity(() -> admission.verifyStillValid(receipt), "live Scope mutation invalidates receipt");
            expectSecurity(() -> admission.admitOutbound(tok, LAB_ORIGIN, "GET", "/", 64, 0),
                    "live Scope mutation blocks new admission until re-bound");

            // Mutating live Settings fails closed even if strict static flag is off
            Scope scope2 = new Scope();
            scope2.includeSite(LAB_ORIGIN);
            Settings s2 = new Settings();
            V1TransportAdmission admission2 = new V1TransportAdmission(gate, cfg, scope2, s2);
            try {
                s2.setBool(NetworkConfig.SOCKS_ON, true);
                expectSecurity(() -> admission2.admitOutbound(tok, LAB_ORIGIN, "GET", "/", 64, 0),
                        "live Settings mutation blocks admission");
            } finally {
                s2.remove(NetworkConfig.SOCKS_ON);
            }
        });

        // --- RV-11: Shared session-wide resource accounting ---
        Harness.test("RV-11 shared V1ResourceAccountant enforces single outbound budget across Proxy and Repeater", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            Settings s = new Settings();
            V1ResourceAccountant shared = new V1ResourceAccountant(cfg); // maxActiveOutbound = 2
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);

            List<java.util.function.Consumer<HttpClient.Result>> rv11Cbs = new ArrayList<>();
            V1RepeaterTransportAdapter repeater = new V1RepeaterTransportAdapter(admission, store, (r, req, c, cb) -> rv11Cbs.add(cb), shared);
            byte[] reqBytes = "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

            // Acquire 1 outbound permit directly (simulating proxy) and 1 via Repeater => 3rd must fail closed
            try (V1ResourceAccountant.Lease proxyPermit = shared.tryAcquireOutboundImmediate()) {
                Expect.isTrue(proxyPermit != null, "first shared outbound permit acquired");
                RepeaterHost.CancelHandle h1 = repeater.send(tok, new RepeaterHost.SendRequest(
                        new RepeaterHost.SendToken("t", 1, 301, tok.epoch(), null),
                        LAB_ORIGIN, "GET", "/", reqBytes, "HTTP/1.1"), out -> {});
                expectSecurity(() -> repeater.send(tok, new RepeaterHost.SendRequest(
                        new RepeaterHost.SendToken("t", 2, 302, tok.epoch(), null),
                        LAB_ORIGIN, "GET", "/", reqBytes, "HTTP/1.1"), out -> {}),
                        "3rd concurrent outbound operation refused on shared budget");
                h1.cancel();
                rv11Cbs.get(0).accept(new HttpClient.Result());
            }
            Expect.isTrue(shared.verifyZeroLeaks(), "shared accountant has zero leaked permits or buffers");
        });

        // --- RV-12: Cancel without callback, duplicate opId, driver handle retention, stale store drop ---
        Harness.test("RV-12 resolves cancel-without-callback, duplicate operationId, failed driver handle retention, and stale publication", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            Settings s = new Settings();
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            store.bindAdmission(admission);

            // 1. Repeater cancel without callback + late callback ignored + duplicate operationId rejected
            List<java.util.function.Consumer<HttpClient.Result>> lateCallbacks = new ArrayList<>();
            V1RepeaterTransportAdapter rep = new V1RepeaterTransportAdapter(admission, store, (r, req, c, cb) -> lateCallbacks.add(cb), accountant);
            byte[] reqBytes = "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            List<RepeaterHost.SendOutcome> outs = new ArrayList<>();
            RepeaterHost.CancelHandle h = rep.send(tok, new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("t", 1, 401, tok.epoch(), null),
                    LAB_ORIGIN, "GET", "/", reqBytes, "HTTP/1.1"), outs::add);
            expectSecurity(() -> rep.send(tok, new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("t", 2, 401, tok.epoch(), null),
                    LAB_ORIGIN, "GET", "/", reqBytes, "HTTP/1.1"), outs::add),
                    "duplicate operationId refused");
            h.cancel();
            Expect.equal(outs.size(), 1, "cancel finalized logically without waiting for dispatcher callback");
            Expect.isTrue(outs.get(0).cancelled(), "outcome marked cancelled");
            Expect.equal(rep.activeOperationCount(), 0, "logicalInFlight cleared immediately");

            HttpClient.Result late = new HttpClient.Result();
            late.response = new HttpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
            lateCallbacks.get(0).accept(late);
            Expect.equal(outs.size(), 1, "late callback after cancel ignored");
            Expect.isTrue(accountant.verifyZeroLeaks(), "permits released after physical callback termination");

            // 2. Failing DriverHandle.close() retains handle and quarantines gate until retryPendingCleanup succeeds
            AtomicInteger closeAttempts = new AtomicInteger(0);
            AtomicBoolean handleOpen = new AtomicBoolean(true);
            V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, new V1LoopbackProxyAdapter.LoopbackSocketDriver() {
                @Override
                public V1LoopbackProxyAdapter.DriverHandle bindLoopback(String host, int port, V1TransportConfig config) {
                    return new V1LoopbackProxyAdapter.DriverHandle() {
                        @Override public void close() {
                            if (closeAttempts.incrementAndGet() == 1) {
                                throw new IllegalStateException("simulated-close-failure");
                            }
                            handleOpen.set(false);
                        }
                        @Override public boolean isOpen() { return handleOpen.get(); }
                    };
                }
                @Override public HttpClient.Result forward(V1TransportAdmission.AdmissionReceipt r, HttpMessage req, HttpClient.Cancel c) { return null; }
            }, accountant);
            proxy.activate(cfg.listenerCopy(), gate, tok);
            boolean threw = false;
            try { gate.revokeListener(); } catch (V1ConsentGate.CleanupException ce) { threw = true; }
            Expect.isTrue(threw, "revokeListener surfaced CleanupException");
            Expect.isTrue(gate.isCleanupQuarantined(), "gate quarantined");
            Expect.isTrue(proxy.hasRetainedDriverHandle(), "driver handle retained after failed close");
            Expect.isTrue(gate.retryPendingCleanup().allSucceeded(), "retryPendingCleanup succeeded");
            Expect.isFalse(proxy.hasRetainedDriverHandle(), "driver handle cleared after retry succeeded");
            Expect.isFalse(handleOpen.get(), "driver handle closed on retry");

            // 3. Store bound to admission rejects COMPLETE publication when session is revoked
            var stalePub = store.publish(gate.gateId(), tok.sessionId(), tok.epoch(),
                    V1BoundedExchangeStore.Provenance.V1_PROXY,
                    V1BoundedExchangeStore.Disposition.COMPLETE,
                    48172, LAB_ORIGIN, new HttpMessage(reqBytes), late.response, "");
            Expect.equal(stalePub.status(), V1BoundedExchangeStore.PublishStatus.STALE_SESSION,
                    "store rejects COMPLETE publication after revocation");
        });

        // --- RV-13: Strict HTTP/1.1 contract verification ---
        Harness.test("RV-13 enforces strict HTTP/1.1 grammar, rejects redirects/upgrades/short/trailing/oversize/metadata-smuggling", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            // Disallowed method, non-allowlisted path, Host mismatch, Content-Length
            expectReject(405, () -> V1RestrictedHttpCodec.parseProxyRequestHead("POST / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n", cfg));
            expectReject(403, () -> V1RestrictedHttpCodec.parseProxyRequestHead("GET /secret HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n", cfg));
            expectReject(403, () -> V1RestrictedHttpCodec.parseProxyRequestHead("GET / HTTP/1.1\r\nHost: evil.invalid\r\nConnection: close\r\n\r\n", cfg));
            expectReject(413, () -> V1RestrictedHttpCodec.parseProxyRequestHead("GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", cfg));

            // Repeater wire-vs-metadata smuggling blocked
            byte[] evilWire = "POST /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            expectReject(405, () -> V1RestrictedHttpCodec.validateRepeaterRequestBytes(evilWire, LAB_ORIGIN, "GET", "/catalog", cfg));

            V1RestrictedHttpCodec.CanonicalRequest okReq;
            try {
                okReq = V1RestrictedHttpCodec.parseProxyRequestHead(
                        "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n", cfg);
            } catch (V1RestrictedHttpCodec.HttpRejectException e) {
                throw new RuntimeException(e);
            }

            // Response contract rejections (redirect 302, upgrade 101, short body, trailing bytes, oversize)
            for (String badResp : List.of(
                    "HTTP/1.1 302 Found\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nshort",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nokEXTRA",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9000\r\nConnection: close\r\n\r\n")) {
                expectReject(502, () -> V1RestrictedHttpCodec.parseResponse(
                        new ByteArrayInputStream(badResp.getBytes(StandardCharsets.US_ASCII)), okReq, cfg, accountant));
            }
            Expect.isTrue(accountant.verifyZeroLeaks(), "response parser released all buffer leases on rejections");
        });
    }

    private static final class InMemoryWireChannel implements V1RestrictedHttpTransport.WireChannel {
        final boolean poison;
        private final InputStream in;
        private final OutputStream out;
        private final Runnable onClose;
        private volatile boolean closed;

        static InMemoryWireChannel poison() { return new InMemoryWireChannel(); }
        private InMemoryWireChannel() { this.poison = true; this.in = InputStream.nullInputStream(); this.out = OutputStream.nullOutputStream(); this.onClose = null; }
        InMemoryWireChannel(byte[] inputBytes, OutputStream out, Runnable onClose) {
            this.poison = false;
            this.in = new ByteArrayInputStream(inputBytes);
            this.out = out;
            this.onClose = onClose;
        }
        @Override public InputStream input() { return in; }
        @Override public OutputStream output() { return out; }
        @Override public void setTimeoutMs(int timeoutMs) {}
        @Override public boolean isClosed() { return closed; }
        @Override public void close() { closed = true; if (onClose != null) onClose.run(); }
    }

    private static void expectReject(int code, ThrowingRunnable r) {
        boolean rejected = false;
        try { r.run(); } catch (V1RestrictedHttpCodec.HttpRejectException re) {
            rejected = re.statusCode() == code;
        } catch (Exception e) {
            throw new AssertionError("Expected HttpRejectException(" + code + "), got " + e, e);
        }
        Expect.isTrue(rejected, "expected HttpRejectException(" + code + ")");
    }

    private static void expectSecurity(ThrowingRunnable r, String msg) {
        boolean threw = false;
        try { r.run(); } catch (SecurityException se) { threw = true; }
        catch (Exception e) { throw new AssertionError(msg + " threw unexpected " + e, e); }
        Expect.isTrue(threw, msg);
    }

    @FunctionalInterface private interface ThrowingRunnable { void run() throws Exception; }

    private static Path createTempDir(String prefix) {
        try { return Files.createTempDirectory(prefix); }
        catch (IOException e) { throw new RuntimeException(e); }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        } catch (IOException ignored) {}
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) {
            if (e.getCause() != null) e.getCause().printStackTrace(System.err);
            throw new RuntimeException(e);
        }
    }
}
