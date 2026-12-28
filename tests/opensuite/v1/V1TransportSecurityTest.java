package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.NetworkConfig;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.engine.FedoraSecretService;
import opensuite.engine.SecretBackend;
import opensuite.proxy.CertificateAuthority;
import opensuite.proxy.ProxyListener;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.SettingsWindow;
import opensuite.ui.Theme;
import opensuite.ui.ThemeManager;
import opensuite.ui.ThemeProfile;
import opensuite.ui.api.RepeaterHost;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Confined offline security, admission, concurrency, lifecycle, and bounded-store
 * verification for AX-V1-TRANSPORT-01. Uses zero live sockets, zero TCP binds,
 * zero host keyring calls, and zero external targets.
 */
public final class V1TransportSecurityTest {

    private static final HttpService FIXTURE_TARGET = new HttpService("127.0.0.1", 48171, false);
    private static final HttpService OTHER_TARGET = new HttpService("127.0.0.1", 48199, false);

    private static final class MockSecretBackend implements SecretBackend {
        final Map<String, String> map = new LinkedHashMap<>();
        Status forceDeleteStatus;

        @Override public synchronized StoreResult store(String itemId, String label, String username, String secret) {
            map.put(itemId, secret);
            return new StoreResult(Status.OK, "stored");
        }

        @Override public synchronized LookupResult lookup(String itemId) {
            String v = map.get(itemId);
            return v == null
                    ? new LookupResult(Status.MISSING, null, "missing")
                    : new LookupResult(Status.OK, v, "ok");
        }

        @Override public synchronized StoreResult delete(String itemId) {
            if (forceDeleteStatus != null) return new StoreResult(forceDeleteStatus, "forced-" + forceDeleteStatus);
            map.remove(itemId);
            return new StoreResult(Status.OK, "deleted");
        }
    }

    public static void main(String[] args) {
        if (args != null && args.length == 1 && "--test-permanent-lock".equals(args[0])) {
            runPermanentLockdownSubprocess();
            return;
        }
        new V1TransportSecurityTest().run();
        System.exit(Harness.report());
    }

    /** Executed in an isolated JVM subprocess to prove irreversible V1 lockdown cannot be downgraded. */
    private static void runPermanentLockdownSubprocess() {
        Harness.suite("AX-V1-TRANSPORT-01 isolated permanent strict-lockdown verification");
        Harness.test("sealV1RuntimeLockdownPermanently blocks all downgrade setters and gate replacement", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(FIXTURE_TARGET);

            V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(gate, s, scope);
            Expect.isTrue(V1TlsRoutePolicy.isPermanentlyLocked(), "all V1 strict locks are permanently latched");

            expectSecurity(() -> HttpClient.setStrictFailClosedMode(false), "HttpClient strict downgrade blocked");
            expectSecurity(() -> HttpClient.setGate(null), "HttpClient.setGate(null) blocked");
            expectSecurity(() -> HttpClient.setGate((svc, req) -> null), "HttpClient.setGate(permissive) blocked");
            expectSecurity(() -> NetworkConfig.setStrictMandatoryTls(false), "NetworkConfig strict TLS downgrade blocked");
            expectSecurity(() -> CertificateAuthority.setStrictCustodyOnly(false), "CertificateAuthority strict downgrade blocked");
            expectSecurity(() -> FedoraSecretService.setStrictProvenanceRequired(false), "FedoraSecretService strict downgrade blocked");

            Settings badTls = new Settings();
            badTls.setBool(NetworkConfig.TLS_VERIFY, false);
            expectSecurity(() -> NetworkConfig.bind(badTls), "downgraded TLS settings rejected after lock");
        });
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("AX-V1-TRANSPORT-01 offline transport & concurrency boundaries");

        Harness.test("listener authorization does not authorize arbitrary outbound destinations or disallowed methods", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(listener, true);

            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(FIXTURE_TARGET);
            scope.excludeUrl(FIXTURE_TARGET, "/admin", false);

            // Default config has empty allowedOrigins => must fail closed even with LISTENER_AUTHORIZED
            V1TransportConfig emptyOriginsCfg = V1TransportConfig.defaultSyntheticProfile();
            V1TransportAdmission emptyAdmission = new V1TransportAdmission(gate, emptyOriginsCfg, scope, s);
            expectSecurity(() -> emptyAdmission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/", 64, 0),
                    "empty allowedOrigins fails closed");

            // Explicit allowed origin permits only exact origin + scope + allowed method
            V1TransportConfig cfg = V1TransportConfig.builder(listener)
                    .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                    .build();
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);

            expectSecurity(() -> admission.admitOutbound(tok, OTHER_TARGET, "GET", "/", 64, 0),
                    "non-allowlisted origin refused");
            expectSecurity(() -> admission.admitOutbound(tok, new HttpService("example.com", 80, false), "GET", "/", 64, 0),
                    "external host refused");
            expectSecurity(() -> admission.admitOutbound(tok, FIXTURE_TARGET, "POST", "/", 64, 0),
                    "non-GET/HEAD method refused");
            expectSecurity(() -> admission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/", cfg.maxRequestHeaderBytes() + 1, 0),
                    "oversized request headers refused");
            expectSecurity(() -> admission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/", 64, cfg.maxRequestBodyBytes() + 1),
                    "oversized request body refused");
            expectSecurity(() -> admission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/admin", 64, 0),
                    "excluded scope path refused");

            V1TransportAdmission.AdmissionReceipt receipt = admission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/catalog", 64, 0);
            Expect.equal(receipt.sessionId(), tok.sessionId(), "receipt bound to sessionId");
            Expect.equal(receipt.consentEpoch(), tok.epoch(), "receipt bound to consentEpoch");
            admission.verifyStillValid(receipt);
        });

        Harness.test("policy epoch change, listener revocation, and tampered TLS settings invalidate receipts", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(listener, true);

            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(FIXTURE_TARGET);
            V1TransportConfig cfg = V1TransportConfig.builder(listener)
                    .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                    .build();
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            V1TransportAdmission.AdmissionReceipt receipt = admission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/", 64, 0);

            V1TlsRoutePolicy.invalidateOnPolicyOrEpochChange(V1TlsRoutePolicy.policyEpoch() + 1);
            expectSecurity(() -> admission.verifyStillValid(receipt), "policy epoch change invalidates receipt");
            expectSecurity(() -> admission.admitOutbound(tok, FIXTURE_TARGET, "GET", "/", 64, 0),
                    "policy epoch change requires fresh admission binding");

            V1TransportAdmission reBound = new V1TransportAdmission(gate, cfg, scope, s);
            V1TransportAdmission.AdmissionReceipt receipt2 = reBound.admitOutbound(tok, FIXTURE_TARGET, "GET", "/", 64, 0);
            gate.revokeListener();
            expectSecurity(() -> reBound.verifyStillValid(receipt2), "listener revocation invalidates receipt");

            // Tampered TLS settings rejected even without relying on static strict flag
            Settings bad = new Settings();
            try {
                bad.setBool(NetworkConfig.TLS_VERIFY, false);
                expectSecurity(() -> new V1TransportAdmission(gate, cfg, scope, bad), "disabled TLS verify rejected");
            } finally {
                bad.remove(NetworkConfig.TLS_VERIFY);
            }
        });

        Harness.test("failed cleanup quarantines consent gate and blocks reactivation until cleanup succeeds", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
            gate.authorizeListener(listener, true);

            AtomicInteger attempts = new AtomicInteger(0);
            gate.registerListenerCleanup(() -> {
                if (attempts.incrementAndGet() == 1) {
                    throw new IllegalStateException("simulated-teardown-failure");
                }
            });

            boolean threwCleanup = false;
            try {
                gate.revokeListener();
            } catch (V1ConsentGate.CleanupException ce) {
                threwCleanup = !ce.report().allSucceeded();
            }
            Expect.isTrue(threwCleanup, "CleanupException thrown on failed listener cleanup");
            Expect.isTrue(gate.isCleanupQuarantined(), "gate quarantined after failed cleanup");
            Expect.isFalse(gate.isListenerAuthorized(), "listener no longer authorized");
            expectSecurity(() -> gate.authorizeListener(listener, true),
                    "reactivation refused while cleanup is quarantined");

            V1ConsentGate.CleanupReport retry = gate.retryPendingCleanup();
            Expect.isTrue(retry.allSucceeded(), "retryPendingCleanup succeeds on second attempt");
            Expect.isFalse(gate.isCleanupQuarantined(), "quarantine cleared after cleanup succeeds");
            V1ConsentGate.ConsentToken reauth = gate.authorizeListener(listener, true);
            Expect.isTrue(reauth != null && gate.isListenerAuthorized(), "reactivation allowed after cleanup succeeds");
        });

        Harness.test("concurrent V1ConsentGate close and V1CertificateCustody operations are deadlock-free", () -> {
            Path temp = createTempDir("v1-concurrency");
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                for (int i = 0; i < 15; i++) {
                    Path caDir = temp.resolve("ca-" + i);
                    MockSecretBackend backend = new MockSecretBackend();
                    V1ConsentGate gate = new V1ConsentGate();
                    gate.openApplicationInert();
                    V1ConsentGate.ConsentToken projTok = gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                    V1CertificateCustody custody = new V1CertificateCustody(caDir, backend, "item-" + i);

                    CountDownLatch start = new CountDownLatch(1);
                    Future<?> f1 = pool.submit(() -> {
                        start.await();
                        try {
                            custody.createExplicitly(gate, projTok);
                        } catch (SecurityException | V1CertificateCustody.CustodyException ignored) {
                            // Expected if cancelOrClose won the race
                        }
                        return null;
                    });
                    Future<?> f2 = pool.submit(() -> {
                        start.await();
                        gate.cancelOrClose("concurrent-close-" + Thread.currentThread().getId());
                        return null;
                    });
                    start.countDown();
                    f1.get(5, TimeUnit.SECONDS);
                    f2.get(5, TimeUnit.SECONDS);

                    Expect.equal(gate.state(), V1ConsentGate.State.CLOSED, "gate closed cleanly");
                    Expect.isTrue(custody.activeAuthority() == null || custody.activeAuthority().isDisposed(),
                            "active authority disposed or absent after concurrent close");
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                pool.shutdownNow();
                deleteTree(temp);
            }
        });

        Harness.test("V1LoopbackProxyAdapter enforces Stage A inertness, bounds, parsing, cancellation, and shutdown", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(listener, true);

            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(FIXTURE_TARGET);
            V1TransportConfig cfg = V1TransportConfig.builder(listener)
                    .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                    .maxResponseBodyBytes(64)
                    .build();
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());

            // Stage A inert driver refuses live TCP bind
            V1LoopbackProxyAdapter inert = V1LoopbackProxyAdapter.inertStageA(admission, store);
            expectSecurity(() -> inert.activate(listener, gate, tok), "Stage A proxy driver refuses TCP bind");
            Expect.isFalse(inert.isActive(), "inert proxy stays inactive");

            // Fake in-memory driver (zero sockets)
            AtomicBoolean handleOpen = new AtomicBoolean(false);
            AtomicInteger forwardCalls = new AtomicInteger(0);
            AtomicReference<HttpClient.Result> nextResult = new AtomicReference<>();
            V1LoopbackProxyAdapter.LoopbackSocketDriver fakeDriver = new V1LoopbackProxyAdapter.LoopbackSocketDriver() {
                @Override
                public V1LoopbackProxyAdapter.DriverHandle bindLoopback(String host, int port, V1TransportConfig config) {
                    handleOpen.set(true);
                    return new V1LoopbackProxyAdapter.DriverHandle() {
                        @Override public void close() { handleOpen.set(false); }
                        @Override public boolean isOpen() { return handleOpen.get(); }
                    };
                }

                @Override
                public HttpClient.Result forward(V1TransportAdmission.AdmissionReceipt receipt, HttpMessage request, HttpClient.Cancel cancel) {
                    forwardCalls.incrementAndGet();
                    return nextResult.get();
                }
            };

            V1LoopbackProxyAdapter adapter = new V1LoopbackProxyAdapter(admission, store, fakeDriver);
            adapter.activate(listener, gate, tok);
            Expect.isTrue(adapter.isActive(), "fake driver adapter active");
            expectSecurity(() -> adapter.activate(listener, gate, tok), "duplicate activation refused");

            // Disallowed method refused without forwarding
            HttpMessage postReq = new HttpMessage("POST /submit HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nContent-Length: 1\r\n\r\na"
                    .getBytes(StandardCharsets.US_ASCII));
            var postRes = adapter.handleInbound(tok, FIXTURE_TARGET, postReq, null);
            Expect.equal(postRes.disposition(), V1LoopbackProxyAdapter.RequestDisposition.REJECTED_POLICY, "POST refused");
            Expect.equal(forwardCalls.get(), 0, "disallowed method never forwarded");

            // Valid GET forwarded & published with actual status and MIME
            HttpClient.Result ok = new HttpClient.Result();
            ok.response = new HttpMessage("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"ok\":1}\n"
                    .getBytes(StandardCharsets.US_ASCII));
            nextResult.set(ok);
            HttpMessage getReq = new HttpMessage("GET /items HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            var getRes = adapter.handleInbound(tok, FIXTURE_TARGET, getReq, null);
            Expect.equal(getRes.disposition(), V1LoopbackProxyAdapter.RequestDisposition.FORWARDED, "GET forwarded");
            Expect.equal(getRes.publishOutcome().entry().record().statusCode(), 201, "actual 201 preserved");
            Expect.equal(getRes.publishOutcome().entry().record().mimeType(), "application/json", "actual MIME preserved");

            // Pre-canceled request never forwards and publishes CANCELED
            HttpClient.Cancel canceled = new HttpClient.Cancel();
            canceled.cancel();
            var cancelRes = adapter.handleInbound(tok, FIXTURE_TARGET, getReq, canceled);
            Expect.equal(cancelRes.disposition(), V1LoopbackProxyAdapter.RequestDisposition.CANCELED, "canceled disposition");
            Expect.equal(forwardCalls.get(), 1, "canceled request did not forward");

            // Oversized response body is truncated/refused without fabricating 200 OK
            HttpClient.Result huge = new HttpClient.Result();
            huge.response = new HttpMessage(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n" + "x".repeat(100))
                    .getBytes(StandardCharsets.US_ASCII));
            nextResult.set(huge);
            var hugeRes = adapter.handleInbound(tok, FIXTURE_TARGET, getReq, null);
            Expect.equal(hugeRes.disposition(), V1LoopbackProxyAdapter.RequestDisposition.TRUNCATED_RESPONSE, "oversized response refused");

            // Revocation deactivates adapter deterministically
            gate.revokeListener();
            Expect.isFalse(adapter.isActive(), "adapter deactivated on listener revocation");
            Expect.isFalse(handleOpen.get(), "driver handle closed on listener revocation");
            Expect.equal(adapter.availableInboundPermits(), cfg.maxActiveInbound(), "no leaked inbound permits");
            Expect.equal(adapter.availableOutboundPermits(), cfg.maxActiveOutbound(), "no leaked outbound permits");
        });

        Harness.test("V1RepeaterTransportAdapter preserves correlation, cancellation, and rejects stale callbacks", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(listener, true);

            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(FIXTURE_TARGET);
            V1TransportConfig cfg = V1TransportConfig.builder(listener)
                    .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                    .build();
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());

            // Stage A inert dispatcher refuses send
            V1RepeaterTransportAdapter inert = V1RepeaterTransportAdapter.inertStageA(admission, store);
            RepeaterHost.SendRequest req1 = new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("tab-1", 1, 1, tok.epoch(), "ex-1"),
                    FIXTURE_TARGET, "GET", "/a",
                    "GET /a HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n".getBytes(StandardCharsets.US_ASCII), "HTTP/1.1");
            expectSecurity(() -> inert.send(tok, req1, out -> {}), "Stage A repeater dispatcher refuses send");

            // Controlled asynchronous dispatcher
            List<java.util.function.Consumer<HttpClient.Result>> pendingCallbacks = new ArrayList<>();
            V1RepeaterTransportAdapter adapter = new V1RepeaterTransportAdapter(admission, store, (receipt, msg, cancel, cb) -> {
                pendingCallbacks.add(cb);
            });

            List<RepeaterHost.SendOutcome> outcomes = new ArrayList<>();
            RepeaterHost.CancelHandle h1 = adapter.send(tok, req1, outcomes::add);
            Expect.equal(pendingCallbacks.size(), 1, "one pending operation");
            h1.cancel();

            // Delayed callback after cancel must produce cancelled outcome and never publish 200 OK
            HttpClient.Result ok = new HttpClient.Result();
            ok.response = new HttpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
                    .getBytes(StandardCharsets.US_ASCII));
            pendingCallbacks.get(0).accept(ok);
            Expect.equal(outcomes.size(), 1, "one outcome delivered");
            Expect.isTrue(outcomes.get(0).cancelled(), "canceled send reports cancelled");
            Expect.isNull(outcomes.get(0).response(), "canceled send discards response");

            // Operation 2 completes validly
            RepeaterHost.SendRequest req2 = new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("tab-1", 2, 2, tok.epoch(), "ex-1"),
                    FIXTURE_TARGET, "GET", "/b",
                    "GET /b HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n".getBytes(StandardCharsets.US_ASCII), "HTTP/1.1");
            adapter.send(tok, req2, outcomes::add);
            pendingCallbacks.get(1).accept(ok);
            Expect.equal(outcomes.size(), 2, "second outcome delivered");
            Expect.isTrue(outcomes.get(1).ok(), "valid send succeeded");
            Expect.equal(outcomes.get(1).token().operationId(), 2L, "operationId correlated");

            // Operation 3 whose session is revoked before callback arrives is rejected & not published
            RepeaterHost.SendRequest req3 = new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("tab-1", 3, 3, tok.epoch(), "ex-1"),
                    FIXTURE_TARGET, "GET", "/c",
                    "GET /c HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n".getBytes(StandardCharsets.US_ASCII), "HTTP/1.1");
            adapter.send(tok, req3, outcomes::add);
            int beforeRevokeRecords = store.metrics().currentRecords();
            gate.revokeListener();
            pendingCallbacks.get(2).accept(ok);
            Expect.equal(outcomes.size(), 3, "third outcome delivered");
            Expect.isFalse(outcomes.get(2).ok(), "revoked-in-flight callback rejected");
            Expect.equal(store.metrics().currentRecords(), beforeRevokeRecords, "stale response not published into store");
        });

        Harness.test("V1BoundedExchangeStore enforces bounds, FIFO eviction, session isolation, and canonical UI binding", () -> {
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(2, 512);
            store.bindSession("gate-1", "sess-1");

            HttpMessage req = new HttpMessage("GET /1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            HttpMessage resp = new HttpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody"
                    .getBytes(StandardCharsets.US_ASCII));

            var p1 = store.publish("gate-1", "sess-1", 1L, V1BoundedExchangeStore.Provenance.V1_PROXY,
                    V1BoundedExchangeStore.Disposition.COMPLETE, 8080, FIXTURE_TARGET, req, resp, "");
            var p2 = store.publish("gate-1", "sess-1", 1L, V1BoundedExchangeStore.Provenance.V1_REPEATER,
                    V1BoundedExchangeStore.Disposition.COMPLETE, 0, FIXTURE_TARGET, req, resp, "");
            var p3 = store.publish("gate-1", "sess-1", 1L, V1BoundedExchangeStore.Provenance.V1_PROXY,
                    V1BoundedExchangeStore.Disposition.COMPLETE, 8080, FIXTURE_TARGET, req, resp, "");

            Expect.isTrue(p1.published() && p2.published() && p3.published(), "entries published");
            Expect.equal(store.metrics().currentRecords(), 2, "maxRecords=2 enforced");
            Expect.equal(store.metrics().totalEvicted(), 1L, "oldest entry evicted FIFO");
            Expect.equal(store.entriesSnapshot().get(0).provenance(), V1BoundedExchangeStore.Provenance.V1_REPEATER, "FIFO order");

            // Cross-session write rejected
            var stale = store.publish("gate-1", "sess-OTHER", 1L, V1BoundedExchangeStore.Provenance.V1_PROXY,
                    V1BoundedExchangeStore.Disposition.COMPLETE, 8080, FIXTURE_TARGET, req, resp, "");
            Expect.equal(stale.status(), V1BoundedExchangeStore.PublishStatus.STALE_SESSION, "cross-session publish rejected");

            // Verify frozen UI defaults & store binding on V1WorkbenchWindow
            Settings s = new Settings();
            V1ConsentGate gate = new V1ConsentGate();
            V1WorkbenchWindow[] ref = new V1WorkbenchWindow[1];
            try {
                onEdt(() -> ref[0] = V1WorkbenchWindow.openInert(gate, s, null, List.of(), null, null));
                V1WorkbenchWindow win = ref[0];
                Expect.equal(ThemeManager.resolveV1StartupProfile(s, null).id(), ThemeProfile.V1_DEFAULT_ID, "Slate Teal V1 default preserved");
                Expect.equal(Theme.APP_FONT_SIZE, 13, "13px UI font preserved");
                Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "15px editor font preserved");
                win.exchangeStore().publish(gate.gateId(), gate.sessionId(), gate.epoch(),
                        V1BoundedExchangeStore.Provenance.SYNTHETIC_FIXTURE,
                        V1BoundedExchangeStore.Disposition.COMPLETE,
                        0, FIXTURE_TARGET, req, resp, "");
                Expect.equal(win.exchangeStore().recordsSnapshot().size(), 1, "bounded exchange store holds published record");
                Expect.equal(win.dashboardView() != null && win.proxyView() != null && win.targetView() != null, true,
                        "canonical views wired to bounded exchange store");
            } finally {
                onEdt(() -> {
                    SettingsWindow.closeActiveWindow();
                    if (ref[0] != null) ref[0].disposeInert();
                });
                HttpClient.setGate(null);
                HttpClient.setStrictFailClosedMode(false);
                NetworkConfig.setStrictMandatoryTls(false);
                NetworkConfig.bind(null);
                CertificateAuthority.setStrictCustodyOnly(false);
                FedoraSecretService.setStrictProvenanceRequired(false);
            }
        });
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
