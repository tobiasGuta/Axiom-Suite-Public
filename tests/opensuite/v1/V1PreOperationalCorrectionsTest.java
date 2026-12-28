package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.RepeaterHost;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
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
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Focused offline verification for direct-review findings RV-14 through RV-18.
 * Exercises concrete transport handlers, operational entry point lifecycle,
 * physical cancellation, discard cleanup, and pre-allocation buffer reservation
 * using offline I/O doubles (zero OS sockets, zero approval files).
 */
public final class V1PreOperationalCorrectionsTest {

    private static final HttpService LAB_ORIGIN = new HttpService("127.0.0.1", 48171, false);

    public static void main(String[] args) {
        new V1PreOperationalCorrectionsTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("AX-V1-TRANSPORT-01A.2 pre-operational corrections (RV-14 through RV-18)");

        // --- RV-14: Operational grant authenticity ---
        Harness.test("RV-14 removes caller-supplied EnvironmentVerifier and never grants live sockets offline", () -> {
            for (Method m : V1OperationalGrant.class.getMethods()) {
                for (Class<?> pt : m.getParameterTypes()) {
                    if (pt.getSimpleName().contains("EnvironmentVerifier")) {
                        throw new AssertionError("V1OperationalGrant must not expose EnvironmentVerifier parameter: " + m);
                    }
                }
            }

            V1OperationalGrant offlineGrant;
            if (V1LabFixtures.posix("RV-14 symlink and approval file")) {
                Path temp = createTempDir("rv14-grant");
                try {
                    String digest = "b".repeat(64);
                    Path approval = temp.resolve("approval");
                    Path symlink = temp.resolve("approval-link");
                    Files.writeString(approval,
                            V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                            + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                            + digest + "\nsess-rv14\n");
                    Files.setPosixFilePermissions(approval, Set.of(PosixFilePermission.OWNER_READ));
                    Files.createSymbolicLink(symlink, approval);

                    expectSecurity(() -> V1OperationalGrant.validateApprovalFileOfflineOnly(
                            symlink, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, digest),
                            "symlinked approval file rejected");
                    expectSecurity(() -> V1OperationalGrant.validateApprovalFileOfflineOnly(
                            approval, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, "c".repeat(64)),
                            "mismatched runtime digest rejected");

                    offlineGrant = V1OperationalGrant.validateApprovalFileOfflineOnly(
                            approval, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, digest);
                    Expect.isFalse(offlineGrant.liveSocketsPermitted(), "offline validated grant has liveSocketsPermitted=false");
                } catch (IOException e) {
                    throw new RuntimeException(e);
                } finally {
                    deleteTree(temp);
                }
            } else {
                offlineGrant = V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN);
            }

            // RealLoopbackSocketFactory refuses both bind and connect on offline grant
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            V1RestrictedHttpTransport realTransport = new V1RestrictedHttpTransport(offlineGrant, admission, store, accountant);
            expectSecurity(() -> realTransport.bindLoopback("127.0.0.1", 48172, cfg),
                    "RealLoopbackSocketFactory refuses bindLoopback without live operational grant");
            V1TransportAdmission.AdmissionReceipt receipt = admission.admitOutbound(tok, LAB_ORIGIN, "GET", "/", 64, 0);
            HttpClient.Result res = realTransport.forward(receipt,
                    new HttpMessage("GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)),
                    null);
            Expect.isFalse(res.ok(), "RealLoopbackSocketFactory refuses connect without live operational grant");
        });

        // --- RV-15: Unified receipt-based admission on concrete proxy handler ---
        Harness.test("RV-15 concrete proxy handler enforces unified receipt admission before connect and publication", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            store.bindAdmission(admission);

            AtomicInteger upstreamConnects = new AtomicInteger(0);
            BlockingQueue<TestChannel> queue = new ArrayBlockingQueue<>(4);
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN),
                    admission, store, accountant,
                    new V1RestrictedHttpTransport.WireChannelFactory() {
                        @Override
                        public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                            AtomicBoolean closed = new AtomicBoolean(false);
                            return new V1RestrictedHttpTransport.WireListener() {
                                @Override public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                                    if (closed.get()) throw new EOFException("closed");
                                    try {
                                        TestChannel ch = queue.take();
                                        if (ch.poison) throw new EOFException("closed");
                                        return ch;
                                    } catch (InterruptedException ie) {
                                        Thread.currentThread().interrupt();
                                        throw new EOFException("int");
                                    }
                                }
                                @Override public boolean isClosed() { return closed.get(); }
                                @Override public void close() { closed.set(true); queue.offer(TestChannel.poison()); }
                            };
                        }

                        @Override
                        public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(
                                HttpService approvedOrigin, int connectTimeoutMs, int readTimeoutMs) {
                            upstreamConnects.incrementAndGet();
                            return new TestChannel("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                    .getBytes(StandardCharsets.US_ASCII), new ByteArrayOutputStream(), null);
                        }
                    });
            V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            proxy.activate(cfg.listenerCopy(), gate, tok);

            // Mutate live Scope after activation -> concrete proxy handler must refuse BEFORE upstream connect
            scope.excludeUrl(LAB_ORIGIN, "/status", false);
            CountDownLatch c1Done = new CountDownLatch(1);
            ByteArrayOutputStream out1 = new ByteArrayOutputStream();
            queue.add(new TestChannel(
                    "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII),
                    out1, c1Done::countDown));
            try {
                Expect.isTrue(c1Done.await(5, TimeUnit.SECONDS), "proxy handled request under mutated scope");
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            Expect.equal(upstreamConnects.get(), 0, "concrete proxy refused request BEFORE connecting to upstream");
            Expect.isTrue(out1.toString(StandardCharsets.US_ASCII).startsWith("HTTP/1.1 403 "),
                    "concrete proxy returned 403 on invalidated Scope snapshot");
            Expect.equal(store.metrics().currentRecords(), 0, "no exchange published on admission denial");

            gate.revokeListener();
            Expect.isTrue(accountant.verifyZeroLeaks(), "zero leaks after unified admission denial");
        });

        // --- RV-16: Physical cancellation & delayed physical lease release ---
        Harness.test("RV-16 separates logical cancellation from physical lease release and closes blocked WireChannel", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg); // maxActiveOutbound = 2
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindSession(gate.gateId(), tok.sessionId());
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());

            // 1. Hung double: cancel() finalizes logically immediately, but physical permit stays held until callback!
            AtomicReference<Consumer<HttpClient.Result>> hungCallback = new AtomicReference<>();
            V1RepeaterTransportAdapter rep = new V1RepeaterTransportAdapter(admission, store, (r, req, c, cb) -> hungCallback.set(cb), accountant);
            byte[] reqBytes = "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            List<RepeaterHost.SendOutcome> outs = new ArrayList<>();
            RepeaterHost.CancelHandle h = rep.send(tok, new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("t", 1, 501, tok.epoch(), null),
                    LAB_ORIGIN, "GET", "/", reqBytes, "HTTP/1.1"), outs::add);
            h.cancel();

            Expect.equal(outs.size(), 1, "logical cancellation outcome delivered immediately");
            Expect.isTrue(outs.get(0).cancelled(), "outcome marked cancelled");
            Expect.equal(rep.activeLogicalOperationCount(), 0, "logicalInFlight is 0");
            Expect.equal(rep.activePhysicalOperationCount(), 1, "physicalInFlight still 1 until physical termination");
            Expect.equal(accountant.telemetry().availableOutbound(), 1, "outbound permit NOT prematurely released while physical op active");

            boolean timedOut = false;
            try {
                rep.cancelAllAndVerifyTerminated(30);
            } catch (IllegalStateException expected) {
                timedOut = true;
            }
            Expect.isTrue(timedOut, "cancelAllAndVerifyTerminated surfaces stuck physical operation");

            // Now physical transport finishes -> permit is released, late callback ignored
            hungCallback.get().accept(new HttpClient.Result());
            Expect.equal(rep.activePhysicalOperationCount(), 0, "physicalInFlight cleared after termination");
            Expect.equal(outs.size(), 1, "late callback after logical cancel did not emit duplicate outcome");
            Expect.isTrue(accountant.verifyZeroLeaks(), "zero leaks after physical termination");

            // 2. Concrete WireChannel blocked in read(): cancel() closes channel via HttpClient.Cancel and unblocks worker!
            AtomicBoolean channelClosed = new AtomicBoolean(false);
            CountDownLatch readStarted = new CountDownLatch(1);
            V1RestrictedHttpTransport blockingTransport = new V1RestrictedHttpTransport(
                    V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN),
                    admission, store, accountant,
                    new V1RestrictedHttpTransport.WireChannelFactory() {
                        @Override public V1RestrictedHttpTransport.WireListener bindLoopback(int port) { return null; }
                        @Override public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(
                                HttpService approvedOrigin, int ct, int rt) {
                            return new V1RestrictedHttpTransport.WireChannel() {
                                final InputStream blockingIn = new InputStream() {
                                    @Override public int read() throws IOException {
                                        readStarted.countDown();
                                        long end = System.currentTimeMillis() + 5000;
                                        while (!channelClosed.get() && System.currentTimeMillis() < end) {
                                            try { Thread.sleep(10); } catch (InterruptedException e) { throw new EOFException("int"); }
                                        }
                                        throw new EOFException("closed");
                                    }
                                };
                                @Override public InputStream input() { return blockingIn; }
                                @Override public OutputStream output() { return OutputStream.nullOutputStream(); }
                                @Override public void setTimeoutMs(int t) {}
                                @Override public boolean isClosed() { return channelClosed.get(); }
                                @Override public void close() { channelClosed.set(true); }
                            };
                        }
                    });
            V1RepeaterTransportAdapter concreteRep = new V1RepeaterTransportAdapter(admission, store, blockingTransport, accountant);
            RepeaterHost.CancelHandle h2 = concreteRep.send(tok, new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("t", 2, 502, tok.epoch(), null),
                    LAB_ORIGIN, "GET", "/", reqBytes, "HTTP/1.1"), out -> {});
            try {
                Expect.isTrue(readStarted.await(3, TimeUnit.SECONDS), "blocked read started");
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            h2.cancel();
            Expect.isTrue(channelClosed.get(), "HttpClient.Cancel closed physical WireChannel");
            concreteRep.cancelAllAndVerifyTerminated(2000);
            Expect.isTrue(accountant.verifyZeroLeaks(), "blocked physical channel terminated and released permits");
        });

        // --- RV-17: Discarded queued tasks + startup failure cleanup ---
        Harness.test("RV-17 cleans up discarded queued tasks on shutdown and rolls back on startup failure", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile(); // maxWorkers=2, maxQueueDepth=2
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            CountDownLatch workersEntered = new CountDownLatch(2);
            CountDownLatch releaseWorkers = new CountDownLatch(1);
            for (int i = 0; i < 2; i++) {
                V1ResourceAccountant.Lease l = accountant.tryAcquireInbound();
                accountant.submit(() -> {
                    workersEntered.countDown();
                    try { releaseWorkers.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                    l.close();
                }, l::close);
            }
            try {
                Expect.isTrue(workersEntered.await(3, TimeUnit.SECONDS), "workers saturated");
            } catch (InterruptedException e) {
                throw new RuntimeException(e);
            }
            AtomicInteger discarded = new AtomicInteger(0);
            for (int i = 0; i < 2; i++) {
                V1ResourceAccountant.Lease ql = accountant.tryAcquireInbound();
                Expect.isTrue(accountant.submit(() -> ql.close(), () -> {
                    discarded.incrementAndGet();
                    ql.close();
                }), "queued task accepted");
            }
            accountant.beginShutdown();
            releaseWorkers.countDown();
            Expect.isTrue(accountant.awaitTermination(2000), "accountant terminated");
            Expect.equal(discarded.get(), 2, "both discarded queued tasks ran onDiscard cleanup");
            Expect.isTrue(accountant.verifyZeroLeaks(), "zero leaked permits after discarded queue shutdown");

            // Startup failure after proxy activation must roll back cleanly
            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            AtomicBoolean listenerClosed = new AtomicBoolean(false);
            V1RestrictedHttpTransport.WireChannelFactory startupFactory = new V1RestrictedHttpTransport.WireChannelFactory() {
                @Override public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                    return new V1RestrictedHttpTransport.WireListener() {
                        @Override public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                            while (!listenerClosed.get()) {
                                try { Thread.sleep(10); } catch (InterruptedException e) { throw new EOFException("int"); }
                            }
                            throw new EOFException("closed");
                        }
                        @Override public boolean isClosed() { return listenerClosed.get(); }
                        @Override public void close() { listenerClosed.set(true); }
                    };
                }
                @Override public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(HttpService o, int ct, int rt) { return null; }
            };
            boolean startupFailed = false;
            try {
                V1OperationalEntryPoint.runSession(
                        V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN),
                        cfg, scope, new Settings(), startupFactory,
                        (g, s, proxy, rep, store, tok, c, onClose) -> {
                            throw new IllegalStateException("simulated-ui-startup-failure");
                        },
                        new CountDownLatch(1), false);
            } catch (IllegalStateException expected) {
                startupFailed = "simulated-ui-startup-failure".equals(expected.getMessage());
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                HttpClient.setGate(null);
                HttpClient.setStrictFailClosedMode(false);
                opensuite.core.NetworkConfig.setStrictMandatoryTls(false);
                opensuite.core.NetworkConfig.bind(null);
                opensuite.proxy.CertificateAuthority.setStrictCustodyOnly(false);
                opensuite.engine.FedoraSecretService.setStrictProvenanceRequired(false);
            }
            Expect.isTrue(startupFailed, "startup failure surfaced");
            Expect.isTrue(listenerClosed.get(), "listener closed on startup failure after activation");
        });

        // --- RV-18: Pre-allocation buffer reservation in V1RestrictedHttpCodec ---
        Harness.test("RV-18 reserves aggregate buffer budget before allocating head or response buffers", () -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            V1ResourceAccountant.Lease exhaust = accountant.tryReserveBuffer(cfg.maxAggregateBufferBytes() - 100);
            Expect.isTrue(exhaust != null, "buffer nearly exhausted");

            boolean rejected503 = false;
            try {
                V1RestrictedHttpCodec.readHead(
                        new ByteArrayInputStream("GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)),
                        cfg.maxRequestHeaderBytes(), 400, accountant);
            } catch (V1RestrictedHttpCodec.HttpRejectException re) {
                rejected503 = re.statusCode() == 503;
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
            Expect.isTrue(rejected503, "readHead rejected with 503 before allocating buffer when budget insufficient");
            exhaust.close();
            Expect.isTrue(accountant.verifyZeroLeaks(), "buffer budget clean after pre-allocation 503");
        });
    }

    private static final class TestChannel implements V1RestrictedHttpTransport.WireChannel {
        final boolean poison;
        private final InputStream in;
        private final OutputStream out;
        private final Runnable onClose;
        private volatile boolean closed;

        static TestChannel poison() { return new TestChannel(); }
        private TestChannel() { this.poison = true; this.in = InputStream.nullInputStream(); this.out = OutputStream.nullOutputStream(); this.onClose = null; }
        TestChannel(byte[] inputBytes, OutputStream out, Runnable onClose) {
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
}
