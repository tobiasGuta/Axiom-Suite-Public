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
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Offline verification for AX-V1-TRANSPORT-01A.2-CLOSURE (RV-14, RV-16, RV-17, RV-18).
 * Uses strictly in-memory / mock WireChannel doubles with ZERO OS sockets or real approvals.
 */
public final class V1QualificationClosureTest {

    private static final HttpService LAB_ORIGIN = new HttpService("127.0.0.1", 48171, false);

    public static void main(String[] args) {
        new V1QualificationClosureTest().run();
        System.exit(Harness.report());
    }

    @FunctionalInterface
    private interface ThrowingBlock {
        void run() throws Exception;
    }

    private static Runnable unchecked(ThrowingBlock block) {
        return () -> {
            try {
                block.run();
            } catch (RuntimeException | Error ex) {
                throw ex;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        };
    }

    public void run() {
        Harness.suite("AX-V1-TRANSPORT-01A.2-CLOSURE RV-14..RV-18 terminal ownership & buffer lifetime");

        Harness.test("RV-14 rejects malformed or whitespace-bearing session IDs in approval contract", unchecked(() -> {
            Path temp = Files.createTempDirectory("ax-closure-rv14-");
            try {
                String digest = "d".repeat(64);
                Path badApproval = temp.resolve("approval");
                Files.writeString(badApproval,
                        V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                        + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                        + digest + "\nbad session with space\n");
                Files.setPosixFilePermissions(badApproval, Set.of(PosixFilePermission.OWNER_READ));
                try {
                    V1OperationalGrant.validateApprovalFileOfflineOnly(
                            badApproval, V1OperationalGrant.STAGE_B1_MISSION_ID,
                            V1OperationalGrant.STAGE_B1_ORIGIN, digest);
                    throw new AssertionError("Expected SecurityException for whitespace sessionId");
                } catch (SecurityException expected) {
                    Expect.isTrue(expected.getMessage().contains("invalid/mismatch"), "sessionId rejected cleanly");
                }
            } finally {
                deleteRecursively(temp);
            }
        }));

        Harness.test("RV-16/17 discarded queued Repeater task and uncaught Error never strand physical leases", unchecked(() -> {
            V1TransportConfig cfg = new V1TransportConfig.Builder(V1ListenerPolicy.defaultInactiveListener())
                    .allowedMethods(Set.of("GET"))
                    .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                    .allowedPaths(Set.of("/catalog"))
                    .maxWorkers(1)
                    .maxQueueDepth(1)
                    .maxActiveInbound(2)
                    .maxActiveOutbound(2)
                    .build();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(12, 24576);
            store.bindAdmission(admission);
            store.bindSession(gate.gateId(), tok.sessionId());

            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            CountDownLatch firstEntered = new CountDownLatch(1);
            CountDownLatch releaseFirst = new CountDownLatch(1);
            V1RestrictedHttpTransport.WireChannelFactory blockingFactory = new V1RestrictedHttpTransport.WireChannelFactory() {
                @Override
                public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                    throw new UnsupportedOperationException("No listener in Repeater test");
                }

                @Override
                public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(
                        HttpService origin, int cto, int rto) {
                    firstEntered.countDown();
                    try {
                        releaseFirst.await(3, TimeUnit.SECONDS);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                    }
                    throw new AssertionError("Simulated fatal Error inside worker");
                }
            };
            V1OperationalGrant syntheticGrant = createOfflineGrant();
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    syntheticGrant, admission, store, accountant, blockingFactory);
            V1RepeaterTransportAdapter adapter = new V1RepeaterTransportAdapter(
                    admission, store, transport, accountant);

            byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            CountDownLatch outcomes = new CountDownLatch(2);
            AtomicReference<RepeaterHost.SendOutcome> op1Out = new AtomicReference<>();
            AtomicReference<RepeaterHost.SendOutcome> op2Out = new AtomicReference<>();

            RepeaterHost.SendRequest r1 = new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("tab-1", 1, 1001, gate.epoch(), null),
                    LAB_ORIGIN, "GET", "/catalog", reqBytes, "HTTP/1.1");
            RepeaterHost.SendRequest r2 = new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("tab-1", 2, 1002, gate.epoch(), null),
                    LAB_ORIGIN, "GET", "/catalog", reqBytes, "HTTP/1.1");

            adapter.send(tok, r1, out -> { op1Out.set(out); outcomes.countDown(); });
            Expect.isTrue(firstEntered.await(2, TimeUnit.SECONDS), "first worker entered transport");
            adapter.send(tok, r2, out -> { op2Out.set(out); outcomes.countDown(); });

            // Shutdown while op1 awaits inside transport and op2 sits in queue
            releaseFirst.countDown();
            accountant.awaitTermination(2000);
            adapter.cancelAllAndVerifyTerminated(2000);

            Expect.isTrue(outcomes.await(2, TimeUnit.SECONDS), "both terminal outcomes delivered");
            Expect.isTrue(op1Out.get() != null && !op1Out.get().ok(), "Error outcome recorded for op1");
            Expect.isTrue(op2Out.get() != null && !op2Out.get().ok(), "Discarded outcome recorded for op2");
            Expect.equal(0, adapter.activePhysicalOperationCount(), "zero stranded physical Repeater ops");
            Expect.isTrue(accountant.verifyZeroLeaks(), "accountant verified zero leaked permits/buffers");
        }));

        Harness.test("RV-17 surfaces socket close failure instead of suppressing IOException and quarantines close", unchecked(() -> {
            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Scope scope = new Scope();
            scope.includeSite(LAB_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(12, 24576);
            store.bindAdmission(admission);
            store.bindSession(gate.gateId(), tok.sessionId());
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            byte[] reqPacket = "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] respPacket = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    .getBytes(StandardCharsets.US_ASCII);

            CountDownLatch channelHandled = new CountDownLatch(1);
            AtomicInteger availableBufferDuringClientWrite = new AtomicInteger(-1);

            V1RestrictedHttpTransport.WireChannel clientDouble = new V1RestrictedHttpTransport.WireChannel() {
                private volatile boolean closed;
                private final OutputStream out = new ByteArrayOutputStream() {
                    @Override
                    public void write(byte[] b, int off, int len) {
                        availableBufferDuringClientWrite.set(accountant.telemetry().availableBufferBytes());
                        super.write(b, off, len);
                    }
                };
                @Override public InputStream input() { return new ByteArrayInputStream(reqPacket); }
                @Override public OutputStream output() { return out; }
                @Override public void setTimeoutMs(int timeoutMs) {}
                @Override public boolean isClosed() { return closed; }
                @Override public void close() throws IOException {
                    closed = true;
                    channelHandled.countDown();
                    throw new IOException("simulated client close failure");
                }
            };

            V1RestrictedHttpTransport.WireChannel upstreamDouble = new V1RestrictedHttpTransport.WireChannel() {
                private volatile boolean closed;
                private final ByteArrayOutputStream out = new ByteArrayOutputStream();
                @Override public InputStream input() { return new ByteArrayInputStream(respPacket); }
                @Override public OutputStream output() { return out; }
                @Override public void setTimeoutMs(int timeoutMs) {}
                @Override public boolean isClosed() { return closed; }
                @Override public void close() { closed = true; }
            };

            CountDownLatch acceptedOnce = new CountDownLatch(1);
            V1RestrictedHttpTransport.WireListener listenerDouble = new V1RestrictedHttpTransport.WireListener() {
                private volatile boolean closed;
                @Override public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                    if (acceptedOnce.getCount() > 0) {
                        acceptedOnce.countDown();
                        return clientDouble;
                    }
                    while (!closed) {
                        try { Thread.sleep(20); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
                    }
                    throw new IOException("listener closed");
                }
                @Override public boolean isClosed() { return closed; }
                @Override public void close() { closed = true; }
            };

            V1RestrictedHttpTransport.WireChannelFactory factory = new V1RestrictedHttpTransport.WireChannelFactory() {
                @Override public V1RestrictedHttpTransport.WireListener bindLoopback(int port) { return listenerDouble; }
                @Override public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(HttpService o, int c, int r) {
                    return upstreamDouble;
                }
            };

            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    createOfflineGrant(), admission, store, accountant, factory);
            V1LoopbackProxyAdapter.DriverHandle handle = transport.bindLoopback("127.0.0.1", 48172, cfg, () -> tok);

            Expect.isTrue(channelHandled.await(2, TimeUnit.SECONDS), "proxy client channel handled");
            // Wait briefly for handleClientChannel finally block
            Thread.sleep(60);

            // RV-18 verification: while client.output().write(responseWire) executed,
            // BOTH reqWireBytes (68) and respWireBytes (87) remained reserved in accountant!
            int expectedMax = cfg.maxAggregateBufferBytes();
            Expect.isTrue(availableBufferDuringClientWrite.get() >= 0
                            && availableBufferDuringClientWrite.get() <= expectedMax - (reqPacket.length + respPacket.length),
                    "wire-buffer lease still active during client write: avail=" + availableBufferDuringClientWrite.get());

            IllegalStateException firstCloseErr = null;
            try {
                handle.close();
                throw new AssertionError("Expected handle.close() to surface channel.close failure");
            } catch (IllegalStateException ex) {
                firstCloseErr = ex;
            }
            Expect.isTrue(firstCloseErr.getMessage().contains("simulated client close failure"),
                    "close surfaced exact channel.close failure: " + firstCloseErr.getMessage());

            // Second close remains quarantined and refuses to claim success
            try {
                handle.close();
                throw new AssertionError("Expected repeated close() after failure to stay quarantined");
            } catch (IllegalStateException quarantined) {
                Expect.isTrue(quarantined.getMessage().contains("quarantined"), "cleanup quarantine enforced");
            }
            Expect.isTrue(accountant.verifyZeroLeaks(), "accountant permits and buffers still returned cleanly");
        }));

        Harness.test("Defect 3: V1OperationalEntryPoint.runSession surfaces failed worker termination", unchecked(() -> {
            Path temp = Files.createTempDirectory("ax-errata-term-");
            try {
                String digest = "f".repeat(64);
                Path approval = temp.resolve("approval");
                Files.writeString(approval,
                        V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                        + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                        + digest + "\nsess-errata-term\n");
                Files.setPosixFilePermissions(approval, Set.of(PosixFilePermission.OWNER_READ));
                V1OperationalGrant offlineGrant = V1OperationalGrant.validateApprovalFileOfflineOnly(
                        approval, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, digest);

                V1TransportConfig fastDeadlineCfg = new V1TransportConfig.Builder(V1ListenerPolicy.defaultInactiveListener())
                        .allowedMethods(Set.of("GET"))
                        .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                        .allowedPaths(Set.of("/"))
                        .shutdownDeadlineMs(80)
                        .build();

                V1RestrictedHttpTransport.WireChannelFactory inertFactory = new V1RestrictedHttpTransport.WireChannelFactory() {
                    @Override public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
                        return new V1RestrictedHttpTransport.WireListener() {
                            private volatile boolean closed;
                            @Override public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                                while (!closed) {
                                    try { Thread.sleep(20); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
                                }
                                throw new IOException("closed");
                            }
                            @Override public boolean isClosed() { return closed; }
                            @Override public void close() { closed = true; }
                        };
                    }
                    @Override public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(HttpService o, int c, int r) {
                        throw new AssertionError("No outbound connection expected");
                    }
                };

                Scope scope = new Scope();
                scope.includeSite(LAB_ORIGIN);
                Settings settings = new Settings();
                V1DefaultAppearance.install(settings, null);
                CountDownLatch stop = new CountDownLatch(1);
                CountDownLatch workerStarted = new CountDownLatch(1);
                CountDownLatch releaseHungWorker = new CountDownLatch(1);

                try {
                    V1OperationalEntryPoint.runSession(
                            offlineGrant, fastDeadlineCfg, scope, settings, inertFactory,
                            (g, s, proxy, rep, store, tok, cfg, onClose) -> {
                                rep.accountant().submit(() -> {
                                    workerStarted.countDown();
                                    long end = System.currentTimeMillis() + 350L;
                                    while (System.currentTimeMillis() < end) {
                                        try {
                                            releaseHungWorker.await(50, TimeUnit.MILLISECONDS);
                                        } catch (InterruptedException ignored) {
                                        }
                                    }
                                });
                                try {
                                    workerStarted.await(2, TimeUnit.SECONDS);
                                } catch (InterruptedException ie) {
                                    Thread.currentThread().interrupt();
                                }
                                stop.countDown();
                                return null;
                            },
                            stop, false);
                    throw new AssertionError("Expected runSession to throw when awaitTermination returns false");
                } catch (IllegalStateException | V1ConsentGate.CleanupException expected) {
                    Expect.isTrue(expected.getMessage().contains("did not terminate within"),
                            "runSession surfaced failed worker termination: " + expected.getMessage());
                } finally {
                    releaseHungWorker.countDown();
                }
            } finally {
                deleteRecursively(temp);
            }
        }));
    }

    private static V1OperationalGrant createOfflineGrant() throws IOException {
        Path temp = Files.createTempDirectory("ax-closure-grant-");
        try {
            String digest = "e".repeat(64);
            Path approval = temp.resolve("approval");
            Files.writeString(approval,
                    V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                    + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                    + digest + "\nsess-closure-offline\n");
            Files.setPosixFilePermissions(approval, Set.of(PosixFilePermission.OWNER_READ));
            return V1OperationalGrant.validateApprovalFileOfflineOnly(
                    approval, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, digest);
        } finally {
            deleteRecursively(temp);
        }
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) return;
        try (var stream = Files.walk(dir)) {
            for (Path p : stream.sorted(java.util.Comparator.reverseOrder()).toList()) {
                Files.setPosixFilePermissions(p,
                        Files.isDirectory(p)
                                ? Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)
                                : Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                Files.deleteIfExists(p);
            }
        }
    }
}
