package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpService;
import opensuite.ui.api.RepeaterHost;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.v1.V1RestrictedHttpTransport.WireChannel;
import opensuite.v1.V1RestrictedHttpTransport.WireChannelFactory;
import opensuite.v1.V1RestrictedHttpTransport.WireListener;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** B-2E lifecycle tests. All handles are in memory. No TCP or operational admission. */
public final class V1ListenerFailureTest {
    private static final HttpService ORIGIN = new HttpService("127.0.0.1", 48171, false);

    static class Listener implements WireListener, WireChannelFactory {
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final AtomicInteger binds = new AtomicInteger();
        final AtomicInteger accepts = new AtomicInteger();
        final AtomicInteger closes = new AtomicInteger();
        volatile boolean closed;
        volatile boolean refuseClose;
        volatile Thread acceptor;

        @Override public WireListener bindLoopback(int port) {
            Expect.equal(binds.incrementAndGet(), 1, "No listener restart");
            return this;
        }

        @Override public WireChannel accept() throws IOException {
            acceptor = Thread.currentThread();
            accepts.incrementAndGet();
            entered.countDown();
            try {
                if (!release.await(8, TimeUnit.SECONDS)) throw new AssertionError("Test listener stalled");
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new AssertionError(ex);
            }
            throw new IOException(closed ? "expected close" : "simulated unexpected accept failure");
        }

        @Override public WireChannel connectApprovedOrigin(HttpService service, int c, int r) {
            throw new AssertionError("No upstream request expected");
        }

        @Override public boolean isClosed() { return closed; }

        @Override public void close() throws IOException {
            Expect.isFalse(Thread.currentThread() == acceptor, "Shutdown owned outside acceptor");
            closes.incrementAndGet();
            if (refuseClose) throw new IOException("simulated close failure");
            closed = true;
            release.countDown();
        }

        void fail() throws InterruptedException {
            Expect.isTrue(entered.await(2, TimeUnit.SECONDS), "Entered accept");
            release.countDown();
            acceptor.join(2000);
            Expect.isFalse(acceptor.isAlive(), "Acceptor exited without joining itself");
            Expect.equal(accepts.get(), 1, "No retry");
        }
    }

    private static V1OperationalGrant grant() {
        return V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN);
    }

    private static Scope scope() {
        Scope scope = new Scope();
        scope.includeSite(ORIGIN);
        return scope;
    }

    private static void denied(Runnable action) {
        try {
            action.run();
            throw new AssertionError("Expected stale authority rejection");
        } catch (SecurityException expected) { }
    }

    private static final class Fixture {
        final Listener listener = new Listener();
        final V1ConsentGate gate = new V1ConsentGate();
        final V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticLabProfile();
        final V1ConsentGate.ConsentToken token;
        final V1TransportAdmission admission;
        final V1LoopbackProxyAdapter proxy;

        Fixture() {
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            token = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
            admission = new V1TransportAdmission(gate, cfg, scope(), new Settings());
            var store = new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
            store.bindAdmission(admission);
            store.bindSession(gate.gateId(), token.sessionId());
            var accountant = new V1ResourceAccountant(cfg);
            var transport = new V1RestrictedHttpTransport(grant(), admission, store, accountant, listener);
            proxy = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            proxy.activate(cfg.listenerCopy(), gate, token);
        }

        V1TransportAdmission.AdmissionReceipt receipt() {
            return admission.admitOutbound(token, ORIGIN, "GET", "/", 64, 0);
        }
    }

    @FunctionalInterface private interface Check { void run() throws Exception; }

    private static void check(String name, Check action) {
        Harness.test(name, () -> {
            try { action.run(); }
            catch (Exception ex) { throw new AssertionError(ex); }
        });
    }

    public static void main(String[] args) {
        Harness.suite("B-2E acceptor lifecycle");
        check("B2E-01 lost acceptor invalidates admission even while the socket remains open", () -> {
            var f = new Fixture();
            try {
                var receipt = f.receipt();
                f.listener.fail();
                Expect.isTrue(f.gate.listenerFailed(), "Terminal listener fault recorded");
                Expect.equal(f.gate.state(), V1ConsentGate.State.CLOSED, "Session closed");
                Expect.isFalse(f.proxy.isActive(), "No active proxy");
                var status = f.proxy.statusSnapshot();
                Expect.isTrue(!status.listenerActive() && status.physicalHandleOpen()
                        && !status.verifiedZeroListeners(), "Physical residue remains visible");
                denied(() -> f.admission.verifyStillValid(receipt));
                denied(f::receipt);
                denied(() -> f.gate.authorizeListener(f.cfg.listenerCopy(), true));
            } finally { f.gate.cancelOrClose("fixture end"); }
            Expect.isTrue(f.proxy.statusSnapshot().verifiedZeroListeners(), "Verified release");
            Expect.isTrue(f.proxy.accountant().verifyZeroLeaks(), "Accountant drained");
        });
        check("B2E-02 accept failure wakes the blocked session and returns a failure", () -> {
            var listener = new Listener();
            var stop = new CountDownLatch(1);
            var launched = new CountDownLatch(1);
            var proxyRef = new AtomicReference<V1LoopbackProxyAdapter>();
            var owner = new FutureTask<Void>(() -> {
                V1OperationalEntryPoint.runSession(grant(), V1TransportConfig.restrictedSyntheticLabProfile(),
                        scope(), new Settings(), listener, (g, s, proxy, rep, store, token, cfg, close) -> {
                            proxyRef.set(proxy);
                            launched.countDown();
                            return null;
                        }, stop, false);
                return null;
            });
            Thread thread = new Thread(owner, "offline-session-owner");
            thread.start();
            try {
                Expect.isTrue(launched.await(3, TimeUnit.SECONDS), "Session started");
                listener.fail();
                try {
                    owner.get(4, TimeUnit.SECONDS);
                    throw new AssertionError("Session reported success after accept failure");
                } catch (ExecutionException ex) {
                    Expect.isTrue(ex.getCause() instanceof IllegalStateException
                            && ex.getCause().getMessage().contains("acceptor terminated"), "Owner propagated fault");
                }
                Expect.equal(stop.getCount(), 0L, "Failure signaled stop without user close");
                Expect.equal(listener.closes.get(), 1, "Single owner close");
                Expect.isTrue(proxyRef.get().statusSnapshot().verifiedZeroListeners(), "Handle released");
                Expect.isTrue(proxyRef.get().accountant().verifyZeroLeaks(), "Zero leaks");
            } finally {
                stop.countDown();
                thread.join(4000);
                Expect.isFalse(thread.isAlive(), "Owner terminated");
            }
        });
        check("B2E-03 normal close unblocks accept without a false fault", () -> {
            var f = new Fixture();
            Expect.isTrue(f.listener.entered.await(2, TimeUnit.SECONDS), "Accept blocked");
            f.gate.cancelOrClose("owner stop");
            Expect.isFalse(f.gate.listenerFailed(), "Deliberate shutdown");
            Expect.isFalse(f.listener.acceptor.isAlive(), "Joined");
            Expect.isTrue(f.proxy.statusSnapshot().verifiedZeroListeners(), "Verified release");
        });
        check("B2E-04 revoked generation cannot close a successor authorization", () -> {
            var f = new Fixture();
            try {
                f.gate.revokeListener();
                Expect.isFalse(f.gate.listenerFailed(), "Revocation is normal");
                var successor = f.gate.authorizeListener(f.cfg.listenerCopy(), f.cfg.configFingerprint(), true);
                f.gate.listenerTerminatedUnexpectedly(f.token);
                f.gate.requireTransportToken(successor, f.cfg);
                Expect.isFalse(f.gate.listenerFailed(), "Stale notification ignored");
                Expect.equal(f.listener.binds.get(), 1, "Authorization did not rebind");
            } finally { f.gate.cancelOrClose("fixture end"); }
        });
        check("B2E-05 failed cleanup stays quarantined with handle retained", () -> {
            var f = new Fixture();
            f.listener.fail();
            f.listener.refuseClose = true;
            try {
                f.gate.cancelOrClose("forced cleanup fault");
                throw new AssertionError("Missing cleanup failure");
            } catch (V1ConsentGate.CleanupException expected) {
                Expect.isTrue(f.gate.isCleanupQuarantined(), "Gate quarantined");
                Expect.isFalse(f.proxy.statusSnapshot().verifiedZeroListeners(), "Handle not cleared");
                Expect.isFalse(f.proxy.isActive(), "Unusable handle");
            } finally {
                f.listener.refuseClose = false;
                f.listener.close(); // release only the in-memory test double
            }
        });
        check("B2E-06 closed handle during startup never launches a window", () -> {
            var listener = new Listener();
            listener.closed = true;
            try {
                V1OperationalEntryPoint.runSession(grant(), V1TransportConfig.restrictedSyntheticLabProfile(),
                        scope(), new Settings(), listener, (g, s, proxy, rep, store, token, cfg, close) -> {
                            throw new AssertionError("Unexpected launch");
                        }, new CountDownLatch(1), false);
                throw new AssertionError("Expected failed activation");
            } catch (SecurityException expected) {
                Expect.isTrue(expected.getMessage().contains("open handle"), "Early failure surfaced");
            }
            Expect.equal(listener.closes.get(), 1, "Early handle owned through teardown");
        });
        check("B2E-07 terminal listener failure cancels a physical Repeater operation", () -> {
            var started = new CountDownLatch(1);
            var canceled = new CountDownLatch(1);
            var result = new AtomicReference<RepeaterHost.SendOutcome>();
            var callbacks = new AtomicInteger();
            var adapter = new AtomicReference<V1RepeaterTransportAdapter>();
            var listener = new Listener() {
                @Override public WireChannel connectApprovedOrigin(HttpService service, int connect, int handshake,
                                                                   int read, HttpClient.Cancel cancel) throws IOException {
                    cancel.registerCloseable(canceled::countDown);
                    started.countDown();
                    try {
                        if (!canceled.await(3, TimeUnit.SECONDS)) throw new AssertionError("No cancellation");
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError(ex);
                    }
                    throw new IOException("canceled");
                }
            };
            var cfg = V1TransportConfig.restrictedSyntheticLabProfile();
            var stop = new CountDownLatch(1);
            try {
                V1OperationalEntryPoint.runSession(grant(), cfg, scope(), new Settings(), listener,
                        (gate, settings, proxy, rep, store, token, config, close) -> {
                            adapter.set(rep);
                            byte[] request = "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                                    .getBytes(StandardCharsets.US_ASCII);
                            rep.send(token, new RepeaterHost.SendRequest(
                                    new RepeaterHost.SendToken("test", 1, 7, gate.epoch(), null),
                                    ORIGIN, "GET", "/", request, "HTTP/1.1"), outcome -> {
                                        callbacks.incrementAndGet();
                                        result.set(outcome);
                                    });
                            Expect.isTrue(started.await(2, TimeUnit.SECONDS), "Operation started");
                            listener.fail();
                            Expect.equal(stop.getCount(), 0L, "Failure reached owner before wait");
                            return null;
                        }, stop, false);
                throw new AssertionError("Missing terminal fault");
            } catch (IllegalStateException ex) {
                Expect.isTrue(ex.getMessage().contains("acceptor terminated"), "Terminal failure propagated");
            }
            Expect.equal(canceled.getCount(), 0L, "Cancellation reached physical channel");
            Expect.equal(callbacks.get(), 1, "Single completion");
            Expect.isTrue(result.get().cancelled() && !result.get().ok(), "No successful Repeater result");
            Expect.equal(adapter.get().activePhysicalOperationCount(), 0, "No remaining physical work");
            Expect.isTrue(adapter.get().accountant().verifyZeroLeaks(), "No resource leaks");
        });
        System.exit(Harness.report());
    }
}
