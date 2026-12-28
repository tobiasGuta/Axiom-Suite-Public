package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.proxy.ProxyListener;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bounded V1 loopback proxy adapter implementing {@link V1ListenerPolicy.ListenerActivator}.
 *
 * <p>Remains inactive by default, requires explicit {@link V1ConsentGate.State#LISTENER_AUTHORIZED}
 * consent, enforces {@link V1TransportAdmission} per outbound request (a listener token alone
 * never authorizes arbitrary outbound targets), enforces worker/inbound/outbound/buffer budgets,
 * disables automatic redirects and retries, and shuts down deterministically on revocation or close.
 * In Stage A, {@link #INERT_STAGE_A_DRIVER} unconditionally refuses live TCP binding and forwarding.
 */
public final class V1LoopbackProxyAdapter implements V1ListenerPolicy.ListenerActivator {

    public interface DriverHandle {
        void close();
        boolean isOpen();
        // Physical ownership can outlast a failed accept loop.
        default boolean isAccepting() { return isOpen(); }
    }

    public interface LoopbackSocketDriver {
        DriverHandle bindLoopback(String host, int port, V1TransportConfig config);
        default DriverHandle bindLoopback(
                String host,
                int port,
                V1TransportConfig config,
                java.util.function.Supplier<V1ConsentGate.ConsentToken> tokenSupplier) {
            return bindLoopback(host, port, config);
        }
        HttpClient.Result forward(V1TransportAdmission.AdmissionReceipt receipt, HttpMessage request, HttpClient.Cancel cancel);
    }

    public enum RequestDisposition {
        FORWARDED,
        REJECTED_INACTIVE,
        REJECTED_BUDGET,
        REJECTED_MALFORMED,
        REJECTED_POLICY,
        CANCELED,
        TRUNCATED_RESPONSE,
        TRANSPORT_ERROR
    }

    public record HandleResult(
            RequestDisposition disposition,
            HttpMessage response,
            V1BoundedExchangeStore.PublishOutcome publishOutcome,
            String detail) {}

    public static final LoopbackSocketDriver INERT_STAGE_A_DRIVER = new LoopbackSocketDriver() {
        @Override
        public DriverHandle bindLoopback(String host, int port, V1TransportConfig config) {
            throw new SecurityException("Live loopback TCP listener binding is disabled in AX-V1-TRANSPORT-01 Stage A.");
        }

        @Override
        public HttpClient.Result forward(V1TransportAdmission.AdmissionReceipt receipt, HttpMessage request, HttpClient.Cancel cancel) {
            throw new SecurityException("Live proxy outbound forwarding is disabled in AX-V1-TRANSPORT-01 Stage A.");
        }
    };

    private final V1TransportAdmission admission;
    private final V1BoundedExchangeStore store;
    private final LoopbackSocketDriver driver;
    private final V1ResourceAccountant accountant;
    private final Set<HttpClient.Cancel> inFlightCancels = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final List<Runnable> statusListeners = new CopyOnWriteArrayList<>();
    private final Object lifecycleLock = new Object();

    private volatile boolean active;
    private volatile DriverHandle driverHandle;
    private volatile V1ConsentGate activeGate;
    private volatile String boundEndpoint = "";

    public static V1LoopbackProxyAdapter inertStageA(V1TransportAdmission admission, V1BoundedExchangeStore store) {
        return new V1LoopbackProxyAdapter(admission, store, INERT_STAGE_A_DRIVER);
    }

    public V1LoopbackProxyAdapter(
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            LoopbackSocketDriver driver) {
        this(admission, store, driver, new V1ResourceAccountant(admission.config()));
    }

    public V1LoopbackProxyAdapter(
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            LoopbackSocketDriver driver,
            V1ResourceAccountant accountant) {
        this.admission = Objects.requireNonNull(admission, "admission");
        this.store = Objects.requireNonNull(store, "store");
        this.driver = Objects.requireNonNull(driver, "driver");
        this.accountant = Objects.requireNonNull(accountant, "accountant");
        this.boundEndpoint = admission.config().listenerCopy().interfaceLabel();
    }

    public V1ResourceAccountant accountant() { return accountant; }
    public int availableInboundPermits() { return accountant.telemetry().availableInbound(); }
    public int availableOutboundPermits() { return accountant.telemetry().availableOutbound(); }
    public int aggregateBufferUsed() { return admission.config().maxAggregateBufferBytes() - accountant.telemetry().availableBufferBytes(); }

    @Override
    public void activate(ProxyListener validatedListener, V1ConsentGate gate, V1ConsentGate.ConsentToken token) {
        Objects.requireNonNull(gate, "gate");
        gate.requireTransportToken(token, admission.config());
        String presentedFp = V1ListenerPolicy.fingerprint(validatedListener);
        if (!presentedFp.equals(admission.config().listenerFingerprint())) {
            throw new SecurityException("Presented listener does not match bound V1TransportConfig fingerprint.");
        }
        String host = validatedListener.bind == ProxyListener.Bind.LOOPBACK
                ? "127.0.0.1"
                : validatedListener.bindAddress.strip();
        if (!V1ListenerPolicy.isLoopbackAddress(host)) {
            throw new SecurityException("Non-loopback bind refused by V1LoopbackProxyAdapter: " + host);
        }

        // Register listener cleanup hook before binding so concurrent revocation cannot miss teardown
        gate.registerListenerCleanup(this::deactivate);
        synchronized (lifecycleLock) {
            if (active || driverHandle != null) {
                throw new SecurityException("V1LoopbackProxyAdapter is already active or has an unreleased driver handle.");
            }
            gate.requireTransportToken(token, admission.config());
            DriverHandle opened = driver.bindLoopback(host, validatedListener.port, admission.config(), () -> token);
            // Retain ownership even if the acceptor fails before bind returns.
            this.driverHandle = opened;
            if (opened == null || !opened.isAccepting()) {
                throw new SecurityException("Loopback driver failed to return an open handle.");
            }
            this.activeGate = gate;
            this.boundEndpoint = host + ":" + validatedListener.port;
            this.active = true;
        }
        try {
            gate.requireTransportToken(token, admission.config());
        } catch (SecurityException se) {
            deactivate();
            throw se;
        }
        notifyStatusListeners();
    }

    @Override
    public void deactivate() {
        DriverHandle handleToClose;
        synchronized (lifecycleLock) {
            active = false;
            handleToClose = this.driverHandle;
        }
        try {
            synchronized (inFlightCancels) {
                for (HttpClient.Cancel c : inFlightCancels) {
                    try { c.cancel(); } catch (RuntimeException ignored) {}
                }
                inFlightCancels.clear();
            }
            if (handleToClose != null) {
                handleToClose.close();
                // Only clear driverHandle after close() succeeds so failed cleanup retains handle for retryPendingCleanup()
                synchronized (lifecycleLock) {
                    if (this.driverHandle == handleToClose) {
                        this.driverHandle = null;
                    }
                }
            }
        } finally {
            notifyStatusListeners();
        }
    }

    @Override
    public boolean isActive() {
        synchronized (lifecycleLock) {
            return active && driverHandle != null && driverHandle.isAccepting();
        }
    }

    @Override
    public void addStatusListener(Runnable listener) {
        if (listener != null) {
            statusListeners.add(listener);
        }
    }

    @Override
    public V1ListenerPolicy.RuntimeStatusSnapshot statusSnapshot() {
        boolean handleOpen;
        boolean handleUnreleased;
        boolean isAct;
        synchronized (lifecycleLock) {
            DriverHandle h = this.driverHandle;
            handleOpen = h != null && h.isOpen();
            handleUnreleased = h != null;
            isAct = this.active && handleOpen && h.isAccepting();
        }
        String ep = boundEndpoint;
        if (ep == null || ep.isEmpty()) {
            ep = admission.config().listenerCopy().interfaceLabel();
        }
        String origin = admission.config().allowedOrigins().size() == 1
                ? admission.config().allowedOrigins().iterator().next()
                : "";
        String proto;
        if (origin.startsWith("https://")) {
            proto = admission.config().isTlsInterceptionEnabled()
                    ? "HTTPS (Disposable CA)"
                    : "HTTPS (Direct TLS)";
        } else {
            proto = "HTTP/1.1";
        }
        return new V1ListenerPolicy.RuntimeStatusSnapshot(
                isAct, handleOpen, handleUnreleased, ep, proto, origin);
    }

    private void notifyStatusListeners() {
        for (Runnable r : statusListeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
    }

    /**
     * Processes a single bounded request through parsing validation, per-request outbound
     * {@link V1TransportAdmission}, dispatch, revocation/cancellation checks, and bounded store publication.
     */
    public HandleResult handleInbound(
            V1ConsentGate.ConsentToken token,
            HttpService target,
            HttpMessage rawRequest,
            HttpClient.Cancel cancel) {
        if (!isActive()) {
            return new HandleResult(RequestDisposition.REJECTED_INACTIVE, null, null, "Adapter is inactive");
        }
        V1TransportConfig cfg = admission.config();
        V1ResourceAccountant.Lease inboundLease = accountant.tryAcquireInbound();
        if (inboundLease == null) {
            return new HandleResult(RequestDisposition.REJECTED_BUDGET, null, null, "Inbound connection limit reached");
        }
        V1ResourceAccountant.Lease bufferLease = null;
        V1ResourceAccountant.Lease outboundLease = null;
        HttpClient.Cancel effectiveCancel = cancel == null ? new HttpClient.Cancel() : cancel;
        inFlightCancels.add(effectiveCancel);
        try {
            if (rawRequest == null || rawRequest.length() == 0) {
                publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.MALFORMED, "Empty request");
                return new HandleResult(RequestDisposition.REJECTED_MALFORMED, null, null, "Empty request");
            }
            String method = rawRequest.method();
            String path = rawRequest.path();
            if (method == null || method.isBlank() || path == null || path.isBlank()) {
                publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.MALFORMED, "Malformed request line");
                return new HandleResult(RequestDisposition.REJECTED_MALFORMED, null, null, "Malformed request line");
            }
            int headerBytes = rawRequest.bodyOffset();
            int bodyBytes = Math.max(0, rawRequest.length() - headerBytes);
            bufferLease = accountant.tryReserveBuffer(rawRequest.length());
            if (bufferLease == null) {
                return new HandleResult(RequestDisposition.REJECTED_BUDGET, null, null, "Aggregate buffer budget exceeded");
            }

            if (effectiveCancel.cancelled()) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.CANCELED, "Canceled before admission");
                return new HandleResult(RequestDisposition.CANCELED, null, out, "Canceled before admission");
            }

            V1TransportAdmission.AdmissionReceipt receipt;
            try {
                receipt = admission.admitOutbound(token, target, method, path, headerBytes, bodyBytes);
            } catch (SecurityException denied) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.REJECTED_POLICY, denied.getMessage());
                return new HandleResult(RequestDisposition.REJECTED_POLICY, null, out, denied.getMessage());
            }

            try {
                outboundLease = accountant.tryAcquireOutbound(cfg.connectTimeoutMs());
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.CANCELED, "Interrupted waiting for outbound permit");
                return new HandleResult(RequestDisposition.CANCELED, null, out, "Interrupted");
            }
            if (outboundLease == null) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.REJECTED_POLICY, "Outbound concurrency budget exhausted");
                return new HandleResult(RequestDisposition.REJECTED_BUDGET, null, out, "Outbound concurrency budget exhausted");
            }

            try {
                admission.verifyStillValid(receipt);
            } catch (SecurityException stale) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.CANCELED, stale.getMessage());
                return new HandleResult(RequestDisposition.CANCELED, null, out, stale.getMessage());
            }

            if (effectiveCancel.cancelled() || !isActive()) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.CANCELED, "Canceled before dispatch");
                return new HandleResult(RequestDisposition.CANCELED, null, out, "Canceled before dispatch");
            }

            HttpClient.Result res = driver.forward(receipt, rawRequest, effectiveCancel);

            if (effectiveCancel.cancelled() || !isActive()) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.CANCELED, "Canceled during dispatch");
                return new HandleResult(RequestDisposition.CANCELED, null, out, "Canceled during dispatch");
            }
            try {
                admission.verifyStillValid(receipt);
            } catch (SecurityException revokedDuringFlight) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.CANCELED, revokedDuringFlight.getMessage());
                return new HandleResult(RequestDisposition.CANCELED, null, out, revokedDuringFlight.getMessage());
            }

            if (res == null || !res.ok()) {
                String err = res == null ? "Null transport result" : (res.error.isEmpty() ? "Transport failure" : res.error);
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.TRANSPORT_ERROR, err);
                return new HandleResult(RequestDisposition.TRANSPORT_ERROR, null, out, err);
            }
            if (res.redirectsFollowed > 0) {
                var out = publishNonComplete(token, target, rawRequest, V1BoundedExchangeStore.Disposition.REJECTED_POLICY, "Unexpected automatic redirect");
                return new HandleResult(RequestDisposition.REJECTED_POLICY, null, out, "Automatic redirects are prohibited");
            }

            HttpMessage resp = res.response;
            int respHeaderBytes = resp.bodyOffset();
            int respBodyBytes = Math.max(0, resp.length() - respHeaderBytes);
            if (respHeaderBytes > cfg.maxResponseHeaderBytes() || respBodyBytes > cfg.maxResponseBodyBytes()) {
                var out = store.publish(
                        receipt.gateId(), receipt.sessionId(), receipt.consentEpoch(),
                        V1BoundedExchangeStore.Provenance.V1_PROXY,
                        V1BoundedExchangeStore.Disposition.INCOMPLETE_TRUNCATED,
                        cfg.listenerCopy().port, target, rawRequest, null,
                        "Response exceeded V1 size budget");
                return new HandleResult(RequestDisposition.TRUNCATED_RESPONSE, null, out, "Response exceeded V1 size budget");
            }

            var out = store.publish(
                    receipt.gateId(), receipt.sessionId(), receipt.consentEpoch(),
                    V1BoundedExchangeStore.Provenance.V1_PROXY,
                    V1BoundedExchangeStore.Disposition.COMPLETE,
                    cfg.listenerCopy().port, target, rawRequest, resp, "");
            return new HandleResult(RequestDisposition.FORWARDED, resp, out, "OK");
        } finally {
            inFlightCancels.remove(effectiveCancel);
            if (bufferLease != null) bufferLease.close();
            if (outboundLease != null) outboundLease.close();
            inboundLease.close();
        }
    }

    public boolean hasRetainedDriverHandle() {
        synchronized (lifecycleLock) {
            return driverHandle != null;
        }
    }

    private V1BoundedExchangeStore.PublishOutcome publishNonComplete(
            V1ConsentGate.ConsentToken token,
            HttpService target,
            HttpMessage rawRequest,
            V1BoundedExchangeStore.Disposition disposition,
            String detail) {
        V1ConsentGate gate = activeGate != null ? activeGate : admission.consentGate();
        V1ConsentGate.SessionSnapshot snap = gate.snapshot();
        String gId = token != null ? token.gateId() : snap.gateId();
        String sId = token != null ? token.sessionId() : snap.sessionId();
        long ep = token != null ? token.epoch() : snap.epoch();
        return store.publish(
                gId, sId, ep,
                V1BoundedExchangeStore.Provenance.V1_PROXY,
                disposition,
                admission.config().listenerCopy().port,
                target, rawRequest, null, detail);
    }
}
