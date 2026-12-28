package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.proxy.CertificateAuthority;
import opensuite.proxy.ProxyListener;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Concrete restricted HTTP/1.1 transport implementing both
 * {@link V1LoopbackProxyAdapter.LoopbackSocketDriver} and
 * {@link V1RepeaterTransportAdapter.TransportDispatcher} (RV-08, RV-11, RV-13, RV-15, RV-16, RV-17).
 *
 * <p>Uses the single authoritative {@link V1TransportAdmission} receipt boundary for both
 * Proxy and Repeater, registers physical {@link WireChannel}s with {@link HttpClient.Cancel},
 * cleans up discarded queued tasks on shutdown, and surfaces any close/termination failure
 * rather than suppressing exceptions.
 */
public final class V1RestrictedHttpTransport
        implements V1LoopbackProxyAdapter.LoopbackSocketDriver, V1RepeaterTransportAdapter.TransportDispatcher {

    public interface WireChannel extends AutoCloseable {
        InputStream input() throws IOException;
        OutputStream output() throws IOException;
        void setTimeoutMs(int timeoutMs) throws IOException;
        boolean isClosed();
        @Override void close() throws IOException;
    }

    public interface WireListener extends AutoCloseable {
        WireChannel accept() throws IOException;
        boolean isClosed();
        @Override void close() throws IOException;
    }

    public interface WireChannelFactory {
        WireListener bindLoopback(int port) throws IOException;
        WireChannel connectApprovedOrigin(HttpService approvedOrigin, int connectTimeoutMs, int readTimeoutMs) throws IOException;
        default WireChannel connectApprovedOrigin(
                HttpService approvedOrigin,
                int connectTimeoutMs,
                int handshakeTimeoutMs,
                int readTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            return connectApprovedOrigin(approvedOrigin, connectTimeoutMs, readTimeoutMs);
        }
        default WireChannel upgradeInboundToTls(
                WireChannel rawClient,
                SSLContext serverContext,
                int handshakeTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            throw new SecurityException("Inbound TLS interception is disabled in plain HTTP profile.");
        }
    }

    private final V1OperationalGrant grant;
    private final V1TransportAdmission admission;
    private final V1BoundedExchangeStore store;
    private final V1ResourceAccountant accountant;
    private final WireChannelFactory channelFactory;
    private final HttpService approvedOrigin;
    private final V1TlsTrustPolicy outboundTrustPolicy;
    private final V1CertificateCustody disposableCaCustody;

    public V1RestrictedHttpTransport(
            V1OperationalGrant grant,
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            V1ResourceAccountant accountant) {
        this(grant, admission, store, accountant, new RealLoopbackSocketFactory(grant, null, accountant), null, null);
    }

    /** Operational Stage B-2 constructor binding pinned outbound fixture trust and disposable proxy CA custody. */
    public V1RestrictedHttpTransport(
            V1OperationalGrant grant,
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            V1ResourceAccountant accountant,
            V1TlsTrustPolicy outboundTrustPolicy,
            V1CertificateCustody disposableCaCustody) {
        this(grant, admission, store, accountant,
                new RealLoopbackSocketFactory(grant, Objects.requireNonNull(outboundTrustPolicy, "outboundTrustPolicy"), accountant),
                outboundTrustPolicy, disposableCaCustody);
    }

    /** Package-private constructor for offline HTTP byte-stream I/O verification with zero OS sockets. */
    V1RestrictedHttpTransport(
            V1OperationalGrant grant,
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            V1ResourceAccountant accountant,
            WireChannelFactory channelFactory) {
        this(grant, admission, store, accountant, channelFactory, null, null);
    }

    /** Package-private Stage B-2 offline constructor for in-memory SSLEngine verification with zero OS sockets. */
    V1RestrictedHttpTransport(
            V1OperationalGrant grant,
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            V1ResourceAccountant accountant,
            WireChannelFactory channelFactory,
            V1TlsTrustPolicy outboundTrustPolicy,
            V1CertificateCustody disposableCaCustody) {
        this.grant = Objects.requireNonNull(grant, "grant");
        this.admission = Objects.requireNonNull(admission, "admission");
        this.store = Objects.requireNonNull(store, "store");
        this.accountant = Objects.requireNonNull(accountant, "accountant");
        this.channelFactory = Objects.requireNonNull(channelFactory, "channelFactory");
        this.outboundTrustPolicy = outboundTrustPolicy;
        this.disposableCaCustody = disposableCaCustody;
        if (admission.config().allowedOrigins().size() != 1) {
            throw new SecurityException("Concrete restricted transport requires exactly one approved origin.");
        }
        String onlyOrigin = admission.config().allowedOrigins().iterator().next();
        if (!grant.approvedOrigin().equals(onlyOrigin)) {
            throw new SecurityException("Transport origin mismatches operational grant: " + onlyOrigin);
        }
        this.approvedOrigin = HttpService.parse(onlyOrigin);
        V1TransportConfig cfg = admission.config();
        if (this.approvedOrigin.secure()) {
            if (!grant.isStageB2Https()) {
                throw new SecurityException("HTTPS origin requires a Stage B-2 HTTPS operational grant.");
            }
            if (outboundTrustPolicy == null
                    || !outboundTrustPolicy.pinnedCertSha256().equals(cfg.expectedFixtureCaSha256())
                    || !grant.expectedFixtureCaSha256().equals(cfg.expectedFixtureCaSha256())) {
                throw new SecurityException("HTTPS origin requires matching pinned V1TlsTrustPolicy and grant fixture CA SHA-256.");
            }
            if (cfg.isTlsInterceptionEnabled()) {
                if (disposableCaCustody == null || disposableCaCustody.isTearingDown()) {
                    throw new SecurityException("Controlled HTTPS interception requires active V1CertificateCustody.");
                }
                CertificateAuthority ca = disposableCaCustody.activeAuthority();
                if (ca == null || ca.isDisposed()) {
                    throw new SecurityException("Controlled HTTPS interception requires an initialized disposable CertificateAuthority.");
                }
                if (outboundTrustPolicy.pinnedCertificate().equals(ca.caCertificate())
                        || outboundTrustPolicy.pinnedCertSha256().equals(V1TlsTrustPolicy.sha256DerHex(ca.caCertificate()))
                        || outboundTrustPolicy.pinnedCertificate().getPublicKey().equals(ca.caCertificate().getPublicKey())) {
                    throw new SecurityException("Proxy disposable CA must remain independent from upstream fixture trust anchor.");
                }
            }
        } else if (cfg.isTlsInterceptionEnabled()) {
            throw new SecurityException("TLS interception requires an https:// approved origin.");
        }
    }

    @Override
    public V1LoopbackProxyAdapter.DriverHandle bindLoopback(String host, int port, V1TransportConfig config) {
        return bindLoopback(host, port, config, () -> null);
    }

    @Override
    public V1LoopbackProxyAdapter.DriverHandle bindLoopback(
            String host,
            int port,
            V1TransportConfig config,
            Supplier<V1ConsentGate.ConsentToken> tokenSupplier) {
        if (!"127.0.0.1".equals(host)) {
            throw new SecurityException("Concrete transport binds 127.0.0.1 only, refused: " + host);
        }
        if (port != config.listenerCopy().port) {
            throw new SecurityException("Listener port mismatch: " + port);
        }
        Objects.requireNonNull(tokenSupplier, "tokenSupplier");
        V1ConsentGate.ConsentToken owner = tokenSupplier.get();
        try {
            WireListener listener = channelFactory.bindLoopback(port);
            try {
                return new ConcreteDriverHandle(listener, port, owner);
            } catch (RuntimeException | Error startup) {
                try { listener.close(); }
                catch (IOException | RuntimeException cleanup) { startup.addSuppressed(cleanup); }
                throw startup;
            }
        } catch (IOException ioe) {
            throw new IllegalStateException("Failed to bind restricted loopback listener on port " + port, ioe);
        }
    }

    @Override
    public HttpClient.Result forward(
            V1TransportAdmission.AdmissionReceipt receipt,
            HttpMessage request,
            HttpClient.Cancel cancel) {
        admission.verifyStillValid(receipt);
        V1TransportConfig cfg = admission.config();
        try {
            V1RestrictedHttpCodec.CanonicalRequest canonical = V1RestrictedHttpCodec.validateRepeaterRequestBytes(
                    request.raw(), receipt.target(), receipt.method(), receipt.path(), cfg);
            return executeOutboundExchange(receipt, canonical, cancel);
        } catch (V1RestrictedHttpCodec.HttpRejectException reject) {
            HttpClient.Result res = new HttpClient.Result();
            res.error = "HTTP " + reject.statusCode() + ": " + reject.getMessage();
            return res;
        }
    }

    @Override
    public void dispatchAsync(
            V1TransportAdmission.AdmissionReceipt receipt,
            HttpMessage request,
            HttpClient.Cancel cancel,
            Consumer<HttpClient.Result> onResult) {
        Objects.requireNonNull(onResult, "onResult");
        admission.verifyStillValid(receipt);
        AtomicBoolean delivered = new AtomicBoolean(false);
        Runnable deliverDiscard = () -> {
            if (delivered.compareAndSet(false, true)) {
                HttpClient.Result discarded = new HttpClient.Result();
                discarded.error = "Queued Repeater task discarded during shutdown";
                onResult.accept(discarded);
            }
        };
        Runnable worker = () -> {
            HttpClient.Result result = null;
            Throwable failure = null;
            try {
                result = forward(receipt, request, cancel);
            } catch (Throwable t) {
                failure = t;
            } finally {
                if (delivered.compareAndSet(false, true)) {
                    if (result == null) {
                        HttpClient.Result err = new HttpClient.Result();
                        String msg = failure != null ? failure.getMessage() : null;
                        err.error = (failure != null)
                                ? (msg != null && !msg.isBlank()
                                        ? failure.getClass().getSimpleName() + ": " + msg
                                        : failure.getClass().getSimpleName())
                                : "Transport failure";
                        result = err;
                    }
                    onResult.accept(result);
                }
            }
            if (failure instanceof Error err) {
                throw err;
            }
        };
        boolean submitted = accountant.submit(worker, deliverDiscard);
        if (!submitted) {
            throw new SecurityException("Shared V1 worker pool/queue saturated; Repeater dispatch refused.");
        }
    }

    private HttpClient.Result executeOutboundExchange(
            V1TransportAdmission.AdmissionReceipt receipt,
            V1RestrictedHttpCodec.CanonicalRequest canonical,
            HttpClient.Cancel cancel) {
        V1TransportConfig cfg = admission.config();
        HttpClient.Result result = new HttpClient.Result();
        long startMs = System.currentTimeMillis();
        admission.verifyStillValid(receipt);
        HttpClient.Cancel effectiveCancel = cancel != null ? cancel : new HttpClient.Cancel();
        if (effectiveCancel.cancelled()) {
            result.error = "Canceled before connect";
            return result;
        }
        V1ResourceAccountant.Lease hsLease = null;
        if (approvedOrigin.secure()) {
            hsLease = accountant.tryAcquireTlsHandshake();
            if (hsLease == null) {
                result.error = "TLS handshake concurrency budget exhausted";
                return result;
            }
        }
        long connectAndHsDeadlineMs = (long) cfg.connectTimeoutMs()
                + (approvedOrigin.secure() ? cfg.tlsHandshakeTimeoutMs() : 0L);
        long totalOpDeadlineMs = connectAndHsDeadlineMs + cfg.readTimeoutMs();
        ScheduledFuture<?> opWatchdog = accountant.scheduleDeadlineAbort(totalOpDeadlineMs, effectiveCancel::cancel);
        ScheduledFuture<?> connectHsWatchdog = null;
        try (V1ResourceAccountant.Lease closeHs = hsLease) {
            connectHsWatchdog = accountant.scheduleDeadlineAbort(connectAndHsDeadlineMs, effectiveCancel::cancel);
            try (WireChannel upstream = channelFactory.connectApprovedOrigin(
                    approvedOrigin, cfg.connectTimeoutMs(), cfg.tlsHandshakeTimeoutMs(), cfg.readTimeoutMs(), effectiveCancel)) {
                if (connectHsWatchdog != null) {
                    connectHsWatchdog.cancel(false);
                    connectHsWatchdog = null;
                }
                if (closeHs != null) {
                    closeHs.close();
                }
                effectiveCancel.registerCloseable(upstream);
                try {
                    if (effectiveCancel.cancelled()) {
                        result.error = "Canceled after connect";
                        return result;
                    }
                    admission.verifyStillValid(receipt);
                    upstream.output().write(canonical.canonicalWire().getBytes(StandardCharsets.US_ASCII));
                    upstream.output().flush();
                    try (V1RestrictedHttpCodec.LeasedResponse leasedResp =
                            V1RestrictedHttpCodec.parseResponseLeased(upstream.input(), canonical, cfg, accountant)) {
                        V1RestrictedHttpCodec.ParsedResponse parsed = leasedResp.parsed();
                        if (effectiveCancel.cancelled()) {
                            result.error = "Canceled during response read";
                            return result;
                        }
                        admission.verifyStillValid(receipt);
                        result.response = new HttpMessage(parsed.rawWire());
                        result.millis = Math.max(0L, System.currentTimeMillis() - startMs);
                        return result;
                    }
                } finally {
                    effectiveCancel.unregisterCloseable(upstream);
                }
            }
        } catch (V1RestrictedHttpCodec.HttpRejectException reject) {
            result.error = "HTTP " + reject.statusCode() + ": " + reject.getMessage();
            return result;
        } catch (SecurityException se) {
            result.error = se.getMessage();
            return result;
        } catch (IOException ioe) {
            result.error = ioe.getMessage() == null ? "I/O failure" : ioe.getMessage();
            return result;
        } finally {
            if (connectHsWatchdog != null) {
                connectHsWatchdog.cancel(false);
            }
            if (opWatchdog != null) {
                opWatchdog.cancel(false);
            }
        }
    }

    private final class ConcreteDriverHandle implements V1LoopbackProxyAdapter.DriverHandle {
        private final WireListener listener;
        private final int listenerPort;
        private final V1ConsentGate.ConsentToken owner;
        private volatile boolean acceptFailed;
        private final Set<WireChannel> activeChannels = Collections.synchronizedSet(new HashSet<>());
        private final Set<HttpClient.Cancel> activeCancels = Collections.synchronizedSet(new HashSet<>());
        private final List<String> channelCloseErrors = Collections.synchronizedList(new ArrayList<>());
        private final Thread acceptorThread;
        private volatile boolean closed;
        private volatile boolean cleanupFailed;

        ConcreteDriverHandle(
                WireListener listener,
                int listenerPort,
                V1ConsentGate.ConsentToken owner) {
            this.listener = listener;
            this.listenerPort = listenerPort;
            this.owner = owner;
            this.acceptorThread = new Thread(this::acceptLoop, "v1-proxy-accept");
            this.acceptorThread.setDaemon(true);
            this.acceptorThread.start();
        }

        private void acceptLoop() {
            try {
                acceptClients();
            } finally {
                // Covers accept I/O failures, unexpected socket closure and unchecked exits.
                // Explicit close sets closed before it wakes accept(). Never retry a dead listener.
                if (!closed) {
                    acceptFailed = true;
                    admission.consentGate().listenerTerminatedUnexpectedly(owner);
                }
            }
        }

        private void acceptClients() {
            while (!closed && !listener.isClosed()) {
                WireChannel client;
                try {
                    client = listener.accept();
                } catch (IOException acceptEnd) {
                    break;
                }
                if (closed) {
                    closeRecordingError(client);
                    break;
                }
                V1ResourceAccountant.Lease inboundLease = accountant.tryAcquireInbound();
                if (inboundLease == null) {
                    writeErrorAndCloseRecordingError(client, 503, "Inbound limit reached");
                    continue;
                }
                activeChannels.add(client);
                boolean queued = false;
                try {
                    queued = accountant.submit(
                            () -> handleClientChannel(client, inboundLease),
                            () -> {
                                activeChannels.remove(client);
                                inboundLease.close();
                                writeErrorAndCloseRecordingError(client, 503, "Shutdown");
                            });
                } finally {
                    if (!queued) {
                        activeChannels.remove(client);
                        inboundLease.close();
                    }
                }
                if (!queued) {
                    writeErrorAndCloseRecordingError(client, 503, "Worker queue saturated");
                }
            }
        }

        private void handleClientChannel(WireChannel client, V1ResourceAccountant.Lease inboundLease) {
            V1TransportConfig cfg = admission.config();
            WireChannel appChannel = client;
            boolean tlsUpgradeStarted = false;
            HttpClient.Cancel channelCancel = new HttpClient.Cancel();
            activeCancels.add(channelCancel);
            ScheduledFuture<?> channelWatchdog = accountant.scheduleDeadlineAbort(
                    (long) cfg.readTimeoutMs() + (cfg.isTlsInterceptionEnabled() ? (long) cfg.tlsHandshakeTimeoutMs() + cfg.readTimeoutMs() : 0L) + cfg.connectTimeoutMs(),
                    () -> {
                        channelCancel.cancel();
                        closeRecordingError(client);
                    });
            try (inboundLease) {
                client.setTimeoutMs(cfg.readTimeoutMs());
                if (cfg.isTlsInterceptionEnabled()) {
                    try (V1ResourceAccountant.Lease headLease = accountant.tryReserveBuffer(cfg.maxRequestHeaderBytes())) {
                        if (headLease == null) {
                            throw new V1RestrictedHttpCodec.HttpRejectException(
                                    503, "Aggregate buffer budget exhausted before reading CONNECT head");
                        }
                        String connectHead = V1RestrictedHttpCodec.readHead(client.input(), cfg.maxRequestHeaderBytes(), 400);
                        V1RestrictedHttpCodec.parseConnectTunnelHead(connectHead, cfg);
                    }
                    try {
                        admission.consentGate().requireTransportToken(owner, cfg);
                    } catch (SecurityException denied) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(403, denied.getMessage());
                    }
                    if (disposableCaCustody == null || disposableCaCustody.isTearingDown()) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(503, "Disposable proxy CA is unavailable or tearing down");
                    }
                    CertificateAuthority ca = disposableCaCustody.activeAuthority();
                    if (ca == null || ca.isDisposed()) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(503, "Disposable proxy CA is disposed");
                    }
                    ProxyListener perHostCfg = cfg.listenerCopy();
                    perHostCfg.cert = ProxyListener.Cert.PER_HOST;
                    SSLContext serverCtx;
                    try {
                        serverCtx = ca.contextFor(approvedOrigin.host(), perHostCfg);
                    } catch (Exception e) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(502, "Failed to obtain proxy TLS context");
                    }
                    try (V1ResourceAccountant.Lease hsLease = accountant.tryAcquireTlsHandshake()) {
                        if (hsLease == null) {
                            throw new V1RestrictedHttpCodec.HttpRejectException(503, "TLS handshake concurrency budget exhausted");
                        }
                        tlsUpgradeStarted = true;
                        client.output().write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        client.output().flush();
                        channelCancel.registerCloseable(client);
                        ScheduledFuture<?> hsWatchdog = accountant.scheduleDeadlineAbort(
                                cfg.tlsHandshakeTimeoutMs(), () -> {
                                    channelCancel.cancel();
                                    closeRecordingError(client);
                                });
                        try {
                            appChannel = channelFactory.upgradeInboundToTls(
                                    client, serverCtx, cfg.tlsHandshakeTimeoutMs(), channelCancel);
                        } finally {
                            if (hsWatchdog != null) {
                                hsWatchdog.cancel(false);
                            }
                            channelCancel.unregisterCloseable(client);
                        }
                        activeChannels.add(appChannel);
                        appChannel.setTimeoutMs(cfg.readTimeoutMs());
                    }
                }

                V1RestrictedHttpCodec.CanonicalRequest canonical;
                byte[] canonicalWireBytes;
                try (V1ResourceAccountant.Lease headLease = accountant.tryReserveBuffer(cfg.maxRequestHeaderBytes())) {
                    if (headLease == null) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(
                                503, "Aggregate buffer budget exhausted before reading HTTP request head");
                    }
                    String head = V1RestrictedHttpCodec.readHead(appChannel.input(), cfg.maxRequestHeaderBytes(), 400);
                    canonical = V1RestrictedHttpCodec.parseProxyRequestHead(head, cfg);
                    canonicalWireBytes = canonical.canonicalWire().getBytes(StandardCharsets.US_ASCII);
                }

                try (V1ResourceAccountant.Lease reqWireLease = accountant.tryReserveBuffer(canonicalWireBytes.length)) {
                    if (reqWireLease == null) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(
                                503, "Aggregate buffer budget exhausted holding canonical request wire");
                    }

                    V1TransportAdmission.AdmissionReceipt receipt;
                    try {
                        receipt = admission.admitOutbound(
                                owner, approvedOrigin, canonical.method(), canonical.path(), canonicalWireBytes.length, 0);
                    } catch (SecurityException denied) {
                        throw new V1RestrictedHttpCodec.HttpRejectException(403, denied.getMessage());
                    }

                    try (V1ResourceAccountant.Lease outboundLease = accountant.tryAcquireOutbound(cfg.connectTimeoutMs())) {
                        if (outboundLease == null) {
                            throw new V1RestrictedHttpCodec.HttpRejectException(503, "Outbound budget exhausted");
                        }
                        try {
                            admission.verifyStillValid(receipt);
                        } catch (SecurityException stale) {
                            throw new V1RestrictedHttpCodec.HttpRejectException(503, stale.getMessage());
                        }
                        V1ResourceAccountant.Lease outHsLease = null;
                        if (approvedOrigin.secure()) {
                            outHsLease = accountant.tryAcquireTlsHandshake();
                            if (outHsLease == null) {
                                throw new V1RestrictedHttpCodec.HttpRejectException(503, "Outbound TLS handshake budget exhausted");
                            }
                        }
                        long outConnectHsDeadlineMs = (long) cfg.connectTimeoutMs()
                                + (approvedOrigin.secure() ? cfg.tlsHandshakeTimeoutMs() : 0L);
                        ScheduledFuture<?> outConnectHsWatchdog = accountant.scheduleDeadlineAbort(
                                outConnectHsDeadlineMs, channelCancel::cancel);
                        ScheduledFuture<?> outReadWatchdog = null;
                        try (V1ResourceAccountant.Lease closeOutHs = outHsLease;
                             WireChannel upstream = channelFactory.connectApprovedOrigin(
                                     approvedOrigin, cfg.connectTimeoutMs(), cfg.tlsHandshakeTimeoutMs(), cfg.readTimeoutMs(), channelCancel)) {
                            if (outConnectHsWatchdog != null) {
                                outConnectHsWatchdog.cancel(false);
                                outConnectHsWatchdog = null;
                            }
                            if (closeOutHs != null) {
                                closeOutHs.close();
                            }
                            outReadWatchdog = accountant.scheduleDeadlineAbort(cfg.readTimeoutMs(), channelCancel::cancel);
                            activeChannels.add(upstream);
                            channelCancel.registerCloseable(upstream);
                            try {
                                admission.verifyStillValid(receipt);
                                upstream.output().write(canonicalWireBytes);
                                upstream.output().flush();
                                try (V1RestrictedHttpCodec.LeasedResponse leasedResp =
                                        V1RestrictedHttpCodec.parseResponseLeased(upstream.input(), canonical, cfg, accountant)) {
                                    admission.verifyStillValid(receipt);
                                    byte[] responseWire = leasedResp.parsed().rawWire();
                                    HttpMessage reqMsg = new HttpMessage(canonicalWireBytes);
                                    HttpMessage respMsg = new HttpMessage(responseWire);
                                    var pub = store.publishComplete(
                                            receipt, V1BoundedExchangeStore.Provenance.V1_PROXY, listenerPort, reqMsg, respMsg);
                                    if (!pub.published()) {
                                        throw new V1RestrictedHttpCodec.HttpRejectException(
                                                503, "Session invalidated before publication");
                                    }
                                    admission.verifyStillValid(receipt);
                                    appChannel.output().write(responseWire);
                                    appChannel.output().flush();
                                }
                            } catch (SecurityException revoked) {
                                throw new V1RestrictedHttpCodec.HttpRejectException(503, revoked.getMessage());
                            } finally {
                                channelCancel.unregisterCloseable(upstream);
                                activeChannels.remove(upstream);
                            }
                        } finally {
                            if (outConnectHsWatchdog != null) {
                                outConnectHsWatchdog.cancel(false);
                            }
                            if (outReadWatchdog != null) {
                                outReadWatchdog.cancel(false);
                            }
                        }
                    }
                }
            } catch (V1RestrictedHttpCodec.HttpRejectException reject) {
                if (!tlsUpgradeStarted || appChannel != client) {
                    writeErrorOnly(appChannel, reject.statusCode(), reject.getMessage());
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                if (!tlsUpgradeStarted || appChannel != client) {
                    writeErrorOnly(appChannel, 503, "Interrupted");
                }
            } catch (IOException | RuntimeException ex) {
                if (!tlsUpgradeStarted || appChannel != client) {
                    writeErrorOnly(appChannel, 502, "Transport error");
                }
            } finally {
                if (channelWatchdog != null) {
                    channelWatchdog.cancel(false);
                }
                activeCancels.remove(channelCancel);
                if (appChannel != client) {
                    activeChannels.remove(appChannel);
                    closeRecordingError(appChannel);
                }
                activeChannels.remove(client);
                closeRecordingError(client);
            }
        }

        private void writeErrorAndCloseRecordingError(WireChannel ch, int code, String reason) {
            writeErrorOnly(ch, code, reason);
            closeRecordingError(ch);
        }

        private void closeRecordingError(WireChannel ch) {
            if (ch != null) {
                try {
                    ch.close();
                } catch (IOException | RuntimeException ex) {
                    channelCloseErrors.add("channel.close: " + ex.getMessage());
                }
            }
        }

        @Override
        public void close() {
            closed = true;
            List<String> errors = new ArrayList<>();
            try {
                listener.close();
            } catch (IOException | RuntimeException ex) {
                errors.add("listener.close: " + ex.getMessage());
            }
            List<HttpClient.Cancel> cancelSnapshot;
            synchronized (activeCancels) {
                cancelSnapshot = new ArrayList<>(activeCancels);
                activeCancels.clear();
            }
            for (HttpClient.Cancel c : cancelSnapshot) {
                try {
                    c.cancel();
                } catch (RuntimeException ex) {
                    errors.add("cancel.cancel: " + ex.getMessage());
                }
            }
            List<WireChannel> snapshot;
            synchronized (activeChannels) {
                snapshot = new ArrayList<>(activeChannels);
                activeChannels.clear();
            }
            for (WireChannel ch : snapshot) {
                try {
                    ch.close();
                } catch (IOException | RuntimeException ex) {
                    errors.add("channel.close: " + ex.getMessage());
                }
            }
            boolean terminated = accountant.awaitTermination(admission.config().shutdownDeadlineMs());
            errors.addAll(accountant.drainDiscardErrors());
            synchronized (channelCloseErrors) {
                errors.addAll(channelCloseErrors);
                channelCloseErrors.clear();
            }
            if (!terminated) {
                errors.add("worker pool did not terminate within " + admission.config().shutdownDeadlineMs() + "ms");
            }
            try {
                acceptorThread.join(admission.config().shutdownDeadlineMs());
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                errors.add("interrupted waiting for acceptor thread");
            }
            if (acceptorThread.isAlive()) {
                errors.add("acceptor thread still alive after shutdown deadline");
            }
            if (!accountant.verifyZeroLeaks()) {
                errors.add("resource accountant reports leaked permits or buffers after shutdown");
            }
            if (!errors.isEmpty()) {
                cleanupFailed = true;
                throw new IllegalStateException("Concrete transport cleanup failed: " + String.join("; ", errors));
            }
            if (cleanupFailed) {
                throw new IllegalStateException("Concrete transport cleanup remains quarantined from an earlier close failure.");
            }
        }

        @Override
        public boolean isAccepting() {
            return !closed && !acceptFailed && acceptorThread.isAlive() && isOpen();
        }

        @Override
        public boolean isOpen() {
            return !listener.isClosed();
        }
    }

    private static void writeErrorOnly(WireChannel client, int code, String reason) {
        try {
            String msg = "HTTP/1.1 " + code + " Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            client.output().write(msg.getBytes(StandardCharsets.US_ASCII));
            client.output().flush();
        } catch (IOException ignored) {}
    }

    private static final class RealLoopbackSocketFactory implements WireChannelFactory {
        private final V1OperationalGrant grant;
        private final V1TlsTrustPolicy outboundTrustPolicy;
        private final V1ResourceAccountant accountant;

        RealLoopbackSocketFactory(
                V1OperationalGrant grant,
                V1TlsTrustPolicy outboundTrustPolicy,
                V1ResourceAccountant accountant) {
            this.grant = grant;
            this.outboundTrustPolicy = outboundTrustPolicy;
            this.accountant = accountant;
        }

        private static void closeQuietly(Socket s) {
            if (s != null) {
                try { s.close(); } catch (IOException ignored) {}
            }
        }

        @Override
        public WireListener bindLoopback(int port) throws IOException {
            if (!grant.liveSocketsPermitted()) {
                throw new SecurityException("Live OS socket binding requires a full confined operational grant.");
            }
            ServerSocket ss = new ServerSocket();
            ss.setReuseAddress(true);
            ss.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), port), 2);
            return new WireListener() {
                @Override public WireChannel accept() throws IOException { return new SocketChannelAdapter(ss.accept()); }
                @Override public boolean isClosed() { return ss.isClosed(); }
                @Override public void close() throws IOException { ss.close(); }
            };
        }

        @Override
        public WireChannel connectApprovedOrigin(HttpService approvedOrigin, int connectTimeoutMs, int readTimeoutMs) throws IOException {
            return connectApprovedOrigin(approvedOrigin, connectTimeoutMs, readTimeoutMs, readTimeoutMs, null);
        }

        @Override
        public WireChannel connectApprovedOrigin(
                HttpService approvedOrigin,
                int connectTimeoutMs,
                int handshakeTimeoutMs,
                int readTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            if (!grant.liveSocketsPermitted()) {
                throw new SecurityException("Live OS outbound sockets require a full confined operational grant.");
            }
            if (approvedOrigin.secure() && (!grant.isStageB2Https() || outboundTrustPolicy == null)) {
                throw new SecurityException("Outbound HTTPS sockets require Stage B-2 grant and pinned V1TlsTrustPolicy.");
            }
            Socket raw = new Socket(Proxy.NO_PROXY);
            SSLSocket ssl = null;
            boolean handedOff = false;
            if (cancel != null) {
                cancel.registerCloseable(raw);
            }
            try {
                if (cancel != null && cancel.cancelled()) {
                    throw new IOException("Outbound connection canceled before connect");
                }
                raw.connect(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), approvedOrigin.port()), connectTimeoutMs);
                if (!approvedOrigin.secure()) {
                    raw.setSoTimeout(readTimeoutMs);
                    if (cancel != null) {
                        cancel.unregisterCloseable(raw);
                    }
                    handedOff = true;
                    return new SocketChannelAdapter(raw);
                }
                ssl = (SSLSocket) outboundTrustPolicy.sslContext().getSocketFactory()
                        .createSocket(raw, approvedOrigin.host(), approvedOrigin.port(), true);
                if (cancel != null) {
                    cancel.unregisterCloseable(raw);
                    cancel.registerCloseable(ssl);
                    if (cancel.cancelled()) {
                        throw new IOException("Outbound TLS connection canceled before handshake");
                    }
                }
                ssl.setSSLParameters(outboundTrustPolicy.strictClientParameters());
                ssl.setSoTimeout(Math.max(1, handshakeTimeoutMs));
                final SSLSocket sslRef = ssl;
                ScheduledFuture<?> sslHsWatchdog = accountant != null
                        ? accountant.scheduleDeadlineAbort(handshakeTimeoutMs, () -> {
                            if (cancel != null) {
                                cancel.cancel();
                            }
                            closeQuietly(sslRef);
                        })
                        : null;
                try {
                    ssl.startHandshake();
                } finally {
                    if (sslHsWatchdog != null) {
                        sslHsWatchdog.cancel(false);
                    }
                }
                V1TlsTrustPolicy.verifyNegotiatedSession(ssl.getSession(), approvedOrigin.host());
                ssl.setSoTimeout(Math.max(1, readTimeoutMs));
                if (cancel != null) {
                    cancel.unregisterCloseable(ssl);
                }
                handedOff = true;
                return new SocketChannelAdapter(ssl);
            } catch (IOException | RuntimeException ex) {
                if (ssl != null) {
                    try { ssl.close(); } catch (IOException suppressed) { ex.addSuppressed(suppressed); }
                }
                try { raw.close(); } catch (IOException suppressed) { ex.addSuppressed(suppressed); }
                throw ex;
            } finally {
                if (!handedOff && cancel != null) {
                    cancel.unregisterCloseable(raw);
                    if (ssl != null) {
                        cancel.unregisterCloseable(ssl);
                    }
                }
            }
        }

        @Override
        public WireChannel upgradeInboundToTls(
                WireChannel rawClient,
                SSLContext serverContext,
                int handshakeTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            if (!grant.liveSocketsPermitted() || !grant.isStageB2Https()) {
                throw new SecurityException("Inbound TLS upgrade requires live Stage B-2 operational grant.");
            }
            if (!(rawClient instanceof SocketChannelAdapter adapter)) {
                throw new SecurityException("RealLoopbackSocketFactory requires SocketChannelAdapter for TLS upgrade.");
            }
            Socket raw = adapter.socket;
            SSLSocket ssl = (SSLSocket) serverContext.getSocketFactory()
                    .createSocket(raw, null, raw.getPort(), true);
            ssl.setUseClientMode(false);
            ssl.setSSLParameters(V1TlsTrustPolicy.strictServerParameters());
            ssl.setSoTimeout(Math.max(1, handshakeTimeoutMs));
            if (cancel != null) {
                cancel.registerCloseable(ssl);
            }
            try {
                if (cancel != null && cancel.cancelled()) {
                    throw new IOException("Inbound TLS handshake canceled");
                }
                ssl.startHandshake();
                String proto = ssl.getSession() == null ? null : ssl.getSession().getProtocol();
                if (!V1TlsTrustPolicy.isAllowedProtocol(proto)) {
                    throw new SecurityException("Inbound TLS negotiated disallowed protocol: " + proto);
                }
                return new SocketChannelAdapter(ssl);
            } catch (IOException | RuntimeException ex) {
                try { ssl.close(); } catch (IOException suppressed) { ex.addSuppressed(suppressed); }
                throw ex;
            } finally {
                if (cancel != null) {
                    cancel.unregisterCloseable(ssl);
                }
            }
        }
    }

    private static final class SocketChannelAdapter implements WireChannel {
        private final Socket socket;

        SocketChannelAdapter(Socket socket) { this.socket = socket; }
        @Override public InputStream input() throws IOException { return socket.getInputStream(); }
        @Override public OutputStream output() throws IOException { return socket.getOutputStream(); }
        @Override public void setTimeoutMs(int timeoutMs) throws IOException { socket.setSoTimeout(timeoutMs); }
        @Override public boolean isClosed() { return socket.isClosed(); }
        @Override public void close() throws IOException { socket.close(); }
    }
}
