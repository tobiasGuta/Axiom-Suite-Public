package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.RepeaterHost;

import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Bounded V1 Repeater transport adapter connecting {@link RepeaterHost} send semantics
 * to {@link V1TransportAdmission}, {@link V1ResourceAccountant}, and {@link V1BoundedExchangeStore}
 * (RV-09, RV-11, RV-12, RV-13, RV-16).
 *
 * <p>Separates immediate logical cancellation (removing from {@code logicalInFlight} and
 * delivering {@code SendOutcome(cancelled=true)}) from confirmed physical termination
 * (retaining {@code outboundLease} and {@code bufferLease} in {@code physicalInFlight}
 * until the transport callback or exception confirms the underlying channel has terminated).
 */
public final class V1RepeaterTransportAdapter {

    @FunctionalInterface
    public interface TransportDispatcher {
        void dispatchAsync(
                V1TransportAdmission.AdmissionReceipt receipt,
                HttpMessage request,
                HttpClient.Cancel cancel,
                Consumer<HttpClient.Result> onResult);
    }

    public static final TransportDispatcher INERT_STAGE_A_DISPATCHER = (receipt, request, cancel, onResult) -> {
        throw new SecurityException("Live Repeater network transmission is disabled in AX-V1-TRANSPORT-01A.2 Stage A.");
    };

    private final class InFlightOperation implements RepeaterHost.CancelHandle {
        final RepeaterHost.SendToken token;
        final V1TransportAdmission.AdmissionReceipt receipt;
        final HttpService target;
        final HttpMessage reqMsg;
        final HttpClient.Cancel cancel = new HttpClient.Cancel();
        final V1ResourceAccountant.Lease outboundLease;
        final V1ResourceAccountant.Lease bufferLease;
        final Consumer<RepeaterHost.SendOutcome> completion;
        final AtomicBoolean logicallyFinalized = new AtomicBoolean(false);
        final AtomicBoolean physicallyReleased = new AtomicBoolean(false);
        final CountDownLatch physicalDone = new CountDownLatch(1);

        InFlightOperation(
                RepeaterHost.SendToken token,
                V1TransportAdmission.AdmissionReceipt receipt,
                HttpService target,
                HttpMessage reqMsg,
                V1ResourceAccountant.Lease outboundLease,
                V1ResourceAccountant.Lease bufferLease,
                Consumer<RepeaterHost.SendOutcome> completion) {
            this.token = token;
            this.receipt = receipt;
            this.target = target;
            this.reqMsg = reqMsg;
            this.outboundLease = outboundLease;
            this.bufferLease = bufferLease;
            this.completion = completion;
        }

        @Override
        public void cancel() {
            cancel.cancel();
            finalizeLogicalCancellation(this, "Canceled by user/session");
        }

        @Override
        public boolean cancelled() {
            return cancel.cancelled();
        }

        void releasePhysicalLeases() {
            if (physicallyReleased.compareAndSet(false, true)) {
                // A caller observing an empty map must also observe both returned leases.
                bufferLease.close();
                outboundLease.close();
                physicalInFlight.remove(token.operationId(), this);
                physicalDone.countDown();
            }
        }
    }

    private final V1TransportAdmission admission;
    private final V1BoundedExchangeStore store;
    private final TransportDispatcher dispatcher;
    private final V1ResourceAccountant accountant;
    private final Map<Long, InFlightOperation> logicalInFlight = new ConcurrentHashMap<>();
    private final Map<Long, InFlightOperation> physicalInFlight = new ConcurrentHashMap<>();
    private final Set<Long> seenOperationIds = ConcurrentHashMap.newKeySet();

    public static V1RepeaterTransportAdapter inertStageA(V1TransportAdmission admission, V1BoundedExchangeStore store) {
        return new V1RepeaterTransportAdapter(admission, store, INERT_STAGE_A_DISPATCHER);
    }

    public V1RepeaterTransportAdapter(
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            TransportDispatcher dispatcher) {
        this(admission, store, dispatcher, new V1ResourceAccountant(admission.config()));
    }

    public V1RepeaterTransportAdapter(
            V1TransportAdmission admission,
            V1BoundedExchangeStore store,
            TransportDispatcher dispatcher,
            V1ResourceAccountant accountant) {
        this.admission = Objects.requireNonNull(admission, "admission");
        this.store = Objects.requireNonNull(store, "store");
        this.dispatcher = Objects.requireNonNull(dispatcher, "dispatcher");
        this.accountant = Objects.requireNonNull(accountant, "accountant");
    }

    public V1ResourceAccountant accountant() { return accountant; }

    public int activeOperationCount() {
        return logicalInFlight.size();
    }

    public int activeLogicalOperationCount() {
        return logicalInFlight.size();
    }

    public int activePhysicalOperationCount() {
        return physicalInFlight.size();
    }

    public void cancelAll() {
        for (InFlightOperation op : logicalInFlight.values()) {
            op.cancel();
        }
        logicalInFlight.clear();
    }

    /** Cancels all operations and waits up to {@code deadlineMs} for physical termination. */
    public void cancelAllAndVerifyTerminated(long deadlineMs) {
        cancelAll();
        long end = System.currentTimeMillis() + Math.max(1L, deadlineMs);
        for (InFlightOperation op : physicalInFlight.values()) {
            long rem = Math.max(1L, end - System.currentTimeMillis());
            try {
                if (!op.physicalDone.await(rem, TimeUnit.MILLISECONDS)) {
                    throw new IllegalStateException("Physical Repeater operation failed to terminate within deadline: " + op.token.operationId());
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted waiting for physical Repeater termination", ie);
            }
        }
        if (!physicalInFlight.isEmpty()) {
            throw new IllegalStateException("Physical Repeater operations still active after deadline: " + physicalInFlight.size());
        }
    }

    public RepeaterHost.CancelHandle send(
            V1ConsentGate.ConsentToken consentToken,
            RepeaterHost.SendRequest request,
            Consumer<RepeaterHost.SendOutcome> completion) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(completion, "completion");

        RepeaterHost.SendToken token = request.token();
        V1ConsentGate.SessionSnapshot snap = admission.consentGate().snapshot();
        if (token.sessionEpoch() != snap.epoch()) {
            throw new SecurityException("Stale Repeater sessionEpoch: " + token.sessionEpoch() + " != " + snap.epoch());
        }

        byte[] reqBytes = request.requestBytes();
        V1TransportConfig cfg = admission.config();
        if (!cfg.allowedPaths().isEmpty()) {
            try {
                V1RestrictedHttpCodec.validateRepeaterRequestBytes(
                        reqBytes, request.service(), request.method(), request.path(), cfg);
            } catch (V1RestrictedHttpCodec.HttpRejectException reject) {
                throw new SecurityException("Repeater wire contract violation (" + reject.statusCode() + "): " + reject.getMessage());
            }
        }

        HttpMessage reqMsg = new HttpMessage(reqBytes);
        int headerBytes = reqMsg.bodyOffset();
        int bodyBytes = Math.max(0, reqMsg.length() - headerBytes);
        V1TransportAdmission.AdmissionReceipt receipt = admission.admitOutbound(
                consentToken,
                request.service(),
                request.method(),
                request.path(),
                headerBytes,
                bodyBytes);

        if (!seenOperationIds.add(token.operationId())) {
            throw new SecurityException("Duplicate Repeater operationId refused: " + token.operationId());
        }

        V1ResourceAccountant.Lease outboundLease = accountant.tryAcquireOutboundImmediate();
        if (outboundLease == null) {
            seenOperationIds.remove(token.operationId());
            throw new SecurityException("Shared V1 outbound concurrency budget exhausted.");
        }
        V1ResourceAccountant.Lease bufferLease = accountant.tryReserveBuffer(reqMsg.length());
        if (bufferLease == null) {
            outboundLease.close();
            seenOperationIds.remove(token.operationId());
            throw new SecurityException("Shared V1 aggregate buffer budget exhausted.");
        }

        InFlightOperation op = new InFlightOperation(
                token, receipt, request.service(), reqMsg, outboundLease, bufferLease, completion);
        if (logicalInFlight.putIfAbsent(token.operationId(), op) != null
                || physicalInFlight.putIfAbsent(token.operationId(), op) != null) {
            op.releasePhysicalLeases();
            throw new SecurityException("Concurrent duplicate Repeater operationId: " + token.operationId());
        }

        try {
            dispatcher.dispatchAsync(receipt, reqMsg, op.cancel, result -> {
                try {
                    op.releasePhysicalLeases();
                    if (!op.logicallyFinalized.compareAndSet(false, true)) {
                        return; // Already logically canceled; ignore late result after freeing physical leases
                    }
                    logicalInFlight.remove(token.operationId(), op);
                    handleCompletion(op, result);
                } finally {
                    op.releasePhysicalLeases();
                }
            });
            return op;
        } catch (RuntimeException | Error ex) {
            op.logicallyFinalized.set(true);
            logicalInFlight.remove(token.operationId(), op);
            op.releasePhysicalLeases();
            throw ex;
        }
    }

    private void finalizeLogicalCancellation(InFlightOperation op, String reason) {
        if (!op.logicallyFinalized.compareAndSet(false, true)) {
            return;
        }
        logicalInFlight.remove(op.token.operationId(), op);
        store.publish(
                op.receipt.gateId(), op.receipt.sessionId(), op.receipt.consentEpoch(),
                V1BoundedExchangeStore.Provenance.V1_REPEATER,
                V1BoundedExchangeStore.Disposition.CANCELED,
                0, op.target, op.reqMsg, null, reason);
        op.completion.accept(new RepeaterHost.SendOutcome(
                op.token, false, true, "Canceled", null, null, "", 0L, 0, reason));
    }

    private void handleCompletion(InFlightOperation op, HttpClient.Result result) {
        RepeaterHost.SendToken token = op.token;
        if (op.cancelled()) {
            store.publish(
                    op.receipt.gateId(), op.receipt.sessionId(), op.receipt.consentEpoch(),
                    V1BoundedExchangeStore.Provenance.V1_REPEATER,
                    V1BoundedExchangeStore.Disposition.CANCELED,
                    0, op.target, op.reqMsg, null, "Canceled by user/session");
            op.completion.accept(new RepeaterHost.SendOutcome(
                    token, false, true, "Canceled", null, null, "", 0L, 0, "Canceled"));
            return;
        }

        try {
            admission.verifyStillValid(op.receipt);
        } catch (SecurityException stale) {
            op.completion.accept(new RepeaterHost.SendOutcome(
                    token, false, true, "Session/Policy Changed", null, null, "", 0L, 0, stale.getMessage()));
            return;
        }

        if (result == null || !result.ok()) {
            String err = result == null ? "Null response" : (result.error.isEmpty() ? "Transport error" : result.error);
            store.publish(
                    op.receipt.gateId(), op.receipt.sessionId(), op.receipt.consentEpoch(),
                    V1BoundedExchangeStore.Provenance.V1_REPEATER,
                    V1BoundedExchangeStore.Disposition.TRANSPORT_ERROR,
                    0, op.target, op.reqMsg, null, err);
            op.completion.accept(new RepeaterHost.SendOutcome(
                    token, false, false, err, null, null, "", result == null ? 0L : result.millis, 0, err));
            return;
        }

        if (result.redirectsFollowed > 0) {
            store.publish(
                    op.receipt.gateId(), op.receipt.sessionId(), op.receipt.consentEpoch(),
                    V1BoundedExchangeStore.Provenance.V1_REPEATER,
                    V1BoundedExchangeStore.Disposition.REJECTED_POLICY,
                    0, op.target, op.reqMsg, null, "Automatic redirects prohibited");
            op.completion.accept(new RepeaterHost.SendOutcome(
                    token, false, false, "Policy rejected redirect", null, null, "", result.millis, result.redirectsFollowed,
                    "Automatic redirects are prohibited in V1"));
            return;
        }

        HttpMessage resp = result.response;
        V1TransportConfig cfg = admission.config();
        int respHeaderBytes = resp.bodyOffset();
        int respBodyBytes = Math.max(0, resp.length() - respHeaderBytes);
        if (respHeaderBytes > cfg.maxResponseHeaderBytes() || respBodyBytes > cfg.maxResponseBodyBytes()) {
            store.publish(
                    op.receipt.gateId(), op.receipt.sessionId(), op.receipt.consentEpoch(),
                    V1BoundedExchangeStore.Provenance.V1_REPEATER,
                    V1BoundedExchangeStore.Disposition.INCOMPLETE_TRUNCATED,
                    0, op.target, op.reqMsg, null, "Response exceeded V1 size budget");
            op.completion.accept(new RepeaterHost.SendOutcome(
                    token, false, false, "Response size budget exceeded", null, null, "", result.millis, 0,
                    "Response exceeded V1 size budget"));
            return;
        }

        var pub = store.publishComplete(
                op.receipt, V1BoundedExchangeStore.Provenance.V1_REPEATER, 0, op.reqMsg, resp);
        if (!pub.published()) {
            op.completion.accept(new RepeaterHost.SendOutcome(
                    token, false, true, "Publication rejected (" + pub.status() + ")", null, null, "", result.millis, 0,
                    "Publication rejected: " + pub.status()));
            return;
        }
        HttpExchange ex = pub.entry() != null ? pub.entry().record().toHttpExchange() : null;
        String reason = V1BoundedExchangeStore.extractReasonPhrase(resp);
        String statusText = resp.statusCode() + (reason.isEmpty() ? "" : " " + reason);
        op.completion.accept(new RepeaterHost.SendOutcome(
                token, true, false, statusText, resp, ex, "HTTP/1.1", result.millis, 0, result.note));
    }
}
