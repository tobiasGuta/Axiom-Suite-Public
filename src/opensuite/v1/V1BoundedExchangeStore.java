package opensuite.v1;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.HttpRecord;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Session-owned, bounded in-memory HTTP exchange store for V1 transport adapters.
 *
 * <p>Enforces explicit record and byte budgets with deterministic FIFO eviction,
 * strict session ownership (preventing stale callbacks from publishing into another
 * session), immutable {@link HttpRecord} snapshots, and truthful provenance/disposition
 * reporting (never fabricating synthetic 200 OK responses for failed/canceled/rejected items).
 */
public final class V1BoundedExchangeStore {

    public enum Provenance {
        V1_PROXY("V1 Proxy"),
        V1_REPEATER("V1 Repeater"),
        SYNTHETIC_FIXTURE("Synthetic Fixture");

        private final String label;
        Provenance(String label) { this.label = label; }
        public String label() { return label; }
    }

    public enum Disposition {
        COMPLETE,
        REJECTED_POLICY,
        CANCELED,
        MALFORMED,
        INCOMPLETE_TRUNCATED,
        TRANSPORT_ERROR
    }

    public enum PublishStatus {
        PUBLISHED,
        STALE_SESSION,
        EXCEEDS_BUDGET
    }

    public record StoredEntry(
            String stableId,
            String gateId,
            String sessionId,
            long consentEpoch,
            Provenance provenance,
            Disposition disposition,
            String detail,
            int retainedBytes,
            HttpRecord record) {}

    public record PublishOutcome(PublishStatus status, StoredEntry entry, int evictedCount) {
        public boolean published() { return status == PublishStatus.PUBLISHED; }
    }

    public record Metrics(
            int currentRecords,
            int currentBytes,
            int maxRecords,
            int maxBytes,
            long totalPublished,
            long totalEvicted,
            long totalRejected,
            long totalCanceled,
            long totalMalformed,
            long totalStaleDrops) {}

    private final int maxRecords;
    private final int maxRetainedBytes;
    private final Deque<StoredEntry> entries = new ArrayDeque<>();
    private final List<Runnable> changeListeners = new CopyOnWriteArrayList<>();

    private String boundGateId = "";
    private String boundSessionId = "";
    private volatile V1TransportAdmission boundAdmission;
    private boolean sessionClosed;
    private int currentBytes;
    private int nextOrdinal = 1;
    private long totalPublished;
    private long totalEvicted;
    private long totalRejected;
    private long totalCanceled;
    private long totalMalformed;
    private long totalStaleDrops;

    public V1BoundedExchangeStore(int maxRecords, int maxRetainedBytes) {
        if (maxRecords <= 0) throw new IllegalArgumentException("maxRecords must be > 0");
        if (maxRetainedBytes <= 0) throw new IllegalArgumentException("maxRetainedBytes must be > 0");
        this.maxRecords = maxRecords;
        this.maxRetainedBytes = maxRetainedBytes;
    }

    public void addChangeListener(Runnable listener) {
        if (listener != null) changeListeners.add(listener);
    }

    public synchronized void bindSession(String gateId, String sessionId) {
        if (sessionClosed) {
            throw new SecurityException("Cannot bind a closed V1 exchange store.");
        }
        Objects.requireNonNull(gateId, "gateId");
        Objects.requireNonNull(sessionId, "sessionId");
        if (!boundGateId.isEmpty() && (!boundGateId.equals(gateId) || !boundSessionId.equals(sessionId))) {
            throw new SecurityException("Exchange store is already bound to another V1 session.");
        }
        this.boundGateId = gateId;
        this.boundSessionId = sessionId;
    }

    public void bindAdmission(V1TransportAdmission admission) {
        this.boundAdmission = Objects.requireNonNull(admission, "admission");
    }

    /**
     * Atomically verifies {@code receipt} against the bound {@link V1TransportAdmission}
     * inside the store lock before publishing a {@link Disposition#COMPLETE} exchange.
     */
    public PublishOutcome publishComplete(
            V1TransportAdmission.AdmissionReceipt receipt,
            Provenance provenance,
            int listenerPort,
            HttpMessage request,
            HttpMessage response) {
        Objects.requireNonNull(receipt, "receipt");
        synchronized (this) {
            if (boundAdmission != null) {
                try {
                    boundAdmission.verifyStillValid(receipt);
                } catch (SecurityException stale) {
                    totalStaleDrops++;
                    return new PublishOutcome(PublishStatus.STALE_SESSION, null, 0);
                }
            }
            return publish(
                    receipt.gateId(),
                    receipt.sessionId(),
                    receipt.consentEpoch(),
                    provenance,
                    Disposition.COMPLETE,
                    listenerPort,
                    receipt.target(),
                    request,
                    response,
                    "");
        }
    }

    public synchronized void closeSession() {
        this.sessionClosed = true;
    }

    public synchronized void seedOfflineFixtures(List<HttpRecord> initialRecords) {
        if (initialRecords == null || initialRecords.isEmpty()) return;
        for (HttpRecord rec : initialRecords) {
            if (rec == null) continue;
            byte[] req = rec.request() == null ? new byte[0] : rec.request().raw();
            byte[] resp = rec.response() == null ? new byte[0] : rec.response().raw();
            int size = req.length + resp.length;
            if (size > maxRetainedBytes) continue;
            evictToFitLocked(size);
            int ord = nextOrdinal++;
            String sid = rec.stableId() == null || rec.stableId().isBlank()
                    ? "v1-seed-" + ord
                    : rec.stableId();
            StoredEntry entry = new StoredEntry(
                    sid, boundGateId, boundSessionId, 0L,
                    Provenance.SYNTHETIC_FIXTURE,
                    rec.complete() ? Disposition.COMPLETE : Disposition.INCOMPLETE_TRUNCATED,
                    "Seeded offline fixture",
                    size, rec);
            entries.addLast(entry);
            currentBytes += size;
            totalPublished++;
        }
        notifyListenersOutsideLock();
    }

    public PublishOutcome publish(
            String gateId,
            String sessionId,
            long consentEpoch,
            Provenance provenance,
            Disposition disposition,
            int listenerPort,
            HttpService target,
            HttpMessage request,
            HttpMessage response,
            String detail) {
        Objects.requireNonNull(provenance, "provenance");
        Objects.requireNonNull(disposition, "disposition");
        PublishOutcome outcome;
        boolean shouldNotify = false;
        synchronized (this) {
            if (sessionClosed) {
                totalStaleDrops++;
                return new PublishOutcome(PublishStatus.STALE_SESSION, null, 0);
            }
            if (!boundGateId.isEmpty() && (!boundGateId.equals(gateId) || !boundSessionId.equals(sessionId))) {
                totalStaleDrops++;
                return new PublishOutcome(PublishStatus.STALE_SESSION, null, 0);
            }
            if (boundGateId.isEmpty() && gateId != null && !gateId.isEmpty()) {
                boundGateId = gateId;
                boundSessionId = sessionId == null ? "" : sessionId;
            }
            V1TransportAdmission adm = this.boundAdmission;
            if (adm != null && disposition == Disposition.COMPLETE) {
                V1ConsentGate.SessionSnapshot snap = adm.consentGate().snapshot();
                if (snap.cleanupQuarantined()
                        || snap.state() != V1ConsentGate.State.LISTENER_AUTHORIZED
                        || !snap.gateId().equals(gateId)
                        || !snap.sessionId().equals(sessionId)
                        || snap.epoch() != consentEpoch
                        || V1TlsRoutePolicy.policyEpoch() != adm.boundTlsPolicyEpoch()) {
                    totalStaleDrops++;
                    return new PublishOutcome(PublishStatus.STALE_SESSION, null, 0);
                }
            }

            byte[] reqBytes = request == null ? new byte[0] : request.raw();
            boolean allowResp = (disposition == Disposition.COMPLETE || disposition == Disposition.INCOMPLETE_TRUNCATED)
                    && response != null;
            byte[] respBytes = allowResp ? response.raw() : new byte[0];
            int entryBytes = reqBytes.length + respBytes.length;

            if (entryBytes > maxRetainedBytes) {
                return new PublishOutcome(PublishStatus.EXCEEDS_BUDGET, null, 0);
            }

            int evicted = evictToFitLocked(entryBytes);
            int ord = nextOrdinal++;
            String shortSess = sessionId == null || sessionId.isEmpty()
                    ? "offline"
                    : sessionId.substring(0, Math.min(8, sessionId.length()));
            String stableId = "v1-" + shortSess + "-" + ord;

            String origin = target == null ? "" : target.url();
            String method = request == null ? "" : nonNull(request.method());
            String path = request == null || request.path() == null || request.path().isEmpty() ? "/" : request.path();
            int statusCode = allowResp ? Math.max(0, response.statusCode()) : 0;
            String reason = allowResp ? extractReasonPhrase(response) : disposition.name();
            String mime = allowResp ? nonNull(response.contentType()) : "";
            int bodyLen = allowResp ? Math.max(0, respBytes.length - response.bodyOffset()) : 0;
            boolean complete = disposition == Disposition.COMPLETE && allowResp;

            HttpExchange ex = new HttpExchange(
                    ord,
                    provenance.label() + " (" + disposition.name() + ")",
                    Math.max(0, listenerPort),
                    origin,
                    method,
                    path,
                    Bytes.str(reqBytes),
                    Bytes.str(respBytes),
                    statusCode,
                    reason,
                    mime,
                    bodyLen,
                    respBytes.length,
                    complete);
            HttpRecord record = new V1HttpRecord(stableId, ex, detail, disposition);
            StoredEntry entry = new StoredEntry(
                    stableId, nonNull(gateId), nonNull(sessionId), consentEpoch,
                    provenance, disposition, nonNull(detail), entryBytes, record);
            entries.addLast(entry);
            currentBytes += entryBytes;
            totalPublished++;
            if (disposition == Disposition.REJECTED_POLICY) totalRejected++;
            else if (disposition == Disposition.CANCELED) totalCanceled++;
            else if (disposition == Disposition.MALFORMED) totalMalformed++;
            outcome = new PublishOutcome(PublishStatus.PUBLISHED, entry, evicted);
            shouldNotify = true;
        }
        if (shouldNotify) notifyListenersOutsideLock();
        return outcome;
    }

    public synchronized List<HttpRecord> recordsSnapshot() {
        List<HttpRecord> out = new ArrayList<>(entries.size());
        for (StoredEntry e : entries) {
            out.add(e.record());
        }
        return List.copyOf(out);
    }

    public synchronized List<StoredEntry> entriesSnapshot() {
        return List.copyOf(entries);
    }

    public synchronized Metrics metrics() {
        return new Metrics(
                entries.size(),
                currentBytes,
                maxRecords,
                maxRetainedBytes,
                totalPublished,
                totalEvicted,
                totalRejected,
                totalCanceled,
                totalMalformed,
                totalStaleDrops);
    }

    private int evictToFitLocked(int incomingBytes) {
        int evicted = 0;
        while (!entries.isEmpty() && (entries.size() >= maxRecords || currentBytes + incomingBytes > maxRetainedBytes)) {
            StoredEntry oldest = entries.removeFirst();
            currentBytes = Math.max(0, currentBytes - oldest.retainedBytes());
            totalEvicted++;
            evicted++;
        }
        return evicted;
    }

    private void notifyListenersOutsideLock() {
        for (Runnable r : changeListeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
    }

    private static String nonNull(String s) {
        return s == null ? "" : s;
    }

    static String extractReasonPhrase(HttpMessage resp) {
        if (resp == null) return "";
        String line = resp.startLine();
        if (line == null || line.isEmpty()) return "";
        int firstSpace = line.indexOf(' ');
        if (firstSpace < 0) return "";
        int secondSpace = line.indexOf(' ', firstSpace + 1);
        return secondSpace < 0 ? "" : line.substring(secondSpace + 1).trim();
    }

    /** Immutable {@link HttpRecord} preserving exact {@link StoredEntry} stableId and failure/truncation notes. */
    private static final class V1HttpRecord implements HttpRecord {
        private final String stableId;
        private final HttpRecord delegate;
        private final String detail;
        private final Disposition disposition;

        V1HttpRecord(String stableId, HttpExchange ex, String detail, Disposition disposition) {
            this.stableId = stableId;
            this.delegate = HttpRecord.from(ex);
            this.detail = detail == null ? "" : detail;
            this.disposition = disposition;
        }

        @Override public String stableId() { return stableId; }
        @Override public int ordinal() { return delegate.ordinal(); }
        @Override public String source() { return delegate.source(); }
        @Override public int listenerPort() { return delegate.listenerPort(); }
        @Override public String origin() { return delegate.origin(); }
        @Override public boolean tls() { return delegate.tls(); }
        @Override public String method() { return delegate.method(); }
        @Override public String pathAndQuery() { return delegate.pathAndQuery(); }
        @Override public String path() { return delegate.path(); }
        @Override public String query() { return delegate.query(); }
        @Override public boolean hasParameters() { return delegate.hasParameters(); }
        @Override public String fileExtension() { return delegate.fileExtension(); }
        @Override public boolean hasRequest() { return delegate.hasRequest(); }
        @Override public boolean hasResponse() { return delegate.hasResponse(); }
        @Override public int statusCode() { return delegate.statusCode(); }
        @Override public String reasonPhrase() { return delegate.reasonPhrase(); }
        @Override public int responseLength() { return delegate.responseLength(); }
        @Override public int bodyLength() { return delegate.bodyLength(); }
        @Override public String mimeType() { return delegate.mimeType(); }
        @Override public String mimeCategory() { return delegate.mimeCategory(); }
        @Override public String title() { return delegate.title(); }
        @Override public String cookies() { return delegate.cookies(); }
        @Override public long timestampMillis() { return delegate.timestampMillis(); }
        @Override public long durationMillis() { return delegate.durationMillis(); }
        @Override public String remoteIp() { return delegate.remoteIp(); }
        @Override public boolean edited() { return delegate.edited(); }
        @Override public String notes() { return detail; }
        @Override public String highlight() { return ""; }
        @Override public String bodyNote() {
            if (disposition == Disposition.COMPLETE) return null;
            return detail.isEmpty() ? disposition.name() : disposition.name() + ": " + detail;
        }
        @Override public boolean complete() { return delegate.complete(); }
        @Override public boolean linkedOnly() { return false; }
        @Override public HttpService service() { return delegate.service(); }
        @Override public HttpMessage request() { return delegate.request(); }
        @Override public HttpMessage response() { return delegate.response(); }
        @Override public HttpExchange toHttpExchange() { return delegate.toHttpExchange(); }
    }
}
