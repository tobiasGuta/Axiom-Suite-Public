package opensuite.core;

import opensuite.ui.api.HttpRecord;

import java.util.Date;
import java.util.Objects;

/**
 * Shared desktop adapter exposing a {@link LogEntry} through the service-independent
 * {@link HttpRecord} contract without triggering offloaded body reads on metadata access.
 */
public final class LogEntryRecord implements HttpRecord {

    private final LogEntry entry;
    private final boolean linkedOnly;

    public LogEntryRecord(LogEntry entry) {
        this(entry, false);
    }

    public LogEntryRecord(LogEntry entry, boolean linkedOnly) {
        this.entry = Objects.requireNonNull(entry, "entry");
        this.linkedOnly = linkedOnly;
    }

    public LogEntry entry() {
        return entry;
    }

    @Override public String stableId() {
        return (linkedOnly ? "link-" : "entry-") + entry.number() + "-" + System.identityHashCode(entry);
    }

    @Override public String contentRevision() {
        String note = entry.bodyNote();
        return entry.contentRevisionToken() + ":" + (linkedOnly ? "1" : "0") + ":" + (note == null ? "" : note);
    }

    @Override public int ordinal() { return entry.number(); }
    @Override public String source() { return entry.tool() == null ? "" : entry.tool(); }
    @Override public int listenerPort() { return entry.listenerPort(); }
    @Override public String origin() { return entry.service() == null ? "" : entry.service().url(); }
    @Override public boolean tls() { return entry.service() != null && entry.service().secure(); }
    @Override public String method() { return entry.method() == null ? "" : entry.method(); }
    @Override public String pathAndQuery() { return entry.pathAndQuery(); }
    @Override public String path() { return entry.requestPath(); }
    @Override public String query() { return entry.requestQuery(); }
    @Override public boolean hasParameters() { return entry.hasParameters(); }
    @Override public String fileExtension() { return entry.fileExtension(); }
    @Override public boolean hasRequest() { return entry.hasRequest(); }
    @Override public boolean hasResponse() { return entry.hasResponse(); }
    @Override public int statusCode() { return entry.status(); }
    @Override public String reasonPhrase() { return ""; }
    @Override public int responseLength() { return entry.responseLen(); }
    @Override public int bodyLength() { return entry.responseBodyBytes(); }
    @Override public String mimeType() { return entry.rawMimeType(); }
    @Override public String mimeCategory() { return entry.mimeType(); }
    @Override public String title() { return entry.title(); }
    @Override public String cookies() { return entry.cookies(); }
    @Override public long timestampMillis() {
        Date d = entry.time();
        return d == null ? -1L : d.getTime();
    }
    @Override public long durationMillis() { return entry.durationMillis(); }
    @Override public String remoteIp() { return entry.remoteIp(); }
    @Override public boolean edited() { return entry.edited(); }
    @Override public String notes() { return entry.notes() == null ? "" : entry.notes(); }
    @Override public String highlight() { return entry.highlight() == null ? "" : entry.highlight(); }
    @Override public String bodyNote() { return entry.bodyNote(); }
    @Override public boolean complete() { return !entry.bodyDropped() && !entry.bodyTruncated(); }
    @Override public boolean linkedOnly() { return linkedOnly; }
    @Override public HttpService service() { return entry.service(); }
    @Override public HttpMessage request() { return entry.request(); }
    @Override public HttpMessage response() { return entry.response(); }

    @Override
    public String url() {
        return entry.url();
    }
}
