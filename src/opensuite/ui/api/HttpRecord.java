package opensuite.ui.api;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;

import java.util.Objects;

/**
 * Service-independent, immutable-metadata view of an HTTP exchange record shared across
 * desktop preview and restricted laboratory Proxy/Target presentation components.
 *
 * <p>Metadata getters never trigger disk I/O or mutate underlying evidence.
 * Unavailable fields are reported explicitly ({@code -1} timestamps/durations, empty strings,
 * {@code false} flags) and are never fabricated.
 */
public interface HttpRecord {

    /** Authoritative stable exchange identity (never a transient view/table row index). */
    String stableId();

    /** Content revision token used by viewers to skip redundant reloads of an unchanged exchange. */
    default String contentRevision() {
        String note = bodyNote();
        return hasRequest() + ":" + hasResponse() + ":" + statusCode() + ":" + responseLength()
                + ":" + bodyLength() + ":" + complete() + ":" + linkedOnly()
                + ":" + (mimeType() == null ? "" : mimeType())
                + ":" + (title() == null ? "" : title())
                + ":" + (note == null ? "" : note);
    }

    int ordinal();

    String source();

    int listenerPort();

    String origin();

    boolean tls();

    String method();

    String pathAndQuery();

    String path();

    String query();

    boolean hasParameters();

    String fileExtension();

    boolean hasRequest();

    boolean hasResponse();

    /** HTTP status code, or {@code 0} when no response status is present. */
    int statusCode();

    String reasonPhrase();

    /** Wire response length in bytes (matching full wire snapshot when retained), or {@code 0}. */
    int responseLength();

    /** Response body length in bytes, or {@code 0}. */
    int bodyLength();

    /** Preserved actual MIME type string (e.g. {@code application/json}, {@code text/plain}, or empty). */
    String mimeType();

    /** Normalized human-readable MIME label for consistent table display without mutating {@link #mimeType()}. */
    default String displayMimeType() {
        return normalizeDisplayMime(mimeType());
    }

    static String normalizeDisplayMime(String rawMime) {
        if (rawMime == null || rawMime.isBlank()) return "";
        String t = rawMime.strip();
        int semi = t.indexOf(';');
        if (semi > 0) t = t.substring(0, semi).strip();
        String lower = t.toLowerCase(java.util.Locale.ROOT);
        if (lower.equals("application/json") || lower.endsWith("+json") || lower.equals("json")) return "JSON";
        if (lower.equals("text/html") || lower.equals("application/xhtml+xml") || lower.equals("html")) return "HTML";
        if (lower.equals("text/plain") || lower.equals("other text")) return "Text";
        if (lower.equals("text/css") || lower.equals("css")) return "CSS";
        if (lower.contains("javascript") || lower.contains("ecmascript") || lower.equals("script")) return "Script";
        if (lower.equals("application/xml") || lower.equals("text/xml") || lower.endsWith("+xml") || lower.equals("xml")) {
            return lower.equals("image/svg+xml") ? "SVG" : "XML";
        }
        if (lower.equals("image/png")) return "PNG";
        if (lower.equals("image/jpeg") || lower.equals("image/jpg")) return "JPEG";
        if (lower.equals("image/gif")) return "GIF";
        if (lower.equals("image/webp")) return "WebP";
        if (lower.startsWith("image/") || lower.equals("images")) return "Image";
        if (lower.equals("application/octet-stream") || lower.equals("other binary")) return "Binary";
        return t;
    }

    /** Canonical filter category ({@code HTML}, {@code script}, {@code XML}, {@code JSON}, {@code CSS}, {@code images}, {@code other text}, {@code other binary}). */
    String mimeCategory();

    String title();

    String cookies();

    /** Epoch millis when observed, or {@code -1L} when unavailable. */
    long timestampMillis();

    /** Elapsed response duration in millis, or {@code -1L} when unavailable. */
    long durationMillis();

    String remoteIp();

    boolean edited();

    String notes();

    String highlight();

    /** Non-null notice when a stored response body was dropped or truncated; null when complete. */
    String bodyNote();

    boolean complete();

    /** True only for passive-link placeholders in the site map that were never requested. */
    boolean linkedOnly();

    HttpService service();

    /** Defensive copy of the retained request, or null if absent. */
    HttpMessage request();

    /** Defensive copy of the retained response, or null if absent. */
    HttpMessage response();

    default String url() {
        String base = origin() == null ? "" : origin();
        String target = pathAndQuery() == null ? "/" : pathAndQuery();
        if (target.startsWith("http://") || target.startsWith("https://")) return target;
        if (target.isEmpty()) return base;
        return base + (target.startsWith("/") ? target : "/" + target);
    }

    default HttpExchange toHttpExchange() {
        HttpMessage req = request();
        HttpMessage resp = response();
        String reqWire = req == null ? "" : Bytes.str(req.raw());
        String respWire = resp == null ? "" : Bytes.str(resp.raw());
        int bLen = bodyLength();
        if (bLen == 0 && resp != null && resp.length() > resp.bodyOffset()) {
            bLen = resp.length() - resp.bodyOffset();
        }
        return new HttpExchange(
                Math.max(0, ordinal()),
                source() == null ? "" : source(),
                Math.max(0, listenerPort()),
                origin() == null ? "" : origin(),
                method() == null ? "" : method(),
                pathAndQuery() == null ? "/" : pathAndQuery(),
                reqWire,
                respWire,
                Math.max(0, statusCode()),
                reasonPhrase() == null ? "" : reasonPhrase(),
                mimeType() == null ? "" : mimeType(),
                Math.max(0, bLen),
                respWire.length(),
                complete());
    }

    /** Creates an {@link HttpRecord} directly backed by an immutable {@link HttpExchange}. */
    static HttpRecord from(HttpExchange exchange) {
        return new ExchangeRecord(Objects.requireNonNull(exchange, "exchange"));
    }

    /** Categorizes an actual MIME string into the canonical filter buckets. */
    static String categorizeMime(String rawMime, HttpMessage resp) {
        if (resp != null) {
            String cat = resp.mimeType();
            if (!cat.isEmpty()) return cat;
        }
        if (rawMime == null || rawMime.isBlank()) return "";
        String lower = rawMime.toLowerCase(java.util.Locale.ROOT);
        if (lower.equals("html") || lower.contains("html")) return "HTML";
        if (lower.equals("script") || lower.contains("javascript") || lower.contains("ecmascript")) return "script";
        if (lower.equals("xml") || lower.contains("xml")) return "XML";
        if (lower.equals("json") || lower.contains("json")) return "JSON";
        if (lower.equals("css") || lower.contains("css")) return "CSS";
        if (lower.equals("images") || lower.startsWith("image/")) return "images";
        if (lower.equals("other text") || lower.startsWith("text/")) return "other text";
        if (lower.equals("other binary")) return "other binary";
        return "other binary";
    }

    final class ExchangeRecord implements HttpRecord {
        private final HttpExchange ex;
        private final HttpService svc;
        private final String cleanPath;
        private final String query;
        private final String ext;
        private final boolean hasParams;
        private final String htmlTitle;
        private final String cookies;
        private final String mimeCategory;

        ExchangeRecord(HttpExchange ex) {
            this.ex = ex;
            this.svc = HttpService.parse(ex.origin());
            String rawTarget = ex.path();
            int q = rawTarget.indexOf('?');
            this.cleanPath = q < 0 ? rawTarget : rawTarget.substring(0, q);
            this.query = q < 0 ? "" : rawTarget.substring(q + 1);
            HttpMessage reqMsg = ex.requestWire().isEmpty() ? null : new HttpMessage(Bytes.bytes(ex.requestWire()));
            HttpMessage respMsg = ex.responseWire().isEmpty() ? null : new HttpMessage(Bytes.bytes(ex.responseWire()));
            this.ext = reqMsg != null ? reqMsg.fileExtension() : "";
            this.hasParams = reqMsg != null ? reqMsg.hasParameters() : !this.query.isEmpty();
            this.htmlTitle = respMsg != null ? respMsg.htmlTitle() : "";
            this.cookies = respMsg != null ? extractCookies(respMsg) : "";
            this.mimeCategory = categorizeMime(ex.mimeType(), respMsg);
        }

        private static String extractCookies(HttpMessage resp) {
            StringBuilder sb = new StringBuilder();
            for (String line : resp.headerLines()) {
                if (line.regionMatches(true, 0, "set-cookie:", 0, 11)) {
                    String v = line.substring(11).trim();
                    int eq = v.indexOf('=');
                    if (eq > 0) {
                        if (sb.length() > 0) sb.append("; ");
                        sb.append(v, 0, eq);
                    }
                }
            }
            return sb.toString();
        }

        @Override public String stableId() { return "lab-" + ex.ordinal(); }
        @Override public String contentRevision() {
            return ex.ordinal() + ":" + ex.complete() + ":" + ex.statusCode()
                    + ":" + ex.wireLength() + ":" + ex.bodyLength()
                    + ":" + ex.requestWire().hashCode() + ":" + ex.responseWire().hashCode()
                    + ":" + (ex.reasonPhrase() == null ? "" : ex.reasonPhrase());
        }
        @Override public int ordinal() { return ex.ordinal(); }
        @Override public String source() { return ex.source(); }
        @Override public int listenerPort() { return ex.listenerPort(); }
        @Override public String origin() { return ex.origin(); }
        @Override public boolean tls() { return svc != null && svc.secure(); }
        @Override public String method() { return ex.method(); }
        @Override public String pathAndQuery() { return ex.path(); }
        @Override public String path() { return cleanPath; }
        @Override public String query() { return query; }
        @Override public boolean hasParameters() { return hasParams; }
        @Override public String fileExtension() { return ext; }
        @Override public boolean hasRequest() { return !ex.requestWire().isEmpty(); }
        @Override public boolean hasResponse() { return !ex.responseWire().isEmpty(); }
        @Override public int statusCode() { return ex.statusCode(); }
        @Override public String reasonPhrase() { return ex.reasonPhrase(); }
        @Override public int responseLength() { return ex.wireLength(); }
        @Override public int bodyLength() { return ex.bodyLength(); }
        @Override public String mimeType() { return ex.mimeType(); }
        @Override public String mimeCategory() { return mimeCategory; }
        @Override public String title() { return htmlTitle; }
        @Override public String cookies() { return cookies; }
        @Override public long timestampMillis() { return -1L; }
        @Override public long durationMillis() { return -1L; }
        @Override public String remoteIp() { return ""; }
        @Override public boolean edited() { return false; }
        @Override public String notes() { return ""; }
        @Override public String highlight() { return ""; }
        @Override public String bodyNote() {
            return ex.complete() ? null : "Incomplete retained HTTP representation (" + ex.wireLength() + " bytes)";
        }
        @Override public boolean complete() { return ex.complete(); }
        @Override public boolean linkedOnly() { return false; }
        @Override public HttpService service() { return svc; }
        @Override public HttpMessage request() {
            return ex.requestWire().isEmpty() ? null : new HttpMessage(Bytes.bytes(ex.requestWire()));
        }
        @Override public HttpMessage response() {
            return ex.responseWire().isEmpty() ? null : new HttpMessage(Bytes.bytes(ex.responseWire()));
        }
        @Override public HttpExchange toHttpExchange() { return ex; }
    }
}
