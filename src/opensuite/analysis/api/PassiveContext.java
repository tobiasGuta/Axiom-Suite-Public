package opensuite.analysis.api;

import opensuite.analysis.declarative.SimpleJson;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable, strictly read-only snapshot of an HTTP exchange supplied to {@link PassiveRule#analyze(PassiveContext)}.
 *
 * <p>All byte arrays are defensively copied on construction and on every accessor call, and all
 * parsed header collections are unmodifiable, ensuring no passive rule can mutate captured traffic.
 */
public final class PassiveContext {

    private final long exchangeId;
    private final ProvenanceSource source;
    private final String host;
    private final int port;
    private final boolean secure;
    private final boolean inScope;

    private final byte[] rawRequest;
    private final byte[] rawResponse;
    private final int reqBodyOffset;
    private final int respBodyOffset;

    private final String requestStartLine;
    private final String responseStartLine;
    private final String method;
    private final String path;
    private final String query;
    private final String url;
    private final int statusCode;
    private final long deadlineNanos;

    private static final int CACHED_BODY_TEXT_LIMIT = 256 * 1024;
    private static final int BINARY_PREFIX_CHECK_BYTES = 4096;

    private final Map<String, List<String>> requestHeaders;
    private final Map<String, List<String>> responseHeaders;
    private volatile Boolean cachedLooksBinary;
    private volatile String cachedRespBody256k;
    private volatile String cachedReqBody256k;
    private volatile List<SimpleJson.Field> requestFields;

    /** Reuse a bounded immutable index across all parameter rules for this exchange. */
    public List<SimpleJson.Field> requestJsonFields() {
        List<SimpleJson.Field> fields = requestFields;
        if (fields == null) {
            fields = requestBodyLength() > CACHED_BODY_TEXT_LIMIT ? List.of()
                    : SimpleJson.fields(requestBodyTextBounded(CACHED_BODY_TEXT_LIMIT));
            requestFields = fields;
        }
        return fields;
    }

    private PassiveContext(
            long exchangeId,
            ProvenanceSource source,
            String host,
            int port,
            boolean secure,
            boolean inScope,
            byte[] rawRequest,
            byte[] rawResponse) {
        this(exchangeId, source, host, port, secure, inScope, rawRequest, rawResponse, 0L);
    }

    private PassiveContext(
            long exchangeId,
            ProvenanceSource source,
            String host,
            int port,
            boolean secure,
            boolean inScope,
            byte[] rawRequest,
            byte[] rawResponse,
            long deadlineNanos) {
        if (exchangeId < 0) {
            throw new IllegalArgumentException("exchangeId must be >= 0: " + exchangeId);
        }
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
        this.exchangeId = exchangeId;
        this.source = Objects.requireNonNull(source, "source");
        this.host = host == null ? "" : host;
        this.port = port;
        this.secure = secure;
        this.inScope = inScope;
        this.rawRequest = rawRequest == null ? new byte[0] : rawRequest.clone();
        this.rawResponse = rawResponse == null ? new byte[0] : rawResponse.clone();

        this.reqBodyOffset = findBodyOffset(this.rawRequest);
        this.respBodyOffset = this.rawResponse.length == 0 ? 0 : findBodyOffset(this.rawResponse);

        ParsedHead reqHead = parseHead(this.rawRequest, this.reqBodyOffset);
        ParsedHead respHead = parseHead(this.rawResponse, this.respBodyOffset);

        this.requestStartLine = reqHead.startLine;
        this.responseStartLine = respHead.startLine;
        this.requestHeaders = reqHead.headers;
        this.responseHeaders = respHead.headers;
        this.method = parseMethod(this.requestStartLine);

        String target = parseRequestTarget(this.requestStartLine);
        int q = target.indexOf('?');
        String rawPath = q < 0 ? target : target.substring(0, q);
        this.path = rawPath.isEmpty() ? "/" : rawPath;
        this.query = q < 0 ? "" : target.substring(q + 1);
        this.url = buildUrl(this.secure, this.host, this.port, this.path, this.query);
        this.statusCode = parseStatusCode(this.responseStartLine);
        this.deadlineNanos = deadlineNanos;
    }

    /** Create an immutable {@link PassiveContext} snapshot, cloning all input byte arrays. */
    public static PassiveContext of(
            long exchangeId,
            ProvenanceSource source,
            String host,
            int port,
            boolean secure,
            boolean inScope,
            byte[] rawRequest,
            byte[] rawResponse) {
        return new PassiveContext(exchangeId, source, host, port, secure, inScope, rawRequest, rawResponse, 0L);
    }

    /** Create an immutable {@link PassiveContext} snapshot carrying a cooperative per-exchange deadline. */
    public static PassiveContext of(
            long exchangeId,
            ProvenanceSource source,
            String host,
            int port,
            boolean secure,
            boolean inScope,
            byte[] rawRequest,
            byte[] rawResponse,
            long deadlineNanos) {
        return new PassiveContext(exchangeId, source, host, port, secure, inScope, rawRequest, rawResponse, deadlineNanos);
    }

    // Worker-local diagnostics. Rules share one immutable exchange and run sequentially.
    private long budgetStops;
    public void recordBudgetStop() {
        if (!isDeadlineExceeded()) budgetStops++;
    }
    private boolean windowLimited;
    public void recordWindowLimit() { windowLimited = true; }
    public boolean windowLimited() { return windowLimited; }

    public long budgetStops() { return budgetStops; }

    public long deadlineNanos() { return deadlineNanos; }

    public boolean isDeadlineExceeded() {
        return deadlineNanos > 0L && System.nanoTime() > deadlineNanos;
    }

    /**
     * Return a {@link System#nanoTime()} deadline bounded by both {@code capMs} from now and
     * this exchange's cooperative deadline (when set).
     */
    public long effectiveDeadlineNanos(long capMs) {
        long own = System.nanoTime() + (capMs <= 0L ? 0L : capMs * 1_000_000L);
        return deadlineNanos > 0L ? Math.min(own, deadlineNanos) : own;
    }

    public long exchangeId() { return exchangeId; }
    public ProvenanceSource source() { return source; }
    public String url() { return url; }
    public String host() { return host; }
    public int port() { return port; }
    public boolean secure() { return secure; }
    public boolean inScope() { return inScope; }
    public String method() { return method; }
    public String path() { return path; }
    public String query() { return query; }
    public String requestStartLine() { return requestStartLine; }
    public String responseStartLine() { return responseStartLine; }
    public boolean hasResponse() { return rawResponse.length > 0; }
    public int statusCode() { return statusCode; }

    /** Return a defensive copy of the raw captured request bytes. */
    public byte[] rawRequestBytes() { return rawRequest.clone(); }

    /** Return a defensive copy of the raw captured response bytes (empty if no response). */
    public byte[] rawResponseBytes() { return rawResponse.clone(); }

    /** Return request bytes with the body capped at {@code maxBodyBytes} (keeping all headers). */
    public byte[] boundedRequestBytes(int maxBodyBytes) {
        if (rawRequest.length == 0) return new byte[0];
        if (maxBodyBytes < 0) return rawRequest.clone();
        int maxLen = reqBodyOffset + maxBodyBytes;
        if (maxLen < 0 || rawRequest.length <= maxLen) return rawRequest.clone();
        return Arrays.copyOf(rawRequest, maxLen);
    }

    /** Return response bytes with the body capped at {@code maxBodyBytes} (keeping all headers). */
    public byte[] boundedResponseBytes(int maxBodyBytes) {
        if (rawResponse.length == 0) return new byte[0];
        if (maxBodyBytes < 0) return rawResponse.clone();
        int maxLen = respBodyOffset + maxBodyBytes;
        if (maxLen < 0 || rawResponse.length <= maxLen) return rawResponse.clone();
        return Arrays.copyOf(rawResponse, maxLen);
    }

    public int requestHeaderLength() { return reqBodyOffset; }
    public int responseHeaderLength() { return respBodyOffset; }
    public int requestBodyLength() { return Math.max(0, rawRequest.length - reqBodyOffset); }
    public int responseBodyLength() { return Math.max(0, rawResponse.length - respBodyOffset); }

    /** Return a defensive copy of the raw request body bytes. */
    public byte[] requestBody() {
        return Arrays.copyOfRange(rawRequest, reqBodyOffset, rawRequest.length);
    }

    /** Return a defensive copy of the raw response body bytes. */
    public byte[] responseBody() {
        return Arrays.copyOfRange(rawResponse, respBodyOffset, rawResponse.length);
    }

    /**
     * Check whether the response appears to be binary using Content-Type and a bounded
     * NUL/control-byte prefix scan directly against the internal array (zero copy).
     */
    public boolean responseLooksBinary() {
        Boolean cached = cachedLooksBinary;
        if (cached != null) return cached;
        boolean binary = computeLooksBinary();
        cachedLooksBinary = binary;
        return binary;
    }

    private boolean computeLooksBinary() {
        if (!hasResponse()) return true;
        String ct = responseHeader("Content-Type");
        if (ct != null && !ct.isBlank()) {
            int semi = ct.indexOf(';');
            String mime = (semi < 0 ? ct : ct.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
            if (mime.startsWith("image/")
                    || mime.startsWith("audio/")
                    || mime.startsWith("video/")
                    || mime.startsWith("font/")
                    || mime.equals("application/octet-stream")
                    || mime.equals("application/pdf")
                    || mime.equals("application/zip")
                    || mime.equals("application/gzip")
                    || mime.equals("application/x-gzip")
                    || mime.equals("application/x-tar")
                    || mime.equals("application/x-7z-compressed")
                    || mime.equals("application/wasm")
                    || mime.equals("application/protobuf")
                    || mime.equals("application/x-protobuf")) {
                return true;
            }
        }
        int bodyLen = responseBodyLength();
        if (bodyLen == 0) return false;
        int limit = Math.min(bodyLen, BINARY_PREFIX_CHECK_BYTES);
        int control = 0;
        for (int i = 0; i < limit; i++) {
            int b = rawResponse[respBodyOffset + i] & 0xFF;
            if (b == 0) return true;
            if ((b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f') || b == 0x7F) {
                control++;
            }
        }
        return limit >= 16 && (control * 10) > limit;
    }

    /**
     * Return at most {@code maxBytes} bytes of the response body decoded as ISO-8859-1 without
     * cloning the full body array. Up to 256 KiB is decoded once and shared across all rules.
     */
    public String responseBodyTextBounded(int maxBytes) {
        int bodyLen = responseBodyLength();
        if (maxBytes > 0 && bodyLen > maxBytes) windowLimited = true;
        if (maxBytes <= 0 || bodyLen == 0) return "";
        if (maxBytes <= CACHED_BODY_TEXT_LIMIT) {
            String cached = cachedRespBody256k;
            if (cached == null) {
                int len = Math.min(bodyLen, CACHED_BODY_TEXT_LIMIT);
                cached = new String(rawResponse, respBodyOffset, len, StandardCharsets.ISO_8859_1);
                cachedRespBody256k = cached;
            }
            return maxBytes >= cached.length() ? cached : cached.substring(0, maxBytes);
        }
        int len = Math.min(bodyLen, maxBytes);
        return new String(rawResponse, respBodyOffset, len, StandardCharsets.ISO_8859_1);
    }

    /**
     * Return at most {@code maxBytes} bytes of the request body decoded as ISO-8859-1 without
     * cloning the full body array. Up to 256 KiB is decoded once and shared across all rules.
     */
    public String requestBodyTextBounded(int maxBytes) {
        int bodyLen = requestBodyLength();
        if (maxBytes > 0 && bodyLen > maxBytes) windowLimited = true;
        if (maxBytes <= 0 || bodyLen == 0) return "";
        if (maxBytes <= CACHED_BODY_TEXT_LIMIT) {
            String cached = cachedReqBody256k;
            if (cached == null) {
                int len = Math.min(bodyLen, CACHED_BODY_TEXT_LIMIT);
                cached = new String(rawRequest, reqBodyOffset, len, StandardCharsets.ISO_8859_1);
                cachedReqBody256k = cached;
            }
            return maxBytes >= cached.length() ? cached : cached.substring(0, maxBytes);
        }
        int len = Math.min(bodyLen, maxBytes);
        return new String(rawRequest, reqBodyOffset, len, StandardCharsets.ISO_8859_1);
    }

    public String requestHeaderText() {
        return new String(rawRequest, 0, reqBodyOffset, StandardCharsets.ISO_8859_1);
    }

    public String responseHeaderText() {
        return new String(rawResponse, 0, respBodyOffset, StandardCharsets.ISO_8859_1);
    }

    public String requestBodyText() {
        return new String(rawRequest, reqBodyOffset, rawRequest.length - reqBodyOffset, StandardCharsets.ISO_8859_1);
    }

    public String responseBodyText() {
        return new String(rawResponse, respBodyOffset, rawResponse.length - respBodyOffset, StandardCharsets.ISO_8859_1);
    }

    /** Deeply unmodifiable map of lowercased request header names to ordered values. */
    public Map<String, List<String>> requestHeaders() { return requestHeaders; }

    /** Deeply unmodifiable map of lowercased response header names to ordered values. */
    public Map<String, List<String>> responseHeaders() { return responseHeaders; }

    /** Unmodifiable list of values for {@code name} (case-insensitive), or empty list if absent. */
    public List<String> requestHeaders(String name) {
        if (name == null) return List.of();
        List<String> v = requestHeaders.get(name.toLowerCase(Locale.ROOT));
        return v == null ? List.of() : v;
    }

    /** Unmodifiable list of values for {@code name} (case-insensitive), or empty list if absent. */
    public List<String> responseHeaders(String name) {
        if (name == null) return List.of();
        List<String> v = responseHeaders.get(name.toLowerCase(Locale.ROOT));
        return v == null ? List.of() : v;
    }

    /** First value of request header {@code name} (case-insensitive), or {@code null} if absent. */
    public String requestHeader(String name) {
        List<String> v = requestHeaders(name);
        return v.isEmpty() ? null : v.get(0);
    }

    /** First value of response header {@code name} (case-insensitive), or {@code null} if absent. */
    public String responseHeader(String name) {
        List<String> v = responseHeaders(name);
        return v.isEmpty() ? null : v.get(0);
    }

    public boolean hasRequestHeader(String name) { return requestHeader(name) != null; }
    public boolean hasResponseHeader(String name) { return responseHeader(name) != null; }

    private static int findBodyOffset(byte[] raw) {
        for (int k = 0; k < raw.length; k++) {
            if (raw[k] != '\n') continue;
            if (k + 1 < raw.length && raw[k + 1] == '\n') return k + 2;
            if (k + 2 < raw.length && raw[k + 1] == '\r' && raw[k + 2] == '\n') return k + 3;
        }
        return raw.length;
    }

    private record ParsedHead(String startLine, Map<String, List<String>> headers) {}

    private static ParsedHead parseHead(byte[] raw, int headEnd) {
        if (raw.length == 0 || headEnd <= 0) {
            return new ParsedHead("", Map.of());
        }
        String text = new String(raw, 0, headEnd, StandardCharsets.ISO_8859_1);
        List<String> lines = splitLines(text);
        String start = lines.isEmpty() ? "" : lines.get(0);
        Map<String, List<String>> grouped = new LinkedHashMap<>();
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isEmpty()) break;
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String key = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String val = line.substring(colon + 1).trim();
            grouped.computeIfAbsent(key, ignored -> new ArrayList<>()).add(val);
        }
        if (grouped.isEmpty()) {
            return new ParsedHead(start, Map.of());
        }
        Map<String, List<String>> frozen = new LinkedHashMap<>(grouped.size());
        for (Map.Entry<String, List<String>> entry : grouped.entrySet()) {
            frozen.put(entry.getKey(), List.copyOf(entry.getValue()));
        }
        return new ParsedHead(start, Collections.unmodifiableMap(frozen));
    }

    private static List<String> splitLines(String s) {
        List<String> out = new ArrayList<>();
        int start = 0;
        int len = s.length();
        for (int i = 0; i < len; i++) {
            if (s.charAt(i) == '\n') {
                int end = (i > start && s.charAt(i - 1) == '\r') ? i - 1 : i;
                out.add(s.substring(start, end));
                start = i + 1;
            }
        }
        if (start < len) {
            int end = (s.charAt(len - 1) == '\r') ? len - 1 : len;
            out.add(s.substring(start, end));
        }
        return out;
    }

    private static String parseMethod(String startLine) {
        if (startLine == null || startLine.isEmpty()) return "";
        int sp = startLine.indexOf(' ');
        return sp <= 0 ? "" : startLine.substring(0, sp);
    }

    private static String parseRequestTarget(String startLine) {
        if (startLine == null || startLine.isEmpty()) return "/";
        int first = startLine.indexOf(' ');
        if (first < 0 || first + 1 >= startLine.length()) return "/";
        int second = startLine.indexOf(' ', first + 1);
        String rawTarget = (second < 0 ? startLine.substring(first + 1) : startLine.substring(first + 1, second)).trim();
        if (rawTarget.isEmpty()) return "/";
        // Handle absolute-form proxy requests (e.g. GET http://host:port/path HTTP/1.1),
        // without misinterpreting an unencoded URL in a query parameter (e.g. /go?next=https://...).
        int queryIdx = rawTarget.indexOf('?');
        int schemeIdx = rawTarget.indexOf("://");
        if (!rawTarget.startsWith("/") && schemeIdx > 0 && (queryIdx < 0 || schemeIdx < queryIdx)) {
            int slash = rawTarget.indexOf('/', schemeIdx + 3);
            return slash < 0 ? "/" : rawTarget.substring(slash);
        }
        return rawTarget;
    }

    private static int parseStatusCode(String responseStartLine) {
        if (responseStartLine == null || !responseStartLine.regionMatches(true, 0, "HTTP/", 0, 5)) {
            return -1;
        }
        int sp = responseStartLine.indexOf(' ');
        if (sp < 0 || sp + 1 >= responseStartLine.length()) return -1;
        int i = sp + 1;
        while (i < responseStartLine.length() && responseStartLine.charAt(i) == ' ') i++;
        int end = i;
        while (end < responseStartLine.length() && Character.isDigit(responseStartLine.charAt(end))) end++;
        if (end == i) return -1;
        try {
            return Integer.parseInt(responseStartLine.substring(i, end));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String buildUrl(boolean secure, String host, int port, String path, String query) {
        if (host == null || host.isEmpty()) return path;
        String scheme = secure ? "https" : "http";
        boolean defaultPort = port <= 0 || (secure && port == 443) || (!secure && port == 80);
        StringBuilder sb = new StringBuilder();
        sb.append(scheme).append("://").append(host);
        if (!defaultPort) sb.append(':').append(port);
        sb.append(path);
        if (query != null && !query.isEmpty()) sb.append('?').append(query);
        return sb.toString();
    }
}
