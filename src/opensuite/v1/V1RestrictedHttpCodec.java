package opensuite.v1;

import opensuite.core.HttpService;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Defensive HTTP/1.1 wire contract parser and validator for the restricted V1 profile (RV-13).
 *
 * <p>Reconciles the restricted laboratory HTTP grammar ({@code lab/Policy.java}):
 * enforces strict ASCII printable header bytes, rejects bare CR/LF, rejects {@code CONNECT}/
 * {@code TRACE}/unsupported methods, rejects {@code Content-Length}/{@code Transfer-Encoding}/
 * {@code Upgrade} request smuggling, rejects {@code 3xx} redirects and {@code 101} upgrades,
 * and validates actual wire bytes rather than trusting caller-provided metadata alone.
 */
public final class V1RestrictedHttpCodec {

    public record CanonicalRequest(String method, String path, String authority, String origin) {
        public String canonicalWire() {
            return method + " " + path + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n";
        }
    }

    public record ConnectRequest(String authority, String host, int port, String origin) {
        public String canonicalConnectWire() {
            return "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n";
        }
    }

    public record ParsedResponse(int statusCode, String reasonPhrase, String mimeType, int bodyLength, byte[] rawWire) {
        public ParsedResponse {
            rawWire = rawWire == null ? new byte[0] : rawWire.clone();
        }

        @Override
        public byte[] rawWire() {
            return rawWire.clone();
        }
    }

    /**
     * Holds a validated HTTP/1.1 response together with the {@link V1ResourceAccountant.Lease}
     * backing its {@code rawWire} buffer until transmission and publication complete (RV-18).
     */
    public static final class LeasedResponse implements AutoCloseable {
        private final ParsedResponse parsed;
        private final V1ResourceAccountant.Lease bufferLease;

        LeasedResponse(ParsedResponse parsed, V1ResourceAccountant.Lease bufferLease) {
            this.parsed = Objects.requireNonNull(parsed, "parsed");
            this.bufferLease = Objects.requireNonNull(bufferLease, "bufferLease");
        }

        public ParsedResponse parsed() { return parsed; }

        @Override
        public void close() {
            bufferLease.close();
        }
    }

    public static final class HttpRejectException extends IOException {
        private final int statusCode;

        public HttpRejectException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }

        public int statusCode() { return statusCode; }
    }

    private V1RestrictedHttpCodec() {}

    /** Reads an ASCII CRLF-terminated HTTP head bounded strictly by {@code maxHeaderBytes}, reserving buffer first. */
    public static String readHead(
            InputStream input,
            int maxHeaderBytes,
            int errorCode,
            V1ResourceAccountant accountant) throws IOException {
        Objects.requireNonNull(accountant, "accountant");
        try (V1ResourceAccountant.Lease headLease = accountant.tryReserveBuffer(maxHeaderBytes)) {
            if (headLease == null) {
                throw new HttpRejectException(503, "Aggregate buffer budget exhausted before reading HTTP head");
            }
            return readHead(input, maxHeaderBytes, errorCode);
        }
    }

    /** Reads an ASCII CRLF-terminated HTTP head bounded strictly by {@code maxHeaderBytes}. */
    public static String readHead(InputStream input, int maxHeaderBytes, int errorCode) throws IOException {
        Objects.requireNonNull(input, "input");
        byte[] b = new byte[maxHeaderBytes];
        for (int i = 0; i < b.length; i++) {
            int c = input.read();
            if (c < 0 || c > 126 || (c < 32 && c != 13 && c != 10)
                    || (c == 10 && (i == 0 || b[i - 1] != 13))
                    || (i > 0 && b[i - 1] == 13 && c != 10)) {
                throw new HttpRejectException(errorCode, "Malformed or truncated HTTP header bytes");
            }
            b[i] = (byte) c;
            if (i >= 3 && c == 10 && b[i - 2] == 10) {
                return new String(b, 0, i + 1, StandardCharsets.US_ASCII);
            }
        }
        throw new HttpRejectException(errorCode == 400 ? 431 : errorCode, "HTTP header exceeded size budget");
    }

    /** Parses and validates an incoming proxy HTTP/1.1 request head against {@link V1TransportConfig}. */
    public static CanonicalRequest parseProxyRequestHead(String head, V1TransportConfig config) throws HttpRejectException {
        Objects.requireNonNull(head, "head");
        Objects.requireNonNull(config, "config");
        if (config.allowedOrigins().size() != 1) {
            throw new HttpRejectException(403, "Restricted HTTP/1.1 codec requires exactly one approved origin");
        }
        String approvedOrigin = config.allowedOrigins().iterator().next();
        HttpService approvedSvc = HttpService.parse(approvedOrigin);
        String approvedAuthority = approvedSvc.host() + ":" + approvedSvc.port();

        String[] lines = head.split("\r\n");
        if (lines.length == 0) throw new HttpRejectException(400, "Empty HTTP request");
        String[] start = lines[0].split(" ", -1);
        if (start.length != 3 || !"HTTP/1.1".equals(start[2])) {
            throw new HttpRejectException(400, "Only HTTP/1.1 requests are permitted");
        }
        String method = start[0];
        if (!config.isMethodAllowed(method)) {
            throw new HttpRejectException(405, "Method not permitted: " + method);
        }
        String targetToken = start[1];
        String path;
        if (targetToken.startsWith(approvedOrigin + "/")) {
            path = targetToken.substring(approvedOrigin.length());
        } else if (targetToken.startsWith("/")) {
            path = targetToken;
        } else {
            throw new HttpRejectException(403, "Target origin not permitted: " + targetToken);
        }

        boolean hostSeen = false;
        boolean closeSeen = false;
        for (int i = 1; i < lines.length; i++) {
            String h = lines[i];
            if (h.equalsIgnoreCase("Host: " + approvedAuthority) && !hostSeen) {
                hostSeen = true;
            } else if (h.equalsIgnoreCase("Connection: close") && !closeSeen) {
                closeSeen = true;
            } else if (h.regionMatches(true, 0, "Content-Length:", 0, 15)
                    || h.regionMatches(true, 0, "Transfer-Encoding:", 0, 18)) {
                throw new HttpRejectException(413, "Request bodies and transfer codings are prohibited");
            } else if (h.regionMatches(true, 0, "Host:", 0, 5)) {
                throw new HttpRejectException(403, "Mismatched or duplicate Host header");
            } else {
                throw new HttpRejectException(400, "Unsupported or malformed request header: " + h);
            }
        }
        if (!hostSeen) {
            throw new HttpRejectException(403, "Missing required Host header");
        }
        if (!config.isPathAllowed(path)) {
            throw new HttpRejectException(403, "Path not permitted: " + path);
        }
        return new CanonicalRequest(method, path, approvedAuthority, approvedOrigin);
    }

    /**
     * Parses and validates a controlled HTTPS {@code CONNECT <authority> HTTP/1.1} tunnel
     * establishment head strictly when {@code config.isTlsInterceptionEnabled()} is enabled.
     * Rejects non-approved origins, arbitrary hosts/ports, HTTP/2, request bodies, and
     * disallowed tunnel headers.
     */
    public static ConnectRequest parseConnectTunnelHead(String head, V1TransportConfig config) throws HttpRejectException {
        Objects.requireNonNull(head, "head");
        Objects.requireNonNull(config, "config");
        if (!config.isTlsInterceptionEnabled()) {
            throw new HttpRejectException(405, "CONNECT tunneling is disabled in this V1 profile");
        }
        if (config.allowedOrigins().size() != 1) {
            throw new HttpRejectException(403, "Controlled TLS interception requires exactly one approved origin");
        }
        String approvedOrigin = config.allowedOrigins().iterator().next();
        if (!approvedOrigin.startsWith("https://")) {
            throw new HttpRejectException(403, "Controlled TLS interception requires an https:// approved origin");
        }
        HttpService approvedSvc = HttpService.parse(approvedOrigin);
        String approvedAuthority = approvedSvc.host() + ":" + approvedSvc.port();

        String[] lines = head.split("\r\n");
        if (lines.length == 0) {
            throw new HttpRejectException(400, "Empty CONNECT request");
        }
        String[] start = lines[0].split(" ", -1);
        if (start.length != 3 || !"HTTP/1.1".equals(start[2])) {
            throw new HttpRejectException(400, "Only HTTP/1.1 CONNECT requests are permitted");
        }
        if (!"CONNECT".equals(start[0])) {
            throw new HttpRejectException(405, "TLS interception listener requires CONNECT before HTTPS exchange");
        }
        if (!approvedAuthority.equalsIgnoreCase(start[1])) {
            throw new HttpRejectException(403, "CONNECT destination not permitted: " + start[1]);
        }

        boolean hostSeen = false;
        boolean closeSeen = false;
        boolean proxyConnSeen = false;
        for (int i = 1; i < lines.length; i++) {
            String h = lines[i];
            if (h.equalsIgnoreCase("Host: " + approvedAuthority) && !hostSeen) {
                hostSeen = true;
            } else if (h.equalsIgnoreCase("Connection: close") && !closeSeen) {
                closeSeen = true;
            } else if (h.equalsIgnoreCase("Proxy-Connection: close") && !proxyConnSeen) {
                proxyConnSeen = true;
            } else if (h.regionMatches(true, 0, "Content-Length:", 0, 15)
                    || h.regionMatches(true, 0, "Transfer-Encoding:", 0, 18)) {
                throw new HttpRejectException(413, "CONNECT bodies and transfer codings are prohibited");
            } else if (h.regionMatches(true, 0, "Host:", 0, 5)) {
                throw new HttpRejectException(403, "Mismatched or duplicate Host header on CONNECT");
            } else {
                throw new HttpRejectException(400, "Unsupported or malformed CONNECT header: " + h);
            }
        }
        if (!hostSeen) {
            throw new HttpRejectException(403, "Missing required Host header on CONNECT");
        }
        return new ConnectRequest(approvedAuthority, approvedSvc.host(), approvedSvc.port(), approvedOrigin);
    }

    /**
     * Validates raw Repeater wire bytes directly against {@link V1TransportConfig} AND
     * caller-supplied metadata so caller metadata can never smuggle a different wire request.
     */
    public static CanonicalRequest validateRepeaterRequestBytes(
            byte[] rawRequest,
            HttpService claimedTarget,
            String claimedMethod,
            String claimedPath,
            V1TransportConfig config) throws HttpRejectException {
        if (rawRequest == null || rawRequest.length == 0) {
            throw new HttpRejectException(400, "Empty Repeater request bytes");
        }
        if (rawRequest.length > config.maxRequestHeaderBytes()) {
            throw new HttpRejectException(431, "Repeater request exceeds header budget");
        }
        String wire = new String(rawRequest, StandardCharsets.US_ASCII);
        int headEnd = wire.indexOf("\r\n\r\n");
        if (headEnd < 0 || headEnd + 4 != wire.length()) {
            throw new HttpRejectException(400, "Repeater request must be a header-only CRLF-terminated HTTP/1.1 message");
        }
        // Validate ASCII printable bytes using readHead semantics
        for (int i = 0; i < rawRequest.length; i++) {
            int c = rawRequest[i] & 0xFF;
            if (c > 126 || (c < 32 && c != 13 && c != 10)
                    || (c == 10 && (i == 0 || rawRequest[i - 1] != 13))
                    || (i > 0 && rawRequest[i - 1] == 13 && c != 10)) {
                throw new HttpRejectException(400, "Malformed ASCII control byte in Repeater wire request");
            }
        }
        CanonicalRequest parsed = parseProxyRequestHead(wire, config);
        if (claimedTarget == null || !V1TransportConfig.canonicalOrigin(claimedTarget).equals(parsed.origin())) {
            throw new HttpRejectException(403, "Repeater target metadata mismatches wire Host/origin");
        }
        if (claimedMethod == null || !parsed.method().equals(claimedMethod.strip().toUpperCase(Locale.ROOT))) {
            throw new HttpRejectException(400, "Repeater method metadata mismatches wire method");
        }
        String normClaimedPath = (claimedPath == null || claimedPath.isEmpty()) ? "/" : claimedPath;
        if (!parsed.path().equals(normClaimedPath)) {
            throw new HttpRejectException(400, "Repeater path metadata mismatches wire path");
        }
        return parsed;
    }

    /**
     * Reads and strictly validates a response from {@code stream}, reserving response buffer
     * capacity from {@code accountant} before allocating body storage and immediately releasing
     * the lease once the snapshot {@link ParsedResponse} is returned.
     */
    public static ParsedResponse parseResponse(
            InputStream stream,
            CanonicalRequest request,
            V1TransportConfig config,
            V1ResourceAccountant accountant) throws IOException {
        try (LeasedResponse leased = parseResponseLeased(stream, request, config, accountant)) {
            return leased.parsed();
        }
    }

    /**
     * Reads and strictly validates a response from {@code stream}, retaining the response wire-buffer
     * {@link V1ResourceAccountant.Lease} inside the returned {@link LeasedResponse} so callers keep
     * buffer ownership through evidence publication and client socket flush (RV-18).
     */
    public static LeasedResponse parseResponseLeased(
            InputStream stream,
            CanonicalRequest request,
            V1TransportConfig config,
            V1ResourceAccountant accountant) throws IOException {
        Objects.requireNonNull(stream, "stream");
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(accountant, "accountant");

        byte[] headBytes;
        String[] lines;
        try (V1ResourceAccountant.Lease headLease = accountant.tryReserveBuffer(config.maxResponseHeaderBytes())) {
            if (headLease == null) {
                throw new HttpRejectException(503, "Aggregate buffer budget exhausted before reading HTTP response head");
            }
            String head = readHead(stream, config.maxResponseHeaderBytes(), 502);
            lines = head.split("\r\n");
            if (lines.length != 4
                    || !"HTTP/1.1 200 OK".equals(lines[0])
                    || !"Content-Type: text/plain".equals(lines[1])
                    || !lines[2].matches("Content-Length: (0|[1-9][0-9]{0,4})")
                    || !"Connection: close".equals(lines[3])) {
                throw new HttpRejectException(502, "Response violated strict synthetic HTTP/1.1 contract");
            }
            headBytes = head.getBytes(StandardCharsets.US_ASCII);
        }
        String[] statusParts = lines[0].split(" ", 3);
        int statusCode = Integer.parseInt(statusParts[1]);
        String reasonPhrase = statusParts[2];
        String mimeType = lines[1].substring("Content-Type:".length()).strip();
        int declaredLen = Integer.parseInt(lines[2].substring(16));
        if (declaredLen > config.maxResponseBodyBytes()) {
            throw new HttpRejectException(502, "Response Content-Length exceeds V1 body budget: " + declaredLen);
        }
        int expectedBodyLen = "HEAD".equals(request.method()) ? 0 : declaredLen;
        V1ResourceAccountant.Lease bufLease = accountant.tryReserveBuffer(headBytes.length + expectedBodyLen);
        if (bufLease == null) {
            throw new HttpRejectException(503, "Aggregate buffer budget exhausted reading response");
        }
        try {
            byte[] wire = new byte[headBytes.length + expectedBodyLen];
            System.arraycopy(headBytes, 0, wire, 0, headBytes.length);
            try {
                new DataInputStream(stream).readFully(wire, headBytes.length, expectedBodyLen);
            } catch (EOFException eof) {
                throw new HttpRejectException(502, "Truncated response body (premature EOF)");
            }
            if (stream.read() != -1) {
                throw new HttpRejectException(502, "Unexpected trailing bytes after Content-Length");
            }
            for (int i = headBytes.length; i < wire.length; i++) {
                int c = wire[i] & 0xFF;
                if (c != 10 && (c < 32 || c > 126)) {
                    throw new HttpRejectException(502, "Invalid non-ASCII byte in synthetic response body");
                }
            }
            return new LeasedResponse(
                    new ParsedResponse(statusCode, reasonPhrase, mimeType, expectedBodyLen, wire),
                    bufLease);
        } catch (Throwable t) {
            bufLease.close();
            throw t;
        }
    }
}
