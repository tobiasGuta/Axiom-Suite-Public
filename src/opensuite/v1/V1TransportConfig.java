package opensuite.v1;

import opensuite.core.HttpService;
import opensuite.proxy.ProxyListener;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable, validated operational configuration and resource budget snapshot for V1 transport adapters.
 *
 * <p>Enforces bounded loopback listener settings, explicit destination origin allowlists
 * (defaulting empty so outbound requests fail closed), strict method allowlists, disabled
 * redirects/retries/HTTP2 in the initial synthetic profile, and positive resource ceilings.
 */
public final class V1TransportConfig {

    public static final int DEFAULT_MAX_WORKERS = 2;
    public static final int DEFAULT_MAX_QUEUE_DEPTH = 2;
    public static final int DEFAULT_MAX_ACTIVE_INBOUND = 4;
    public static final int DEFAULT_MAX_ACTIVE_OUTBOUND = 2;
    public static final int DEFAULT_MAX_REQUEST_HEADER_BYTES = 4096;
    public static final int DEFAULT_MAX_REQUEST_BODY_BYTES = 8192;
    public static final int DEFAULT_MAX_RESPONSE_HEADER_BYTES = 65536;
    public static final int DEFAULT_MAX_RESPONSE_BODY_BYTES = 262144;
    public static final int DEFAULT_MAX_AGGREGATE_BUFFER_BYTES = 524288;
    public static final int DEFAULT_MAX_HISTORY_RECORDS = 64;
    public static final int DEFAULT_MAX_HISTORY_BYTES = 524288;
    public static final int DEFAULT_CONNECT_TIMEOUT_MS = 5000;
    public static final int DEFAULT_READ_TIMEOUT_MS = 10000;
    public static final int DEFAULT_SHUTDOWN_DEADLINE_MS = 5000;

    public static final int HARD_MAX_WORKERS = 4;
    public static final int HARD_MAX_QUEUE_DEPTH = 8;
    public static final int HARD_MAX_ACTIVE_INBOUND = 8;
    public static final int HARD_MAX_ACTIVE_OUTBOUND = 4;

    private final ProxyListener listenerSnapshot;
    private final String listenerFingerprint;
    private final Set<String> allowedMethods;
    private final Set<String> allowedOrigins;
    private final Set<String> allowedPaths;
    private final boolean allowRedirects;
    private final boolean allowRetries;
    private final boolean allowHttp2;
    private final int maxWorkers;
    private final int maxQueueDepth;
    private final int maxActiveInbound;
    private final int maxActiveOutbound;
    private final int maxRequestHeaderBytes;
    private final int maxRequestBodyBytes;
    private final int maxResponseHeaderBytes;
    private final int maxResponseBodyBytes;
    private final int maxAggregateBufferBytes;
    private final int maxHistoryRecords;
    private final int maxHistoryBytes;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final int shutdownDeadlineMs;
    private final boolean tlsInterceptionEnabled;
    private final int tlsHandshakeTimeoutMs;
    private final String expectedFixtureCaSha256;
    private final String configFingerprint;

    private V1TransportConfig(Builder b) {
        V1ListenerPolicy.validateForV1(b.listener);
        this.listenerSnapshot = b.listener.copy();
        this.listenerSnapshot.running = false;
        this.listenerFingerprint = V1ListenerPolicy.fingerprint(this.listenerSnapshot);

        if (b.allowedMethods == null || b.allowedMethods.isEmpty()) {
            throw new SecurityException("allowedMethods must not be empty.");
        }
        Set<String> methods = new LinkedHashSet<>();
        for (String m : b.allowedMethods) {
            if (m == null || m.isBlank()) {
                throw new SecurityException("Blank HTTP method in allowedMethods.");
            }
            String up = m.strip().toUpperCase(Locale.ROOT);
            if ("CONNECT".equals(up) || "TRACE".equals(up)) {
                throw new SecurityException("Prohibited HTTP method in initial V1 profile: " + up);
            }
            methods.add(up);
        }
        this.allowedMethods = Collections.unmodifiableSet(methods);

        Set<String> origins = new LinkedHashSet<>();
        if (b.allowedOrigins != null) {
            for (String origin : b.allowedOrigins) {
                if (origin == null || origin.isBlank()) {
                    throw new SecurityException("Blank origin in allowedOrigins.");
                }
                HttpService parsed = HttpService.parse(origin.strip());
                if (parsed == null || parsed.host() == null || parsed.host().isBlank()) {
                    throw new SecurityException("Invalid origin in allowedOrigins: " + origin);
                }
                V1ExecutablePolicy.validateDiagnosticTarget(parsed.host());
                origins.add(canonicalOrigin(parsed));
            }
        }
        this.allowedOrigins = Collections.unmodifiableSet(origins);

        Set<String> paths = new LinkedHashSet<>();
        if (b.allowedPaths != null) {
            for (String p : b.allowedPaths) {
                if (p == null || !p.startsWith("/")) {
                    throw new SecurityException("Invalid path in allowedPaths: " + p);
                }
                paths.add(p);
            }
        }
        this.allowedPaths = Collections.unmodifiableSet(paths);

        if (b.allowRedirects) {
            throw new SecurityException("Automatic redirect following is prohibited in initial V1 qualification profile.");
        }
        if (b.allowRetries) {
            throw new SecurityException("Automatic request retries are prohibited in initial V1 qualification profile.");
        }
        this.allowRedirects = false;
        this.allowRetries = false;
        this.allowHttp2 = b.allowHttp2;

        this.maxWorkers = requireRange("maxWorkers", b.maxWorkers, 1, HARD_MAX_WORKERS);
        this.maxQueueDepth = requireRange("maxQueueDepth", b.maxQueueDepth, 1, HARD_MAX_QUEUE_DEPTH);
        this.maxActiveInbound = requireRange("maxActiveInbound", b.maxActiveInbound, 1, HARD_MAX_ACTIVE_INBOUND);
        this.maxActiveOutbound = requireRange("maxActiveOutbound", b.maxActiveOutbound, 1, HARD_MAX_ACTIVE_OUTBOUND);
        this.maxRequestHeaderBytes = requirePositive("maxRequestHeaderBytes", b.maxRequestHeaderBytes);
        this.maxRequestBodyBytes = requireNonNegative("maxRequestBodyBytes", b.maxRequestBodyBytes);
        this.maxResponseHeaderBytes = requirePositive("maxResponseHeaderBytes", b.maxResponseHeaderBytes);
        this.maxResponseBodyBytes = requireNonNegative("maxResponseBodyBytes", b.maxResponseBodyBytes);
        this.maxAggregateBufferBytes = requirePositive("maxAggregateBufferBytes", b.maxAggregateBufferBytes);
        if ((long) maxRequestHeaderBytes + maxRequestBodyBytes > maxAggregateBufferBytes) {
            throw new SecurityException("Request size ceiling exceeds aggregate buffer budget.");
        }
        if ((long) maxResponseHeaderBytes + maxResponseBodyBytes > maxAggregateBufferBytes) {
            throw new SecurityException("Response size ceiling exceeds aggregate buffer budget.");
        }
        this.maxHistoryRecords = requirePositive("maxHistoryRecords", b.maxHistoryRecords);
        this.maxHistoryBytes = requirePositive("maxHistoryBytes", b.maxHistoryBytes);
        this.connectTimeoutMs = requirePositive("connectTimeoutMs", b.connectTimeoutMs);
        this.readTimeoutMs = requirePositive("readTimeoutMs", b.readTimeoutMs);
        this.shutdownDeadlineMs = requirePositive("shutdownDeadlineMs", b.shutdownDeadlineMs);

        boolean hasHttpsOrigin = false;
        for (String o : this.allowedOrigins) {
            if (o.startsWith("https://")) {
                hasHttpsOrigin = true;
                break;
            }
        }
        this.tlsInterceptionEnabled = b.tlsInterceptionEnabled;
        this.tlsHandshakeTimeoutMs = requireNonNegative("tlsHandshakeTimeoutMs", b.tlsHandshakeTimeoutMs);
        this.expectedFixtureCaSha256 = b.expectedFixtureCaSha256 == null ? "" : b.expectedFixtureCaSha256.strip();
        if (this.tlsInterceptionEnabled) {
            if (this.allowedOrigins.size() != 1 || !this.allowedOrigins.iterator().next().startsWith("https://")) {
                throw new SecurityException("Controlled TLS interception requires a single authorized https:// origin.");
            }
        }
        if (hasHttpsOrigin || this.tlsInterceptionEnabled) {
            if (!V1TlsTrustPolicy.isSha256Hex(this.expectedFixtureCaSha256)) {
                throw new SecurityException("Authorized https:// origin requires a 64-char hex expectedFixtureCaSha256 pin.");
            }
            if (this.tlsHandshakeTimeoutMs <= 0 || this.tlsHandshakeTimeoutMs > this.readTimeoutMs) {
                throw new SecurityException("tlsHandshakeTimeoutMs must be in (0, readTimeoutMs] for HTTPS profiles.");
            }
        } else if (!this.expectedFixtureCaSha256.isEmpty() && !V1TlsTrustPolicy.isSha256Hex(this.expectedFixtureCaSha256)) {
            throw new SecurityException("Invalid expectedFixtureCaSha256 digest.");
        }
        this.configFingerprint = computeFingerprint();
    }

    public static V1TransportConfig defaultSyntheticProfile() {
        return new Builder(V1ListenerPolicy.defaultInactiveListener()).build();
    }

    /**
     * Exact restricted synthetic HTTP/1.1 laboratory profile reconciled with the
     * qualified Stage B-1 contract (127.0.0.1:48172 -> http://127.0.0.1:48171, GET/HEAD, 11 paths).
     */
    public static V1TransportConfig restrictedSyntheticLabProfile() {
        ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
        listener.port = 48172;
        listener.http2 = false;
        return new Builder(listener)
                .allowedMethods(Set.of("GET", "HEAD"))
                .allowedOrigins(Set.of("http://127.0.0.1:48171"))
                .allowedPaths(Set.of("/", "/catalog", "/status", "/large", "/redirect",
                        "/short", "/broken", "/oversize", "/hold", "/upgrade", "/trailing"))
                .maxWorkers(2)
                .maxQueueDepth(2)
                .maxActiveInbound(4)
                .maxActiveOutbound(2)
                .maxRequestHeaderBytes(4096)
                .maxRequestBodyBytes(0)
                .maxResponseHeaderBytes(4096)
                .maxResponseBodyBytes(8192)
                .maxAggregateBufferBytes(32768)
                .maxHistoryRecords(12)
                .maxHistoryBytes(24576)
                .connectTimeoutMs(350)
                .readTimeoutMs(2000)
                .shutdownDeadlineMs(2500)
                .build();
    }

    /**
     * Bounded Stage B-2 synthetic HTTPS profile with controlled CONNECT + disposable CA MITM
     * (`127.0.0.1:48172 -> https://127.0.0.1:48171`, `GET`/`HEAD`, 11 paths, pinned fixture CA).
     */
    public static V1TransportConfig restrictedSyntheticHttpsLabProfile(String expectedFixtureCaSha256) {
        return buildHttpsLabProfile(expectedFixtureCaSha256, true);
    }

    /** Bounded Stage B-2 direct outbound HTTPS profile (`CONNECT` tunneling disabled). */
    public static V1TransportConfig restrictedDirectHttpsLabProfile(String expectedFixtureCaSha256) {
        return buildHttpsLabProfile(expectedFixtureCaSha256, false);
    }

    private static V1TransportConfig buildHttpsLabProfile(
            String expectedFixtureCaSha256,
            boolean tlsInterceptionEnabled) {
        ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
        listener.port = 48172;
        listener.http2 = false;
        return new Builder(listener)
                .allowedMethods(Set.of("GET", "HEAD"))
                .allowedOrigins(Set.of("https://127.0.0.1:48171"))
                .allowedPaths(Set.of("/", "/catalog", "/status", "/large", "/redirect",
                        "/short", "/broken", "/oversize", "/hold", "/upgrade", "/trailing"))
                .maxWorkers(2)
                .maxQueueDepth(2)
                .maxActiveInbound(4)
                .maxActiveOutbound(2)
                .maxRequestHeaderBytes(4096)
                .maxRequestBodyBytes(0)
                .maxResponseHeaderBytes(4096)
                .maxResponseBodyBytes(8192)
                .maxAggregateBufferBytes(32768)
                .maxHistoryRecords(12)
                .maxHistoryBytes(24576)
                .connectTimeoutMs(350)
                .readTimeoutMs(2000)
                .tlsHandshakeTimeoutMs(1500)
                .shutdownDeadlineMs(2500)
                .tlsInterceptionEnabled(tlsInterceptionEnabled)
                .expectedFixtureCaSha256(expectedFixtureCaSha256)
                .build();
    }

    public static Builder builder(ProxyListener listener) {
        return new Builder(listener);
    }

    public ProxyListener listenerCopy() {
        return listenerSnapshot.copy();
    }

    public String listenerFingerprint() { return listenerFingerprint; }
    public Set<String> allowedMethods() { return allowedMethods; }
    public Set<String> allowedOrigins() { return allowedOrigins; }
    public Set<String> allowedPaths() { return allowedPaths; }
    public boolean allowRedirects() { return allowRedirects; }
    public boolean allowRetries() { return allowRetries; }
    public boolean allowHttp2() { return allowHttp2; }
    public int maxWorkers() { return maxWorkers; }
    public int maxQueueDepth() { return maxQueueDepth; }
    public int maxActiveInbound() { return maxActiveInbound; }
    public int maxActiveOutbound() { return maxActiveOutbound; }
    public int maxRequestHeaderBytes() { return maxRequestHeaderBytes; }
    public int maxRequestBodyBytes() { return maxRequestBodyBytes; }
    public int maxResponseHeaderBytes() { return maxResponseHeaderBytes; }
    public int maxResponseBodyBytes() { return maxResponseBodyBytes; }
    public int maxAggregateBufferBytes() { return maxAggregateBufferBytes; }
    public int maxHistoryRecords() { return maxHistoryRecords; }
    public int maxHistoryBytes() { return maxHistoryBytes; }
    public int connectTimeoutMs() { return connectTimeoutMs; }
    public int readTimeoutMs() { return readTimeoutMs; }
    public int shutdownDeadlineMs() { return shutdownDeadlineMs; }
    public boolean isTlsInterceptionEnabled() { return tlsInterceptionEnabled; }
    public int tlsHandshakeTimeoutMs() { return tlsHandshakeTimeoutMs; }
    public String expectedFixtureCaSha256() { return expectedFixtureCaSha256; }
    public String configFingerprint() { return configFingerprint; }

    public boolean isMethodAllowed(String method) {
        if (method == null || method.isBlank()) return false;
        return allowedMethods.contains(method.strip().toUpperCase(Locale.ROOT));
    }

    public boolean isOriginAllowed(HttpService target) {
        if (target == null || target.host() == null || target.host().isBlank()) return false;
        return allowedOrigins.contains(canonicalOrigin(target));
    }

    public boolean isPathAllowed(String path) {
        if (path == null || path.isEmpty()) return false;
        return allowedPaths.isEmpty() || allowedPaths.contains(path);
    }

    public static String canonicalOrigin(HttpService svc) {
        Objects.requireNonNull(svc, "svc");
        String scheme = svc.secure() ? "https" : "http";
        String host = svc.host().strip().toLowerCase(Locale.ROOT);
        return scheme + "://" + host + ":" + svc.port();
    }

    private String computeFingerprint() {
        String raw = String.join("|",
                listenerFingerprint,
                String.join(",", allowedMethods),
                String.join(",", allowedOrigins),
                String.join(",", allowedPaths),
                String.valueOf(allowRedirects),
                String.valueOf(allowRetries),
                String.valueOf(allowHttp2),
                String.valueOf(maxWorkers),
                String.valueOf(maxQueueDepth),
                String.valueOf(maxActiveInbound),
                String.valueOf(maxActiveOutbound),
                String.valueOf(maxRequestHeaderBytes),
                String.valueOf(maxRequestBodyBytes),
                String.valueOf(maxResponseHeaderBytes),
                String.valueOf(maxResponseBodyBytes),
                String.valueOf(maxAggregateBufferBytes),
                String.valueOf(maxHistoryRecords),
                String.valueOf(maxHistoryBytes),
                String.valueOf(connectTimeoutMs),
                String.valueOf(readTimeoutMs),
                String.valueOf(shutdownDeadlineMs));
        if (tlsInterceptionEnabled || tlsHandshakeTimeoutMs > 0 || !expectedFixtureCaSha256.isEmpty()) {
            raw = String.join("|",
                    raw,
                    String.valueOf(tlsInterceptionEnabled),
                    String.valueOf(tlsHandshakeTimeoutMs),
                    expectedFixtureCaSha256);
        }
        try {
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to fingerprint V1TransportConfig", e);
        }
    }

    private static int requirePositive(String name, int v) {
        if (v <= 0) throw new SecurityException(name + " must be > 0, got: " + v);
        return v;
    }

    private static int requireNonNegative(String name, int v) {
        if (v < 0) throw new SecurityException(name + " must be >= 0, got: " + v);
        return v;
    }

    private static int requireRange(String name, int v, int min, int max) {
        if (v < min || v > max) {
            throw new SecurityException(name + " must be in [" + min + ", " + max + "], got: " + v);
        }
        return v;
    }

    public static final class Builder {
        private final ProxyListener listener;
        private Set<String> allowedMethods = Set.of("GET", "HEAD");
        private Set<String> allowedOrigins = Set.of();
        private Set<String> allowedPaths = Set.of();
        private boolean allowRedirects = false;
        private boolean allowRetries = false;
        private boolean allowHttp2 = false;
        private int maxWorkers = DEFAULT_MAX_WORKERS;
        private int maxQueueDepth = DEFAULT_MAX_QUEUE_DEPTH;
        private int maxActiveInbound = DEFAULT_MAX_ACTIVE_INBOUND;
        private int maxActiveOutbound = DEFAULT_MAX_ACTIVE_OUTBOUND;
        private int maxRequestHeaderBytes = DEFAULT_MAX_REQUEST_HEADER_BYTES;
        private int maxRequestBodyBytes = DEFAULT_MAX_REQUEST_BODY_BYTES;
        private int maxResponseHeaderBytes = DEFAULT_MAX_RESPONSE_HEADER_BYTES;
        private int maxResponseBodyBytes = DEFAULT_MAX_RESPONSE_BODY_BYTES;
        private int maxAggregateBufferBytes = DEFAULT_MAX_AGGREGATE_BUFFER_BYTES;
        private int maxHistoryRecords = DEFAULT_MAX_HISTORY_RECORDS;
        private int maxHistoryBytes = DEFAULT_MAX_HISTORY_BYTES;
        private int connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS;
        private int readTimeoutMs = DEFAULT_READ_TIMEOUT_MS;
        private int shutdownDeadlineMs = DEFAULT_SHUTDOWN_DEADLINE_MS;
        private boolean tlsInterceptionEnabled = false;
        private int tlsHandshakeTimeoutMs = 0;
        private String expectedFixtureCaSha256 = "";

        public Builder(ProxyListener listener) {
            this.listener = Objects.requireNonNull(listener, "listener").copy();
        }

        public Builder allowedMethods(Set<String> methods) { this.allowedMethods = methods; return this; }
        public Builder allowedOrigins(Set<String> origins) { this.allowedOrigins = origins; return this; }
        public Builder allowedPaths(Set<String> paths) { this.allowedPaths = paths; return this; }
        public Builder allowRedirects(boolean v) { this.allowRedirects = v; return this; }
        public Builder allowRetries(boolean v) { this.allowRetries = v; return this; }
        public Builder allowHttp2(boolean v) { this.allowHttp2 = v; return this; }
        public Builder maxWorkers(int v) { this.maxWorkers = v; return this; }
        public Builder maxQueueDepth(int v) { this.maxQueueDepth = v; return this; }
        public Builder maxActiveInbound(int v) { this.maxActiveInbound = v; return this; }
        public Builder maxActiveOutbound(int v) { this.maxActiveOutbound = v; return this; }
        public Builder maxRequestHeaderBytes(int v) { this.maxRequestHeaderBytes = v; return this; }
        public Builder maxRequestBodyBytes(int v) { this.maxRequestBodyBytes = v; return this; }
        public Builder maxResponseHeaderBytes(int v) { this.maxResponseHeaderBytes = v; return this; }
        public Builder maxResponseBodyBytes(int v) { this.maxResponseBodyBytes = v; return this; }
        public Builder maxAggregateBufferBytes(int v) { this.maxAggregateBufferBytes = v; return this; }
        public Builder maxHistoryRecords(int v) { this.maxHistoryRecords = v; return this; }
        public Builder maxHistoryBytes(int v) { this.maxHistoryBytes = v; return this; }
        public Builder connectTimeoutMs(int v) { this.connectTimeoutMs = v; return this; }
        public Builder readTimeoutMs(int v) { this.readTimeoutMs = v; return this; }
        public Builder shutdownDeadlineMs(int v) { this.shutdownDeadlineMs = v; return this; }
        public Builder tlsInterceptionEnabled(boolean v) { this.tlsInterceptionEnabled = v; return this; }
        public Builder tlsHandshakeTimeoutMs(int v) { this.tlsHandshakeTimeoutMs = v; return this; }
        public Builder expectedFixtureCaSha256(String sha256) { this.expectedFixtureCaSha256 = sha256; return this; }

        public V1TransportConfig build() {
            return new V1TransportConfig(this);
        }
    }
}
