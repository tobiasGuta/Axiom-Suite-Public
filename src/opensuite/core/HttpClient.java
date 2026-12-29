package opensuite.core;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Sends a request exactly as given and reads the response.
 *
 * Deliberately byte-exact: no header reordering, no silent Content-Length
 * correction, no normalisation. Callers that want those must ask.
 */
public class HttpClient {

    /** What new options start with; the suite sets these from Settings > Network > Connections > Timeouts. */
    public static volatile int defaultConnectTimeoutMs = 15000;
    public static volatile int defaultReadTimeoutMs = 30000;

    /** Apply the timeouts setting, given in seconds; zero or less means wait without limit. */
    public static void setDefaultTimeouts(int connectSeconds, int readSeconds) {
        defaultConnectTimeoutMs = connectSeconds <= 0 ? Integer.MAX_VALUE : (int) Math.min(Integer.MAX_VALUE, connectSeconds * 1000L);
        defaultReadTimeoutMs = readSeconds <= 0 ? Integer.MAX_VALUE : (int) Math.min(Integer.MAX_VALUE, readSeconds * 1000L);
    }

    /** Settings > Network > HTTP > HTTP/1: whether connections are kept and reused unless a tool says otherwise. */
    public static volatile boolean defaultKeepAlive = false;

    /** Policy for the resolved next hop, before opening or reusing a raw socket. */
    @FunctionalInterface
    public interface ConnectGuard {
        void check(InetSocketAddress peer) throws IOException;
    }

    public static class Options {
        public ConnectGuard connectGuard;
        public int connectTimeoutMs = defaultConnectTimeoutMs;
        public int readTimeoutMs = defaultReadTimeoutMs;
        public boolean updateContentLength = false;
        public boolean unpackGzip = true;
        public boolean followRedirects = false;
        public int maxRedirects = 5;
        /** Reuse an idle HTTP/1 connection to the same server when one is open. */
        public boolean keepAlive = defaultKeepAlive;
        /** Whether a redirect from the first service to the second is followed; null follows all. */
        public java.util.function.BiPredicate<HttpService, HttpService> redirectFilter;
        /** Optional path-aware scope check on the resolved redirect target; checked alongside {@link #redirectFilter}. */
        public java.util.function.BiPredicate<HttpService, String> redirectPathFilter;
        /** Carry cookies a redirect sets into the request that follows it. */
        public boolean cookiesInRedirects = false;
        /** Answer a 401 with the host's credentials from Settings > Network > Connections > Platform authentication. */
        public boolean platformAuth = true;
        /** Keep the chosen protocol when a redirect leads to another host; otherwise HTTP/1 is used there. */
        public boolean modeAcrossHosts = true;
        /** One HTTP/2 client shared between sends, so its connections are reused. */
        public boolean h2Reuse = true;
        /** Leave the Connection header out of an HTTP/2 request. */
        public boolean h2StripConnection = true;
        /** How long a streaming response is read for, in milliseconds; 0 reads until it ends, -1 uses the read timeout. */
        public int streamTimeoutMs = -1;
        /** Optional session-handling hook; null disables session handling for this send. */
        public SessionHook session;
        /** Which tool is sending, so session rules scoped to a tool can match. */
        public String sessionTool = "";
        /** Protocol to use. HTTP/1.x is the raw byte-exact default. */
        public HttpMode mode = HttpMode.HTTP_1;
        /** Optional upstream override;
         *  fails closed if the override cannot be reached (no silent direct fallback). */
        public UpstreamProxy upstream;
        /** How an HTTP/1 request is written to the connection; null writes it all at once. */
        public RequestWriter writer;
        /** Awaited once before the send begins, in any protocol; null does not wait. */
        public StartGate gate;
        /** Lets the caller end this send from another thread; null for a send that cannot be cancelled. */
        public Cancel cancel;

        /** An independent copy, so one template can serve many sends. */
        public Options copy() {
            Options o = new Options();
            HttpClient.copy(this, o);
            return o;
        }
    }

    /** Ends one send: closing the socket or registered closeable channel unblocks any waiting read. */
    public static final class Cancel {
        private volatile boolean cancelled;
        private volatile Socket socket;
        private final List<AutoCloseable> closeables = new ArrayList<>();

        public boolean cancelled() { return cancelled; }

        public void cancel() {
            List<AutoCloseable> toClose;
            synchronized (this) {
                cancelled = true;
                toClose = new ArrayList<>(closeables);
                closeables.clear();
            }
            Socket s = socket;
            if (s != null) try { s.close(); } catch (IOException ignored) {}
            for (AutoCloseable c : toClose) {
                try { c.close(); } catch (Exception ignored) {}
            }
        }

        public void registerCloseable(AutoCloseable resource) {
            if (resource == null) return;
            boolean closeNow;
            synchronized (this) {
                closeNow = cancelled;
                if (!closeNow) closeables.add(resource);
            }
            if (closeNow) {
                try { resource.close(); } catch (Exception ignored) {}
            }
        }

        public synchronized void unregisterCloseable(AutoCloseable resource) {
            if (resource != null) closeables.remove(resource);
        }

        void use(Socket s) {
            socket = s;
            if (cancelled) try { s.close(); } catch (IOException ignored) {}
        }
    }

    public static class Result {
        public HttpMessage response;
        public String remoteIp = "";
        public long millis;
        /** When the request was written, in epoch milliseconds; 0 when it never was. */
        public long sentAt;
        /** Milliseconds from the request being written to the first byte of the response; -1 when not measured. */
        public long firstByteMillis = -1;
        /** JDK dispatch to response headers for the last hop, including connection setup. */
        public long headersMillis = -1;
        /** Protocol of the response, independent of the requested HTTP mode. */
        public String responseProtocol;
        public String error = "";
        /** Something the user should be told about how the request was sent; empty when there is nothing. */
        public String note = "";
        public int redirectsFollowed;
        /** A 100 Continue the server sent before the response, when it is kept rather than removed. */
        public byte[] interim;
        public HttpService finalService;
        public HttpMessage finalRequest;
        /** Explicit HTTP framing/completeness disposition recorded for this exchange. */
        public ResourceBudgets.FramingDisposition framingDisposition = ResourceBudgets.FramingDisposition.COMPLETE;
        /** Human-readable framing diagnostic when the response was truncated, incomplete or malformed. */
        public String framingDetail = "";
        public boolean ok() { return error.isEmpty() && response != null; }
    }

    /** Resolves an optional upstream proxy per destination; null routes direct. */
    public interface ProxyProvider { UpstreamProxy proxyFor(HttpService svc); }

    private static volatile ProxyProvider proxyProvider;
    public static void setProxyProvider(ProxyProvider p) {
        proxyProvider = p;
        invalidateRoutingState();
    }

    /** Decides whether a request may be sent at all; a reason refuses it, null lets it go. */
    public interface Gate { String refuse(HttpService svc, HttpMessage request); }

    private static volatile Gate gate;
    private static volatile Object gateLockOwner;
    private static volatile boolean strictFailClosedMode = false;
    private static final java.util.concurrent.atomic.AtomicBoolean strictPermanentlyLocked = new java.util.concurrent.atomic.AtomicBoolean(false);

    public static synchronized void setGate(Gate g) {
        if (gateLockOwner != null) {
            throw new SecurityException("HttpClient transport gate is permanently locked for this V1 process.");
        }
        gate = g;
    }

    /** Locks {@link #gate} to an explicit owner token so unprivileged callers cannot clear or replace it. */
    public static synchronized void lockGate(Gate g, Object lockOwner) {
        if (g == null) throw new SecurityException("Locked HttpClient gate must not be null.");
        if (lockOwner == null) throw new SecurityException("HttpClient gate lock owner must not be null.");
        if (gateLockOwner != null && gateLockOwner != lockOwner) {
            throw new SecurityException("HttpClient gate is already locked by another owner.");
        }
        gateLockOwner = lockOwner;
        gate = g;
    }

    /** Updates a locked {@link #gate} only when presented with the matching lock owner token. */
    public static synchronized void updateLockedGate(Gate g, Object lockOwner) {
        if (g == null) throw new SecurityException("Locked HttpClient gate must not be null.");
        if (lockOwner == null || gateLockOwner != lockOwner) {
            throw new SecurityException("Unauthorized attempt to update locked HttpClient gate.");
        }
        gate = g;
    }

    public static boolean isGateLocked() {
        return gateLockOwner != null;
    }

    /** Enables or disables fail-closed rejection when no {@link Gate} is installed (used by strict V1 mode). */
    public static void setStrictFailClosedMode(boolean strict) {
        if (!strict && strictPermanentlyLocked.get()) {
            throw new SecurityException("Strict fail-closed HttpClient mode is permanently locked for this V1 process.");
        }
        strictFailClosedMode = strict;
    }

    /** Irreversibly locks strict fail-closed mode for the remainder of the process lifetime. */
    public static void lockStrictModePermanently() {
        strictFailClosedMode = true;
        strictPermanentlyLocked.set(true);
    }

    public static boolean isStrictFailClosedMode() {
        return strictFailClosedMode;
    }

    public static boolean isStrictModePermanentlyLocked() {
        return strictPermanentlyLocked.get();
    }

    /** The reason the installed gate refuses this request, or null when it may go. */
    public static String refusedReason(HttpService svc, HttpMessage request) {
        Gate g = gate;
        if (g == null) {
            return strictFailClosedMode ? "refused: no V1 transport admission gate installed" : null;
        }
        return g.refuse(svc, request);
    }

    /**
     * Send, following redirects per the options, and additionally consult the
     * session hook: cookies are applied before the send and learned from the
     * response, and a rule may re-authenticate and ask for one resend.
     */
    /**
     * Open a connected socket to a service, with the suite's trust-all TLS and
     * SNI when secure. Used by the WebSocket relay, which needs a raw persistent
     * socket rather than the request/response send cycle.
     */
    public static Socket openSocket(HttpService svc, int connectTimeoutMs, int readTimeoutMs) throws Exception {
        return openSocket(svc, connectTimeoutMs, readTimeoutMs, null);
    }

    /**
     * The same, offering ALPN protocols during the TLS handshake (for example {@code h2}). The
     * negotiated one is read back from the socket's {@code getApplicationProtocol()}. A null or
     * empty list offers none, which is what "HTTP/2 without ALPN" asks for.
     */
    public static Socket openSocket(HttpService svc, int connectTimeoutMs, int readTimeoutMs, String[] alpn) throws Exception {
        return openSocket(svc, connectTimeoutMs, readTimeoutMs, alpn, null);
    }

    public static Socket openSocket(HttpService svc, int connectTimeoutMs, int readTimeoutMs,
                                    String[] alpn, ConnectGuard guard) throws Exception {
        if (strictFailClosedMode) {
            String refused = refusedReason(svc, null);
            if (refused != null) throw new IOException(refused);
        }
        return connect(svc, connectTimeoutMs, readTimeoutMs, null, alpn, null, guard);
    }

    /**
     * Connect to a service, routing through an upstream HTTP (CONNECT) or SOCKS
     * proxy when one is configured for the destination, and layering TLS (with
     * SNI) on top when the service is secure.
     */
    private static Socket connect(HttpService svc, int connectTimeoutMs, int readTimeoutMs, UpstreamProxy override, String[] alpn,
                                  Cancel cancel, ConnectGuard guard) throws Exception {
        // An upstream proxy the user set for this host comes first: sent on by the engine, the
        // request would leave from there and never pass through it.
        ProxyProvider provider = proxyProvider;
        UpstreamProxy rule = provider == null ? null : provider.proxyFor(svc);
        if (override != null && rule != null) override = null;
        if (override != null) {
            try { return connectVia(svc, connectTimeoutMs, readTimeoutMs, override, alpn, cancel, guard); }
            catch (Exception e) {
                String hostLabel = override.host == null ? "" : override.host;
                Debug.log("upstream proxy " + hostLabel + ":" + override.port
                        + " failed (" + e.getClass().getSimpleName() + "); failing closed");
                throw e;
            }
        }
        return connectVia(svc, connectTimeoutMs, readTimeoutMs, rule, alpn, cancel, guard);
    }

    private static InetSocketAddress checked(InetSocketAddress address, ConnectGuard guard) throws IOException {
        if (guard != null) guard.check(address);
        return address;
    }

    private static Socket connectVia(HttpService svc, int connectTimeoutMs, int readTimeoutMs, UpstreamProxy up, String[] alpn,
                                     Cancel cancel, ConnectGuard guard) throws Exception {
        // Settings > Network > Connections: with no upstream proxy for the host, the SOCKS proxy if one is on.
        boolean viaSettings = false;
        if (up == null) {
            up = NetworkConfig.socksFor(svc.host());
            viaSettings = up != null;
        }
        Socket base;
        if (up == null) {
            // Check the exact address passed to connect, after DNS overrides and family selection.
            InetSocketAddress peer = checked(new InetSocketAddress(NetworkConfig.resolve(svc.host()), svc.port()), guard);
            base = new Socket();
            if (cancel != null) cancel.use(base);
            base.connect(peer, connectTimeoutMs);
        } else if (up.type == UpstreamProxy.Type.SOCKS) {
            if (up.host == null || up.host.isBlank() || up.port <= 0 || up.port > 65535) {
                throw new IOException("invalid SOCKS proxy configuration");
            }
            String proxyHost = up.host.trim();
            base = new Socket(new java.net.Proxy(java.net.Proxy.Type.SOCKS, checked(new InetSocketAddress(proxyHost, up.port), guard)));
            if (cancel != null) cancel.use(base);
            boolean remoteDns = !viaSettings || NetworkConfig.socksResolves();
            InetSocketAddress dest = remoteDns ? InetSocketAddress.createUnresolved(svc.host(), svc.port())
                    : new InetSocketAddress(NetworkConfig.resolve(svc.host()), svc.port());
            try (NetworkConfig.SocksAuthScope ignored = NetworkConfig.scopeSocksAuth(proxyHost, up.port, up.user, up.pass)) {
                base.connect(dest, connectTimeoutMs);
            }
        } else {
            if (up.host == null || up.host.isBlank() || up.port <= 0 || up.port > 65535) {
                throw new IOException("invalid upstream proxy configuration");
            }
            InetSocketAddress peer = checked(new InetSocketAddress(up.host.trim(), up.port), guard);
            base = new Socket();
            if (cancel != null) cancel.use(base);
            base.connect(peer, connectTimeoutMs);
            httpConnectTunnel(base, svc, up);
        }
        base.setSoTimeout(readTimeoutMs);
        if (!svc.secure()) return base;
        // Settings > Network > TLS: trust, client certificate, protocols and ciphers.
        boolean verify = NetworkConfig.verifies();
        SSLSocket s;
        try {
            s = (SSLSocket) NetworkConfig.context(svc.host(), verify).getSocketFactory().createSocket(base, svc.host(), svc.port(), true);
        } catch (Exception e) {
            try { base.close(); } catch (IOException close) { e.addSuppressed(close); }
            throw e;
        }
        try {
            SSLParameters p = s.getSSLParameters();
            // SNI cannot name an IP address; ALPN must still be offered when it cannot be set.
            try { p.setServerNames(java.util.List.of(new SNIHostName(svc.host()))); } catch (Exception ignored) { }
            if (alpn != null && alpn.length > 0) p.setApplicationProtocols(alpn);
            s.setSSLParameters(p);
        } catch (Exception ignored) {}
        try {
            NetworkConfig.prepare(s, verify);
            s.startHandshake();
        } catch (IOException | RuntimeException e) {
            try { s.close(); } catch (IOException ignored) { }
            throw e;
        }
        NetworkConfig.handshaken(s, svc.host());
        return s;
    }

    /** Establish an HTTP CONNECT tunnel through the upstream proxy to the target. */
    private static void httpConnectTunnel(Socket s, HttpService target, UpstreamProxy up) throws IOException {
        String host = target.host();
        if (host == null || host.isBlank() || hasControlOrWhitespace(host) || target.port() <= 0 || target.port() > 65535) {
            throw new IOException("invalid CONNECT target");
        }
        String hp = host + ":" + target.port();
        StringBuilder sb = new StringBuilder();
        sb.append("CONNECT ").append(hp).append(" HTTP/1.1\r\nHost: ").append(hp).append("\r\n");
        if (up.user != null && !up.user.isEmpty()) {
            String pass = up.pass == null ? "" : up.pass;
            if (hasCrLf(up.user) || hasCrLf(pass)) throw new IOException("invalid upstream proxy credentials");
            String cred = java.util.Base64.getEncoder().encodeToString(
                    (up.user + ":" + pass).getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
            sb.append("Proxy-Authorization: Basic ").append(cred).append("\r\n");
        }
        sb.append("\r\n");
        s.getOutputStream().write(Bytes.bytes(sb.toString()));
        s.getOutputStream().flush();
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int state = 0;
        InputStream in = s.getInputStream();
        while (state < 4) {
            int b = in.read();
            if (b < 0) break;
            head.write(b);
            if ((state == 0 || state == 2) && b == 13) state++;
            else if ((state == 1 || state == 3) && b == 10) state++;
            else state = 0;
            if (head.size() > 64 * 1024) break;
        }
        HttpMessage resp = new HttpMessage(head.toByteArray());
        if (resp.statusCode() / 100 != 2) {
            throw new IOException("upstream proxy refused CONNECT: " + resp.startLine());
        }
    }

    private static boolean hasCrLf(String s) {
        return s.indexOf('\r') >= 0 || s.indexOf('\n') >= 0;
    }

    private static boolean hasControlOrWhitespace(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c >= 0x7f) return true;
        }
        return false;
    }

    // ---- handlers extensions add (ExtensionHooks.TrafficHandler) ----

    private static final List<ExtensionHooks.TrafficHandler> TRAFFIC = new java.util.concurrent.CopyOnWriteArrayList<>();

    static void addTrafficHandler(ExtensionHooks.TrafficHandler h) { if (h != null) TRAFFIC.add(h); }
    static void removeTrafficHandler(ExtensionHooks.TrafficHandler h) { TRAFFIC.remove(h); }

    /** The request after every handler has had it; each is given a copy, and null from one keeps what it was given. */
    public static HttpMessage handledRequest(String tool, HttpService svc, HttpMessage request) {
        for (ExtensionHooks.TrafficHandler h : TRAFFIC) {
            try {
                HttpMessage m = h.request(tool, svc, request.copy());
                if (m != null) request = m;
            } catch (RuntimeException | StackOverflowError e) { Debug.error("a traffic handler failed on a request; sent as it was", e); }
        }
        return request;
    }

    /** The response after every handler has had it, as {@link #handledRequest}. */
    public static HttpMessage handledResponse(String tool, HttpService svc, HttpMessage request, HttpMessage response) {
        for (ExtensionHooks.TrafficHandler h : TRAFFIC) {
            try {
                HttpMessage m = h.response(tool, svc, request == null ? null : request.copy(), response.copy());
                if (m != null) response = m;
            } catch (RuntimeException | StackOverflowError e) { Debug.error("a traffic handler failed on a response; kept as it was", e); }
        }
        return response;
    }

    public Result send(HttpService svc, HttpMessage request, Options opt) {
        String refused = refusedReason(svc, request);
        if (refused != null) {
            Result dropped = new Result();
            dropped.error = refused;
            return dropped;
        }
        if (opt.gate != null) {
            try { opt.gate.await(); }
            catch (InterruptedException e) {
                Result cancelled = new Result();
                cancelled.error = "cancelled before it was sent";
                return cancelled;
            }
        }
        Result r = null;
        final long sessionEpoch = opt.session != null ? opt.session.sessionEpoch() : 0L;
        for (int attempt = 0; attempt <= 1; attempt++) {
            if (opt.session != null && sessionEpoch != 0L && sessionEpoch != opt.session.sessionEpoch()) {
                Result cancelled = new Result();
                cancelled.error = "session generation changed before send";
                return cancelled;
            }
            HttpMessage start = request.copy();
            if (opt.session != null) {
                try { opt.session.beforeSend(opt.sessionTool, svc, start); }
                catch (Exception | StackOverflowError e) {
                    // A broken session rule must not be silent: the request goes
                    // out without the cookies or macro the user believes are
                    // applied, which silently changes what a test exercises.
                    Debug.error("session rule " + opt.sessionTool
                            + " beforeSend failed; sending the request without session handling", e);
                }
            }
            if (!TRAFFIC.isEmpty()) start = handledRequest(opt.sessionTool, svc, start);
            r = sendFollowingRedirects(svc, start, opt);
            if (!TRAFFIC.isEmpty() && r.ok() && r.response != null)
                r.response = handledResponse(opt.sessionTool, r.finalService != null ? r.finalService : svc,
                        r.finalRequest != null ? r.finalRequest : start, r.response);
            if (opt.session == null || !r.ok()) break;
            if (sessionEpoch != 0L && sessionEpoch != opt.session.sessionEpoch()) break;
            boolean retry;
            try { retry = opt.session.afterResponse(opt.sessionTool, r.finalService, r.finalRequest, r.response, sessionEpoch); }
            catch (Exception | StackOverflowError e) {
                Debug.error("session rule " + opt.sessionTool + " afterResponse failed; not retrying", e);
                retry = false;
            }
            if (!retry || attempt >= 1) break;
        }
        return r;
    }

    private Result sendFollowingRedirects(HttpService svc, HttpMessage request, Options opt) {
        Result r = new Result();
        HttpService cur = svc;
        HttpMessage req = request.copy();
        long start = System.currentTimeMillis();

        HttpMode mode = opt.mode;
        for (int hop = 0; ; hop++) {
            if (opt.updateContentLength && req.isRequest() && req.body().length > 0) {
                req.updateContentLength();
            }
            Result one = sendOnce(cur, req, opt, mode);
            // Settings > Network > Connections > Platform authentication: a 401 is answered with the host's credentials.
            if (opt.platformAuth && one.ok() && one.response.statusCode() == 401) {
                final HttpService to = cur;
                Options kept = new Options();
                copy(opt, kept);
                kept.keepAlive = true;   // an NTLM handshake lives on one connection
                kept.mode = HttpMode.HTTP_1;
                one = PlatformAuth.answer(cur, req, one, m -> sendOnce(to, m, kept, HttpMode.HTTP_1));
            }
            r.remoteIp = one.remoteIp;
            r.sentAt = one.sentAt;
            r.firstByteMillis = one.firstByteMillis;
            r.headersMillis = one.headersMillis;
            r.responseProtocol = one.responseProtocol;
            r.error = one.error;
            if (!one.note.isEmpty()) r.note = one.note;
            r.response = one.response;
            if (one.interim != null) r.interim = one.interim;
            r.finalService = cur;
            r.finalRequest = req;
            if (!one.ok()) break;

            if (!opt.followRedirects || hop >= opt.maxRedirects) break;
            int sc = one.response.statusCode();
            // Settings > Network > HTTP > Allowed redirect types.
            String loc = NetworkConfig.redirectTarget(one.response);
            if (loc == null || loc.isBlank()) break;
            boolean status3xx = sc >= 300 && sc <= 399;

            try {
                URI base = URI.create(cur.url() + req.path());
                URI next = Urls.resolve(base, URI.create(loc.trim()));
                String nextScheme = next.getScheme();
                if (!"http".equalsIgnoreCase(nextScheme) && !"https".equalsIgnoreCase(nextScheme)) break;
                if (next.getRawUserInfo() != null) break;
                boolean sec = "https".equalsIgnoreCase(nextScheme);
                int port = next.getPort() == -1 ? (sec ? 443 : 80) : next.getPort();
                if (next.getHost() == null || port <= 0 || port > 65535) break;
                HttpService to = new HttpService(next.getHost(), port, sec);
                String nextPath = (next.getRawPath() == null || next.getRawPath().isEmpty()) ? "/" : next.getRawPath();
                if (opt.redirectFilter != null && !opt.redirectFilter.test(cur, to)) break;
                if (opt.redirectPathFilter != null && !opt.redirectPathFilter.test(to, nextPath)) break;
                if (!opt.modeAcrossHosts && !to.host().equalsIgnoreCase(cur.host())) mode = HttpMode.HTTP_1;
                // A redirect that leaves the host, the port or the scheme leads somewhere the request's
                // credentials were never meant for: they are not sent there, and neither are cookies,
                // the request's own or ones the redirecting host has just set.
                boolean elsewhere = !sameOrigin(cur, to);
                String carried = opt.cookiesInRedirects && !elsewhere
                        ? mergeCookiesForRedirect(cur, req.path(), to, nextPath, req.header("Cookie"), one.response)
                        : null;
                String target = nextPath;
                if (next.getRawQuery() != null) target += "?" + next.getRawQuery();
                HttpMessage nr = req.copy();
                if (sc == 303 || ((sc == 301 || sc == 302 || !status3xx) && !nr.method().equalsIgnoreCase("GET"))) {
                    nr.setMethod("GET");
                    nr.setBody(new byte[0]);
                    nr.removeHeader("Content-Length");
                    nr.removeHeader("Content-Type");
                }
                nr.setRequestTarget(target);
                nr.setHeader("Host", to.defaultPort() ? to.host() : to.host() + ":" + to.port());
                if (elsewhere) {
                    for (String h : CREDENTIAL_HEADERS) nr.removeHeader(h);
                } else if (opt.cookiesInRedirects) {
                    if (carried != null && !carried.isEmpty()) nr.setHeader("Cookie", carried);
                    else nr.removeHeader("Cookie");
                }
                String redirectRefused = refusedReason(to, nr);
                if (redirectRefused != null) {
                    r.note = redirectRefused;
                    break;
                }
                cur = to;
                req = nr;
                r.redirectsFollowed++;
            } catch (Exception e) {
                break;
            }
        }
        r.millis = System.currentTimeMillis() - start;
        return r;
    }

    /**
     * A request whose header lines end in a bare line feed, rewritten to end
     * in carriage return and line feed. The body is left as it is.
     */
    public static byte[] normaliseLineEndings(byte[] raw) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length + 16);
        int i = 0, lineStart = 0;
        for (; i < raw.length; i++) {
            byte b = raw[i];
            if (b != 10) { out.write(b); continue; }
            boolean hadCr = i > 0 && raw[i - 1] == 13;
            if (!hadCr) out.write(13);
            out.write(10);
            int len = i - lineStart - (hadCr ? 1 : 0);
            lineStart = i + 1;
            if (len == 0) { i++; break; }   // the blank line: the body follows untouched
        }
        if (i < raw.length) out.write(raw, i, raw.length - i);
        return out.toByteArray();
    }

    /** The request's cookies with the ones the response sets laid over them, as a Cookie header value. */
    /** The headers that carry a request's credentials: none of them follows a redirect to another origin. */
    static final String[] CREDENTIAL_HEADERS = { "Authorization", "Proxy-Authorization", "Cookie" };

    /** Whether two services are the same host, port and scheme. */
    static boolean sameOrigin(HttpService a, HttpService b) {
        return a.host().equalsIgnoreCase(b.host()) && a.port() == b.port() && a.secure() == b.secure();
    }

    /**
     * Whether the user's network settings send this host's traffic somewhere other than straight to
     * its own address: an upstream proxy, the SOCKS proxy, or a DNS override. Only the HTTP/1 path
     * applies those, so such a host is not spoken to over HTTP/2.
     */
    public static boolean rerouted(HttpService svc) {
        return rerouted(svc, null);
    }

    /** True when the request must leave via a proxy rule, override, SOCKS proxy, or DNS override rather than direct HTTP/2. */
    public static boolean rerouted(HttpService svc, Options opt) {
        if (opt != null && opt.upstream != null) return true;
        ProxyProvider p = proxyProvider;
        if (p != null && p.proxyFor(svc) != null) return true;
        return NetworkConfig.socksFor(svc.host()) != null || NetworkConfig.overridden(svc.host());
    }

    static String mergeCookies(String existing, HttpMessage response) {
        java.util.Map<String, String> jar = new java.util.LinkedHashMap<>();
        if (existing != null) for (String pair : existing.split(";")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = pair.substring(0, eq).trim();
                String v = pair.substring(eq + 1).trim();
                if (!k.isEmpty() && k.indexOf('\r') < 0 && k.indexOf('\n') < 0 && v.indexOf('\r') < 0 && v.indexOf('\n') < 0) {
                    jar.put(k, v);
                }
            }
        }
        if (response != null) {
            for (String line : response.headerLines()) {
                if (!line.regionMatches(true, 0, "Set-Cookie:", 0, 11)) continue;
                String first = line.substring(11).split(";", 2)[0];
                int eq = first.indexOf('=');
                if (eq > 0) {
                    String k = first.substring(0, eq).trim();
                    String v = first.substring(eq + 1).trim();
                    if (!k.isEmpty() && k.indexOf('\r') < 0 && k.indexOf('\n') < 0 && v.indexOf('\r') < 0 && v.indexOf('\n') < 0) {
                        jar.put(k, v);
                    }
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        for (java.util.Map.Entry<String, String> e : jar.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    /**
     * Evaluates cookies across a same-origin redirect hop, enforcing Domain, Path,
     * Secure, prefix invariants, and immediate cookie deletion without forwarding
     * mismatched or expired cookies.
     */
    static String mergeCookiesForRedirect(HttpService fromSvc, String fromPath,
                                          HttpService toSvc, String toPath,
                                          String existing, HttpMessage response) {
        java.util.Map<String, String> jar = new java.util.LinkedHashMap<>();
        if (existing != null) {
            for (String pair : existing.split(";")) {
                int eq = pair.indexOf('=');
                if (eq > 0) {
                    String k = pair.substring(0, eq).trim();
                    String v = pair.substring(eq + 1).trim();
                    if (!k.isEmpty() && k.indexOf('\r') < 0 && k.indexOf('\n') < 0 && v.indexOf('\r') < 0 && v.indexOf('\n') < 0) {
                        jar.put(k, v);
                    }
                }
            }
        }
        if (response != null) {
            long now = System.currentTimeMillis();
            for (String line : response.headerLines()) {
                if (!line.regionMatches(true, 0, "Set-Cookie:", 0, 11)) continue;
                opensuite.session.Cookie c = opensuite.session.CookieJar.parseSetCookie(
                        line.substring(11).trim(), fromSvc, fromPath);
                if (c == null) continue;
                if (c.isExpired(now)) {
                    jar.remove(c.name);
                } else if (c.matches(toSvc, toPath)) {
                    jar.put(c.name, c.value);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        for (java.util.Map.Entry<String, String> e : jar.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    /** An idle HTTP/1 connection kept for reuse, and when it was put by. */
    private record Idle(Socket socket, long since) {}
    private static final java.util.concurrent.ConcurrentHashMap<String, Idle> IDLE = new java.util.concurrent.ConcurrentHashMap<>();
    private static final java.util.concurrent.atomic.AtomicLong ROUTE_EPOCH = new java.util.concurrent.atomic.AtomicLong();
    private static final long IDLE_MILLIS = 30_000;

    /** Invalidates and closes all pooled idle HTTP/1 connections so policy changes take effect immediately. */
    public static void invalidateIdleConnections() {
        ROUTE_EPOCH.incrementAndGet();
        java.util.Iterator<java.util.Map.Entry<String, Idle>> it = IDLE.entrySet().iterator();
        while (it.hasNext()) {
            java.util.Map.Entry<String, Idle> e = it.next();
            Idle idle = IDLE.remove(e.getKey());
            if (idle != null) {
                try { idle.socket().close(); } catch (IOException ignored) {}
            }
        }
    }

    /** Invalidates pooled connections, HTTP/2 probe cache, and shared HTTP/2 transport after routing or TLS policy changes. */
    public static void invalidateRoutingState() {
        invalidateIdleConnections();
        NetworkConfig.clearHttp2Known();
        Http2Client.resetShared();
    }

    private static String idleKey(HttpService svc, Options opt, long epoch) {
        ProxyProvider provider = proxyProvider;
        UpstreamProxy providerUp = provider == null ? null : provider.proxyFor(svc);
        UpstreamProxy effectiveUp = providerUp != null ? providerUp : (opt == null ? null : opt.upstream);
        boolean viaSettings = false;
        if (effectiveUp == null) {
            effectiveUp = NetworkConfig.socksFor(svc.host());
            viaSettings = effectiveUp != null;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(epoch).append('|')
          .append(svc.host().toLowerCase(Locale.ROOT)).append(':')
          .append(svc.port()).append(':')
          .append(svc.secure());
        if (effectiveUp == null) {
            sb.append("|direct");
        } else {
            String upHost = effectiveUp.host == null ? "" : effectiveUp.host.trim().toLowerCase(Locale.ROOT);
            String credHash = NetworkConfig.sha256Hex(
                    (effectiveUp.user == null ? "" : effectiveUp.user) + '\0' + (effectiveUp.pass == null ? "" : effectiveUp.pass));
            boolean remoteDns = effectiveUp.type == UpstreamProxy.Type.SOCKS && (!viaSettings || NetworkConfig.socksResolves());
            sb.append('|').append(effectiveUp.type).append('@').append(upHost).append(':').append(effectiveUp.port)
              .append(':').append(credHash).append(':').append(remoteDns);
        }
        sb.append("|dns=").append(NetworkConfig.dnsFingerprint(svc.host()));
        if (svc.secure()) {
            sb.append("|tls=").append(NetworkConfig.tlsFingerprint(svc.host()));
        }
        return sb.toString();
    }

    /** The header named when the HTTP/2 client refuses a response that carries a connection header, or null. */
    static String refusedHeader(String error) {
        if (error == null) return null;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("Prohibited header name '([^']*)'").matcher(error);
        return m.find() ? m.group(1) : null;
    }

    private static boolean safeToRepeat(HttpMessage request) {
        String m = request.method().toUpperCase(Locale.ROOT);
        return m.isEmpty() || m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS") || m.equals("TRACE");
    }

    /**
     * The Java HTTP/2 client refuses, as malformed, any answer that carries a
     * header HTTP/2 does not allow (keep-alive, connection, transfer-encoding,
     * upgrade, proxy-connection), and there is no way to switch that off. Some
     * servers send one anyway. A request that can safely be repeated is sent
     * again over HTTP/1.1 and that answer is shown, with a note; any other is
     * not sent twice, and the error says what happened.
     */
    Result overHttp1IfRefused(HttpService svc, HttpMessage request, Options opt, Result r) {
        String header = refusedHeader(r.error);
        if (header == null) return r;
        if (safeToRepeat(request)) {
            Result again = sendOnce(svc, translateH2StartLineForHttp1(request), opt, HttpMode.HTTP_1);
            if (again.ok()) {
                again.note = "The server answered over HTTP/2 with a '" + header + "' header, which HTTP/2 does not allow and the HTTP/2 client refuses."
                        + " The request was sent again over HTTP/1.1, and that answer is shown.";
                return again;
            }
            return r;
        }
        r.error = "The server answered over HTTP/2 with a '" + header + "' header, which HTTP/2 does not allow, and the HTTP/2 client refused the answer."
                + " The request did reach the server; it was not sent again because a " + request.method() + " request may change something."
                + " To see the answer, send it over HTTP/1.1.";
        return r;
    }

    /** When falling back from HTTP/2 to HTTP/1.1 on the wire, rewrite a trailing {@code HTTP/2} start-line token to {@code HTTP/1.1}. */
    static HttpMessage translateH2StartLineForHttp1(HttpMessage request) {
        if (request == null || !request.isRequest()) return request;
        String sl = request.startLine();
        if (!sl.endsWith(" HTTP/2") && !sl.endsWith(" HTTP/2.0")) return request;
        String rewritten = sl.endsWith(" HTTP/2.0")
                ? sl.substring(0, sl.length() - " HTTP/2.0".length()) + " HTTP/1.1"
                : sl.substring(0, sl.length() - " HTTP/2".length()) + " HTTP/1.1";
        byte[] raw = request.raw();
        int nl = Bytes.indexOf(raw, Bytes.bytes("\n"));
        if (nl < 0) return request;
        HttpMessage copy = new HttpMessage(Bytes.concat(
                Bytes.bytes(rewritten + "\r\n"),
                Bytes.slice(raw, nl + 1, raw.length)));
        if (copy.body().length > 0 && copy.header("Content-Length") == null && copy.header("Transfer-Encoding") == null) {
            copy.setHeader("Content-Length", String.valueOf(copy.body().length));
        }
        return copy;
    }

    private Result sendOnce(HttpService svc, HttpMessage request, Options opt, HttpMode mode) {
        // The HTTP/2 client connects straight to the host. Where the settings or options route the host
        // through a proxy or to another address, HTTP/1 is used, so the request goes the configured way.
        boolean routed = mode != null && mode != HttpMode.HTTP_1 && rerouted(svc, opt);
        if (routed) {
            Result viaSettings = sendOnce(svc, translateH2StartLineForHttp1(request), opt, HttpMode.HTTP_1);
            viaSettings.note = "Sent as HTTP/1: HTTP/2 is not used through an upstream proxy, the SOCKS proxy or a DNS override.";
            return viaSettings;
        }
        if (mode != null && mode != HttpMode.HTTP_1) {
            Result r;
            if (mode == opt.mode) r = Http2Client.send(svc, request, opt);
            else {
                Options other = new Options();
                copy(opt, other);
                other.mode = mode;
                r = Http2Client.send(svc, request, other);
            }
            return overHttp1IfRefused(svc, request, opt, r);
        }
        // A kept connection is tried first; if it has gone stale or policy changed, a new one is opened.
        long epoch = ROUTE_EPOCH.get();
        String key = idleKey(svc, opt, epoch);
        Idle idle = opt.keepAlive ? IDLE.remove(key) : null;
        if (idle != null && (idle.socket().isClosed() || System.currentTimeMillis() - idle.since() > IDLE_MILLIS)) {
            try { idle.socket().close(); } catch (IOException ignored) {}
            idle = null;
        }
        if (idle != null) {
            Result reused = exchange(svc, request, opt, idle.socket(), key, epoch);
            if (reused.ok()) return reused;
        }
        return exchange(svc, request, opt, null, key, epoch);
    }

    static Options copyOptions(Options from) {
        Options to = new Options();
        copy(from, to);
        return to;
    }

    private static void copy(Options from, Options to) {
        to.connectTimeoutMs = from.connectTimeoutMs; to.readTimeoutMs = from.readTimeoutMs;
        to.updateContentLength = from.updateContentLength; to.unpackGzip = from.unpackGzip;
        to.followRedirects = from.followRedirects; to.maxRedirects = from.maxRedirects; to.keepAlive = from.keepAlive;
        to.session = from.session; to.sessionTool = from.sessionTool; to.mode = from.mode; to.upstream = from.upstream;
        to.redirectFilter = from.redirectFilter; to.redirectPathFilter = from.redirectPathFilter;
        to.cookiesInRedirects = from.cookiesInRedirects;
        to.modeAcrossHosts = from.modeAcrossHosts; to.h2Reuse = from.h2Reuse;
        to.h2StripConnection = from.h2StripConnection; to.streamTimeoutMs = from.streamTimeoutMs;
        to.writer = from.writer; to.gate = from.gate; to.cancel = from.cancel;
        to.platformAuth = from.platformAuth;
        to.connectGuard = from.connectGuard;
    }

    /** One request and its response on {@code kept} (an idle connection) or, when null, a new connection. */
    private Result exchange(HttpService svc, HttpMessage request, Options opt, Socket kept, String key, long epoch) {
        Result r = new Result();
        Socket sock = kept;
        boolean keep = false;
        try {
            if (sock == null) {
                sock = connect(svc, opt.connectTimeoutMs, opt.readTimeoutMs, opt.upstream, null, opt.cancel, opt.connectGuard);
            } else {
                if (opt.connectGuard != null) opt.connectGuard.check((InetSocketAddress) sock.getRemoteSocketAddress());
                sock.setSoTimeout(opt.readTimeoutMs);
            }
            if (opt.cancel != null) opt.cancel.use(sock);
            try { r.remoteIp = ((InetSocketAddress) sock.getRemoteSocketAddress()).getAddress().getHostAddress(); }
            catch (Exception ignored) {}

            OutputStream out = sock.getOutputStream();
            if (opt.writer == null) out.write(request.raw());
            else {
                sock.setTcpNoDelay(true);   // a held-back last byte must leave as a segment of its own
                opt.writer.write(out, request.raw());
            }
            out.flush();
            final long sentNanos = System.nanoTime();
            r.sentAt = System.currentTimeMillis();
            // The moment the first byte of the response arrives is noted as it is read.
            InputStream timed = new java.io.FilterInputStream(sock.getInputStream()) {
                private void seen(int n) {
                    if (n > 0 && r.firstByteMillis < 0)
                        r.firstByteMillis = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - sentNanos);
                }
                @Override public int read() throws IOException { int b = super.read(); seen(b >= 0 ? 1 : 0); return b; }
                @Override public int read(byte[] b, int off, int len) throws IOException { int n = super.read(b, off, len); seen(n); return n; }
                @Override public void close() { }   // the socket is closed or kept by its owner
            };

            boolean[] framed = new boolean[2];
            boolean streamUrl = NetworkConfig.streams(svc, request.path());
            BODY_CUT.remove();
            LAST_FRAMING.set(ResourceBudgets.FramingDisposition.COMPLETE);
            LAST_FRAMING_DETAIL.set("");
            byte[] raw = readResponse(timed, request.method(), sock, opt.streamTimeoutMs, framed, streamUrl);
            // Interim 1xx responses precede the final one (RFC 9110 section 15.2):
            // 100 Continue, 103 Early Hints and the rest are passed over, while
            // 101 Switching Protocols is final. Taking any of them as the answer
            // leaves the real response to be read as the next request's on a
            // kept connection. Settings > Network > HTTP still decides whether
            // a bare 100 is understood and whether interims are kept.
            for (int n = 0; n < 5 && raw.length > 0; n++) {
                int sc = new HttpMessage(raw).statusCode();
                boolean interim = sc == 100 ? NetworkConfig.understands100()
                        : sc > 100 && sc < 200 && sc != 101;
                if (!interim) break;
                if (!NetworkConfig.removes100()) r.interim = raw;
                raw = readResponse(timed, request.method(), sock, opt.streamTimeoutMs, framed, streamUrl);
            }
            if (raw.length == 0) { r.error = "empty response"; return r; }
            HttpMessage resp = new HttpMessage(raw);
            String line = resp.startLine();
            if (line.startsWith("HTTP/1.1 ")) r.responseProtocol = "HTTP/1.1";
            else if (line.startsWith("HTTP/1.0 ")) r.responseProtocol = "HTTP/1.0";
            // A streaming response that is not to be stored keeps its headers only.
            if (framed[1] && !NetworkConfig.storesStreams() && resp.body().length > 0) resp.setBody(new byte[0]);
            // Only a response with its own framing leaves the connection fit for another request.
            keep = opt.keepAlive && framed[0] && (opt.cancel == null || !opt.cancel.cancelled()) && !closes(request) && !closes(resp);
            if (opt.unpackGzip) unpack(resp);
            ResourceBudgets.FramingDisposition fd = LAST_FRAMING.get();
            if (fd != null) r.framingDisposition = fd;
            String fDetail = LAST_FRAMING_DETAIL.get();
            if (fDetail != null) r.framingDetail = fDetail;
            if (Boolean.TRUE.equals(BODY_CUT.get())) {
                BODY_CUT.remove();
                r.framingDisposition = ResourceBudgets.FramingDisposition.TRUNCATED_LIMIT;
                r.note = "The response body was larger than " + (bodyLimit() >> 20) + " MB; only the first " + (bodyLimit() >> 20) + " MB were kept.";
            } else if (!r.framingDetail.isEmpty() && r.note.isEmpty()) {
                r.note = r.framingDetail;
            }
            r.response = resp;
            return r;
        } catch (UnknownHostException e) {
            r.error = "unknown host: " + svc.host();
        } catch (SocketTimeoutException e) {
            r.error = "timeout";
        } catch (ConnectException e) {
            r.error = "failed to connect to " + svc.host() + ":" + svc.port();
        } catch (SSLException e) {
            r.error = "TLS error: " + e.getMessage();
        } catch (Exception e) {
            r.error = String.valueOf(e.getMessage());
        } finally {
            if (sock != null) {
                if (keep && epoch == ROUTE_EPOCH.get()) {
                    Idle put = new Idle(sock, System.currentTimeMillis());
                    Idle old = IDLE.put(key, put);
                    if (old != null) try { old.socket().close(); } catch (IOException ignored) {}
                    if (epoch != ROUTE_EPOCH.get() && IDLE.remove(key, put)) {
                        try { sock.close(); } catch (IOException ignored) {}
                    }
                } else {
                    try { sock.close(); } catch (IOException ignored) {}
                }
            }
        }
        return r;
    }

    /** The last transfer coding named by the headers, lower-cased, or null when there are none. */
    public static String lastCoding(List<String> values) {
        String last = null;
        for (String v : values) {
            for (String one : v.split(",")) {
                String name = one.trim().toLowerCase(Locale.ROOT);
                if (!name.isEmpty()) last = name;
            }
        }
        return last;
    }

    /**
     * The one Content-Length the headers agree on, or null when there is none, when two
     * values differ, or when the value is not a plain non-negative number that fits an int.
     * Null means the length is unknown, which is read as a close-delimited body.
     */
    public static String oneContentLength(List<String> values) {
        String found = null;
        for (String v : values) {
            for (String part : v.split(",")) {
                String one = part.trim();
                if (one.isEmpty()) return null;
                if (found != null && !found.equals(one)) return null;
                found = one;
            }
        }
        if (found == null || found.isEmpty()) return null;
        if (!found.chars().allMatch(Character::isDigit)) return null;
        try {
            long parsed = Long.parseLong(found);
            if (parsed < 0) return null;
        } catch (NumberFormatException tooBig) { return null; }
        return found;
    }

    public static boolean hasConflictingContentLength(List<String> values) {
        if (values == null || values.isEmpty()) return false;
        String first = null;
        for (String v : values) {
            for (String part : v.split(",")) {
                String one = part.trim();
                if (one.isEmpty() || !one.chars().allMatch(Character::isDigit)) return true;
                try { Long.parseLong(one); } catch (NumberFormatException tooBig) { return true; }
                if (first != null && !first.equals(one)) return true;
                first = one;
            }
        }
        return false;
    }

    private static boolean isHexDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }

    /** Explicit framing disposition of the last response parsed by {@link #readResponse} on this thread. */
    public static ResourceBudgets.FramingDisposition lastFramingDisposition() {
        ResourceBudgets.FramingDisposition d = LAST_FRAMING.get();
        return d == null ? ResourceBudgets.FramingDisposition.COMPLETE : d;
    }

    private static boolean closes(HttpMessage m) {
        String c = m.header("Connection");
        if (c != null && c.toLowerCase(Locale.ROOT).contains("close")) return true;
        return m.startLine().contains("HTTP/1.0") && (c == null || !c.toLowerCase(Locale.ROOT).contains("keep-alive"));
    }

    /**
     * A stream that gives up at a deadline: the socket is polled a quarter of a
     * second at a time and, once the deadline has passed, the stream reports
     * its end, so a response that never finishes is returned as far as it got.
     */
    private static final class UntilDeadline extends InputStream {
        private final InputStream in;
        private final long deadline;
        UntilDeadline(InputStream in, Socket sock, long deadline) throws IOException {
            this.in = in;
            this.deadline = deadline;
            sock.setSoTimeout(250);
        }
        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            int k = read(one, 0, 1);
            return k < 0 ? -1 : one[0] & 0xFF;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            while (true) {
                try { return in.read(b, off, len); }
                catch (SocketTimeoutException e) { if (System.currentTimeMillis() >= deadline) return -1; }
            }
        }
    }

    public static byte[] readResponse(InputStream in, String requestMethod) throws IOException {
        return readResponse(in, requestMethod, null, -1, null);
    }

    /**
     * Read headers, then body framed by Content-Length, chunked, or close.
     *
     * @param sock            the connection, for the streaming timeout; may be null
     * @param streamTimeoutMs how long a streaming response (an event stream, or one that only ends when the
     *                        server closes) is read for: 0 for as long as it runs, -1 for the socket's own timeout
     * @param framed          if not null, element 0 is set when the response carried its own framing
     */
    public static byte[] readResponse(InputStream in, String requestMethod, Socket sock, int streamTimeoutMs,
                                      boolean[] framed) throws IOException {
        return readResponse(in, requestMethod, sock, streamTimeoutMs, framed, false);
    }

    /**
     * As above; {@code streamUrl} says the URL is one of those listed as returning a streaming response.
     * If {@code framed} has a second element it is set when the response was read as a stream.
     */
    public static byte[] readResponse(InputStream in, String requestMethod, Socket sock, int streamTimeoutMs,
                                      boolean[] framed, boolean streamUrl) throws IOException {
        LAST_FRAMING.set(ResourceBudgets.FramingDisposition.COMPLETE);
        LAST_FRAMING_DETAIL.set("");
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int state = 0;
        while (state < 4) {
            int b = in.read();
            if (b < 0) break;
            head.write(b);
            if ((state == 0 || state == 2) && b == 13) state++;
            else if ((state == 1 || state == 3) && b == 10) state++;
            else if (b == 10) state = (state == 2) ? 4 : 2;
            else state = 0;
            if (head.size() > ResourceBudgets.MAX_HTTP_HEADER_BYTES) {
                if (framed != null) framed[0] = false;
                LAST_FRAMING.set(ResourceBudgets.FramingDisposition.TRUNCATED_LIMIT);
                LAST_FRAMING_DETAIL.set("HTTP response headers exceed " + ResourceBudgets.MAX_HTTP_HEADER_BYTES + " bytes");
                throw new IOException("HTTP response header section exceeds " + ResourceBudgets.MAX_HTTP_HEADER_BYTES + " bytes");
            }
        }
        byte[] headBytes = head.toByteArray();
        if (headBytes.length == 0) return new byte[0];
        if (state < 4) {
            if (framed != null) framed[0] = false;
            LAST_FRAMING.set(ResourceBudgets.FramingDisposition.INCOMPLETE_EOF);
            LAST_FRAMING_DETAIL.set("HTTP response headers truncated before end of header section");
            throw new IOException("HTTP response headers truncated before end of header section");
        }
        if (ResourceBudgets.countHeaderFields(headBytes) > ResourceBudgets.MAX_HTTP_HEADER_COUNT) {
            if (framed != null) framed[0] = false;
            LAST_FRAMING.set(ResourceBudgets.FramingDisposition.MALFORMED_FRAMING);
            LAST_FRAMING_DETAIL.set("HTTP response header field count exceeds " + ResourceBudgets.MAX_HTTP_HEADER_COUNT);
            throw new IOException("HTTP response header field count exceeds " + ResourceBudgets.MAX_HTTP_HEADER_COUNT);
        }

        HttpMessage probe = new HttpMessage(headBytes);
        int status = probe.statusCode();
        boolean noBody = "HEAD".equalsIgnoreCase(requestMethod)
                || status == 204 || status == 304 || (status >= 100 && status < 200);
        if (noBody) {
            if (framed != null) framed[0] = true;
            LAST_FRAMING.set(ResourceBudgets.FramingDisposition.BODILESS);
            return headBytes;
        }

        CappedBody body = new CappedBody(bodyLimit());
        try {
            // One scratch buffer for every body framing below; sizes claimed in
            // framing headers are never trusted for allocation.
            byte[] buf = new byte[8192];
            // The framing is decided once, and anything that cannot be decided is read
            // to the close. A Transfer-Encoding whose last coding is not chunked marks no
            // end of its own, so the close is the end whatever Content-Length says; two
            // Content-Length values that disagree, or one that is not a number, leave the
            // length unknown. Treating either as a known length would cut the body short
            // and leave the rest of it to be read as the next response on a kept connection.
            List<String> te = probe.headers("Transfer-Encoding");
            List<String> clHeaders = probe.headers("Content-Length");
            boolean chunked = "chunked".equals(lastCoding(te));
            // Any Transfer-Encoding at all puts the length out of Content-Length's hands.
            String cl = (!te.isEmpty()) ? null : oneContentLength(clHeaders);
            String type = probe.header("Content-Type");
            boolean endless = streamUrl || (NetworkConfig.eventStreamsStream() && type != null
                    && type.toLowerCase(Locale.ROOT).contains("text/event-stream"));
            boolean streaming = endless || (!chunked && cl == null);
            if (streaming && sock != null && streamTimeoutMs >= 0) {
                if (streamTimeoutMs == 0) sock.setSoTimeout(0);
                else in = new UntilDeadline(in, sock, System.currentTimeMillis() + streamTimeoutMs);
            } else if (streaming && sock != null) {
                // A tool that does not follow streams: one that never ends is given a moment and then left;
                // an open-ended response is read until the server has been quiet for the open-ended timeout.
                if (endless) in = new UntilDeadline(in, sock, System.currentTimeMillis() + 2000);
                else { int quiet = NetworkConfig.openEndedMs(); if (quiet > 0) sock.setSoTimeout(quiet); }
            }
            if (framed != null) framed[0] = !streaming && (chunked || cl != null);
            if (framed != null && framed.length > 1) framed[1] = endless;

            if (chunked) {
                // A streaming response may keep its chunk framing, so each piece is seen as the server sent it.
                boolean keepFraming = endless && !NetworkConfig.stripsChunked();
                boolean chunkComplete = false;
                ResourceBudgets.FramingDisposition chunkFailure = null;
                while (true) {
                    String line = readLine(in);
                    if (line == null) { chunkFailure = ResourceBudgets.FramingDisposition.INCOMPLETE_CHUNKED; break; }
                    if (keepFraming) body.write(Bytes.bytes((line.endsWith("\r") ? line.substring(0, line.length() - 1) : line) + "\r\n"));
                    String sz = line.trim();
                    int semi = sz.indexOf(';');
                    if (semi >= 0) sz = sz.substring(0, semi);
                    String hex = sz.trim();
                    if (hex.isEmpty() || !isHexDigits(hex)) {
                        chunkFailure = ResourceBudgets.FramingDisposition.MALFORMED_FRAMING;
                        break;
                    }
                    long n;
                    try { n = Long.parseLong(hex, 16); }
                    catch (NumberFormatException e) {
                        chunkFailure = ResourceBudgets.FramingDisposition.MALFORMED_FRAMING;
                        break;
                    }
                    if (n < 0) {
                        chunkFailure = ResourceBudgets.FramingDisposition.MALFORMED_FRAMING;
                        break;
                    }
                    if (n == 0) {
                        String trailer;
                        long trailerBytes = 0;
                        boolean trailerOverflow = false;
                        boolean trailerEof = false;
                        while (true) {
                            trailer = readLine(in);
                            if (trailer == null) { trailerEof = true; break; }
                            if (trailer.trim().isEmpty()) break;
                            trailerBytes += trailer.length();
                            if (trailerBytes > MAX_TRAILER_BYTES) { trailerOverflow = true; break; }
                            if (keepFraming) {
                                String field = trailer.endsWith("\r")
                                        ? trailer.substring(0, trailer.length() - 1) : trailer;
                                body.write(Bytes.bytes(field + "\r\n"));
                            }
                        }
                        if (trailerOverflow) {
                            chunkFailure = ResourceBudgets.FramingDisposition.TRUNCATED_LIMIT;
                            if (framed != null) framed[0] = false;
                            break;
                        }
                        if (trailerEof) {
                            chunkFailure = ResourceBudgets.FramingDisposition.INCOMPLETE_CHUNKED;
                            if (framed != null) framed[0] = false;
                            break;
                        }
                        if (keepFraming) body.write(Bytes.bytes("\r\n"));
                        chunkComplete = true;
                        break;
                    }
                    // Never allocate from the server's chunk-size claim; stream the
                    // bytes that actually arrive through a small buffer.
                    long remaining = n;
                    boolean complete = true;
                    while (remaining > 0) {
                        int k = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                        if (k < 0) { complete = false; break; }
                        body.write(buf, 0, k);
                        remaining -= k;
                    }
                    if (!complete) {
                        chunkFailure = ResourceBudgets.FramingDisposition.INCOMPLETE_CHUNKED;
                        break;
                    }
                    String crlf = readLine(in);
                    if (crlf == null) {
                        chunkFailure = ResourceBudgets.FramingDisposition.INCOMPLETE_CHUNKED;
                        break;
                    }
                    if (!crlf.isEmpty() && !"\r".equals(crlf)) {
                        chunkFailure = ResourceBudgets.FramingDisposition.MALFORMED_FRAMING;
                        break;
                    }
                    if (keepFraming) body.write(Bytes.bytes("\r\n"));
                }
                if (chunkFailure != null || !chunkComplete) {
                    if (framed != null) framed[0] = false;
                    LAST_FRAMING.set(chunkFailure != null ? chunkFailure : ResourceBudgets.FramingDisposition.INCOMPLETE_CHUNKED);
                    LAST_FRAMING_DETAIL.set("Incomplete or malformed chunked response body; kept Transfer-Encoding without synthesizing Content-Length.");
                    return Bytes.concat(headBytes, body.toByteArray());
                }
                LAST_FRAMING.set(ResourceBudgets.FramingDisposition.COMPLETE);
                if (keepFraming) return Bytes.concat(headBytes, body.toByteArray());
                byte[] merged = Bytes.concat(headBytes, body.toByteArray());
                HttpMessage m = new HttpMessage(merged);
                m.removeHeader("Transfer-Encoding");
                m.setHeader("Content-Length", String.valueOf(body.size()));
                return m.raw();
            }

            if (cl != null) {
                long n;
                try { n = Long.parseLong(cl.trim()); } catch (Exception e) { n = -1L; }
                if (n >= 0) {
                    long remaining = n;
                    while (remaining > 0) {
                        int k = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                        if (k < 0) break;
                        body.write(buf, 0, k);
                        remaining -= k;
                    }
                    if (remaining > 0) {
                        if (framed != null) framed[0] = false;
                        LAST_FRAMING.set(ResourceBudgets.FramingDisposition.INCOMPLETE_EOF);
                        LAST_FRAMING_DETAIL.set("Response body ended at EOF before declared Content-Length (" + n + " bytes).");
                    } else {
                        LAST_FRAMING.set(ResourceBudgets.FramingDisposition.COMPLETE);
                    }
                    return Bytes.concat(headBytes, body.toByteArray());
                }
            }

            if (hasConflictingContentLength(clHeaders)) {
                LAST_FRAMING.set(ResourceBudgets.FramingDisposition.MALFORMED_FRAMING);
                LAST_FRAMING_DETAIL.set("Conflicting or malformed Content-Length headers; read to connection close.");
            } else {
                LAST_FRAMING.set(ResourceBudgets.FramingDisposition.CLOSE_DELIMITED);
            }
            try {
                int k;
                while ((k = in.read(buf)) > 0) body.write(buf, 0, k);
            } catch (SocketTimeoutException ignored) {
            }
            return Bytes.concat(headBytes, body.toByteArray());
        } catch (CappedBody.Full full) {
            // Past the limit the rest is left unread: the body is cut, the
            // connection is not used again, and the caller is told.
            if (framed != null) framed[0] = false;
            BODY_CUT.set(Boolean.TRUE);
            LAST_FRAMING.set(ResourceBudgets.FramingDisposition.TRUNCATED_LIMIT);
            LAST_FRAMING_DETAIL.set("Response body exceeded capture limit and was truncated.");
            return Bytes.concat(headBytes, body.toByteArray());
        }
    }

    /** The longest chunk-size line read: the size with any extensions. A longer one is an attack, not a message. */
    public static final int CHUNK_LINE_LIMIT = ResourceBudgets.CHUNK_LINE_LIMIT;

    /** The most a chunked trailer section may hold in all its lines together. */
    public static final int MAX_TRAILER_BYTES = ResourceBudgets.MAX_TRAILER_BYTES;

    /** Read one chunk-size or trailer line, refusing one longer than {@link #CHUNK_LINE_LIMIT}. */
    public static String readChunkLine(InputStream in) throws IOException { return readLine(in); }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == 10) break;
            if (b.size() >= CHUNK_LINE_LIMIT) throw new IOException("chunk-size line longer than " + CHUNK_LINE_LIMIT + " bytes");
            b.write(c);
        }
        if (c < 0 && b.size() == 0) return null;
        return Bytes.str(b.toByteArray());
    }

    /** The most of one message body that is kept; 0 for the default, which leaves room for several at once. */
    public static volatile long bodyLimitBytes = 0;

    public static long bodyLimit() {
        long set = bodyLimitBytes;
        // A sixteenth of the memory there is: a body is copied a few times on its way in.
        return set > 0 ? set : Math.min(256L << 20, Math.max(4L << 20, Runtime.getRuntime().maxMemory() / 16));
    }

    /** Set on the reading thread when the last body read was cut at the limit. */
    static final ThreadLocal<Boolean> BODY_CUT = new ThreadLocal<>();
    private static final ThreadLocal<ResourceBudgets.FramingDisposition> LAST_FRAMING = new ThreadLocal<>();
    private static final ThreadLocal<String> LAST_FRAMING_DETAIL = new ThreadLocal<>();

    /** A body buffer that stops at a limit; past it what fits is kept and {@link Full} is thrown. */
    public static final class CappedBody extends ByteArrayOutputStream {
        /** Thrown once the limit is reached. */
        public static final class Full extends RuntimeException {
            Full() { super("body larger than the limit", null, false, false); }
        }
        private final long limit;
        public CappedBody(long limit) { this.limit = limit; }
        @Override public synchronized void write(byte[] b, int off, int len) {
            if (count + (long) len > limit) {
                super.write(b, off, (int) Math.max(0, limit - count));
                throw new Full();
            }
            super.write(b, off, len);
        }
        @Override public synchronized void write(int b) {
            if (count + 1L > limit) throw new Full();
            super.write(b);
        }
    }

    /** Thrown by {@link #decodeBody} when the decoded body would be longer than the limit it was given. */
    public static final class BodyTooLarge extends IOException {
        public BodyTooLarge() { super("the decoded body is over the limit"); }
        @Override public synchronized Throwable fillInStackTrace() { return this; }   // an expected outcome, not worth a trace
    }

    /**
     * The body with its Content-Encoding undone: gzip, deflate (with or without the zlib wrapper), brotli,
     * and several of them stacked, last applied first undone. Reading stops at {@code max} decoded bytes, so
     * a small body that expands enormously cannot use up memory.
     *
     * @return the plain body, or null when there is nothing to undo or an encoding is not one known here
     * @throws BodyTooLarge when the decoded body is longer than {@code max}
     * @throws IOException  when the body does not decode
     */
    public static byte[] decodeBody(String contentEncoding, byte[] body, int max) throws IOException {
        if (contentEncoding == null || body == null) return null;
        if (max <= 0) throw new BodyTooLarge();
        List<String> encodings = new ArrayList<>();
        for (String part : contentEncoding.split(",")) {
            String e = part.strip().toLowerCase(Locale.ROOT);
            if (!e.isEmpty() && !e.equals("identity")) encodings.add(e);
            if (encodings.size() > ResourceBudgets.MAX_ENCODING_LAYERS) throw new BodyTooLarge();
        }
        if (encodings.isEmpty()) return null;
        byte[] now = body;
        for (int i = encodings.size() - 1; i >= 0; i--) {
            switch (encodings.get(i)) {
                case "gzip", "x-gzip" -> now = readAll(new GZIPInputStream(new ByteArrayInputStream(now)), max);
                case "deflate" -> {
                    try {
                        now = readAll(new InflaterInputStream(new ByteArrayInputStream(now)), max);
                    } catch (BodyTooLarge e) {
                        throw e;
                    } catch (IOException zlibFailed) {
                        // Some servers send the raw stream, without the zlib wrapper that the standard asks for.
                        Inflater raw = new Inflater(true);
                        try { now = readAll(new InflaterInputStream(new ByteArrayInputStream(now), raw), max); }
                        finally { raw.end(); }
                    }
                }
                case "br" -> now = readAll(new org.brotli.dec.BrotliInputStream(new ByteArrayInputStream(now)), max);
                default -> { return null; }
            }
        }
        return now;
    }

    /**
     * Decoded bytes held by every unpacking under way, together. One body may unpack to the limit,
     * but many at once could each do so: a hostile site can send a page full of small bodies that each
     * unpack to the limit, and the memory is gone. So they share one limit's worth between them.
     */
    private static final java.util.concurrent.atomic.AtomicLong UNPACKING = new java.util.concurrent.atomic.AtomicLong();

    /** Decoded bytes held by unpackings under way now. */
    static long unpackingNow() { return UNPACKING.get(); }

    /**
     * All of a stream, or a BodyTooLarge when it holds more than {@code max} bytes, or when it would take
     * the bodies being unpacked at the same moment past the shared limit. Either way the caller keeps the
     * body as it was received.
     */
    static byte[] readAll(InputStream in, int max) throws IOException {
        long held = 0;
        try (in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int k;
            while ((k = in.read(buf)) > 0) {
                if ((long) out.size() + k > max) throw new BodyTooLarge();
                held += k;
                if (UNPACKING.addAndGet(k) > unpackLimit()) throw new BodyTooLarge();
                out.write(buf, 0, k);
            }
            return out.toByteArray();
        } finally {
            UNPACKING.addAndGet(-held);
        }
    }

    /** The most a compressed body is unpacked to; the default leaves room for several at once. */
    public static volatile long unpackLimitBytes = 0;

    public static long unpackLimit() {
        long set = unpackLimitBytes;
        return set > 0 ? set : Math.min(512L << 20, Math.max(16L << 20, Runtime.getRuntime().maxMemory() / 8));
    }

    /** Replace a compressed body with its plaintext, dropping the header. Past the limit it is left as it was received. */
    public static void unpack(HttpMessage m) {
        String ce = m.header("Content-Encoding");
        if (ce == null || m.body().length == 0) return;
        try {
            // A small body can unpack to any size its sender likes.
            byte[] plain = decodeBody(ce, m.body(), (int) Math.min(unpackLimit(), Integer.MAX_VALUE));
            if (plain == null) return;
            m.removeHeader("Content-Encoding");
            m.setBody(plain);
            m.setHeader("Content-Length", String.valueOf(plain.length));
        } catch (Exception | LinkageError e) {
            // A body that will not decode stays as received; trace it rather
            // than dropping the failure silently. LinkageError covers a
            // missing decoder jar, which must not kill the calling thread.
            Debug.log("could not decode " + ce.trim().toLowerCase(Locale.ROOT) + " body: " + e);
        }
    }
}
