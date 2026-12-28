package opensuite.core;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Locale;

/**
 * The HTTP/2 send path. Rather than hand-roll HPACK and framing, this delegates
 * to the JDK's own HTTP client, which negotiates HTTP/2 over ALPN and falls back
 * to HTTP/1.1 under {@link HttpMode#AUTO}. Our raw {@link HttpMessage} is
 * translated into a JDK request and the response translated back, so the rest of
 * the suite sees the same model it always has.
 *
 * <p>Known limitation: because HTTP/2 is binary and the JDK manages the header
 * block, this path is not byte-exact the way the HTTP/1.x socket path is, and it
 * does not expose raw HTTP/2 frame editing. Raw HTTP/1.x stays the default.
 */
public final class Http2Client {

    private Http2Client() {}

    // The JDK exposes decoded response headers before the body stream. This
    // callback cannot measure a wire byte or the instant a stream was written.
    private static HttpResponse.BodyHandler<java.io.InputStream> timedHeaders(HttpClient.Result result, long dispatchNanos) {
        var stream = HttpResponse.BodyHandlers.ofInputStream();
        return info -> {
            result.headersMillis = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - dispatchNanos);
            result.responseProtocol = info.version() == java.net.http.HttpClient.Version.HTTP_2 ? "HTTP/2" : "HTTP/1.1";
            return stream.apply(info);
        };
    }

    static {
        // Let us pass headers the JDK normally reserves; it still manages framing.
        try {
            System.setProperty("jdk.httpclient.allowRestrictedHeaders",
                    "host,content-length,connection,upgrade,transfer-encoding");
        } catch (Exception ignored) {}
    }

    private static volatile java.net.http.HttpClient shared;
    private static volatile String sharedPolicyKey;
    private static final java.util.concurrent.atomic.AtomicLong H2_EPOCH = new java.util.concurrent.atomic.AtomicLong();

    /** Invalidates and shuts down any pooled shared HTTP/2 transport after policy changes. */
    public static void resetShared() {
        H2_EPOCH.incrementAndGet();
        java.net.http.HttpClient prev;
        synchronized (Http2Client.class) {
            prev = shared;
            shared = null;
            sharedPolicyKey = null;
        }
        if (prev != null) {
            try { prev.shutdown(); } catch (Exception ignored) {}
        }
    }

    /** Closes a response body that has sent nothing for the read timeout; one thread for every send. */
    private static final java.util.concurrent.ScheduledThreadPoolExecutor READ_TIMER = readTimer();

    private static java.util.concurrent.ScheduledThreadPoolExecutor readTimer() {
        java.util.concurrent.ScheduledThreadPoolExecutor timer = new java.util.concurrent.ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "http2-read-timeout");
            t.setDaemon(true);
            return t;
        });
        // One timeout is set and cancelled per read; a cancelled one leaves the queue at once
        // rather than when it would have fired, or a large body would leave thousands behind.
        timer.setRemoveOnCancelPolicy(true);
        return timer;
    }

    private static java.net.http.HttpClient client(HttpClient.Options opt, String host, boolean dedicated) throws Exception {
        // Without connection reuse every send gets a client, and so connections, of its own.
        // So does a host whose TLS is verified or that is shown a client certificate (Settings > Network > TLS).
        if (dedicated) return build(opt, host);
        String policyKey = NetworkConfig.globalHttp2PolicyKey(opt.connectTimeoutMs) + "|" + H2_EPOCH.get();
        java.net.http.HttpClient cur = shared;
        if (cur != null && policyKey.equals(sharedPolicyKey)) return cur;
        java.net.http.HttpClient retired = null;
        synchronized (Http2Client.class) {
            if (shared == null || !policyKey.equals(sharedPolicyKey)) {
                retired = shared;
                shared = build(opt, null);
                sharedPolicyKey = policyKey;
            }
            cur = shared;
        }
        if (retired != null) {
            try { retired.shutdown(); } catch (Exception ignored) {}
        }
        return cur;
    }

    private static java.net.http.HttpClient build(HttpClient.Options opt, String host) throws Exception {
        boolean verify = NetworkConfig.verifies();
        SSLContext ssl = NetworkConfig.context(host);
        return java.net.http.HttpClient.newBuilder()
                .version(java.net.http.HttpClient.Version.HTTP_2)
                .followRedirects(java.net.http.HttpClient.Redirect.NEVER)
                .proxy(java.net.http.HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofMillis(Math.max(1000, opt.connectTimeoutMs)))
                .sslContext(ssl)
                .sslParameters(NetworkConfig.sslParameters(verify))
                .build();
    }

    public static HttpClient.Result send(HttpService svc, HttpMessage req, HttpClient.Options opt) {
        if (opt == null) opt = new HttpClient.Options();
        String refused = HttpClient.refusedReason(svc, req);
        if (refused != null) {
            HttpClient.Result denied = new HttpClient.Result();
            denied.error = refused;
            return denied;
        }
        if (HttpClient.rerouted(svc, opt)) {
            HttpClient.Options h1Opt = HttpClient.copyOptions(opt);
            h1Opt.mode = HttpMode.HTTP_1;
            HttpClient.Result viaH1 = new HttpClient().send(svc, req, h1Opt);
            if (viaH1.ok() && (viaH1.note == null || viaH1.note.isEmpty())) {
                viaH1.note = "Sent as HTTP/1: HTTP/2 is not used through an upstream proxy, the SOCKS proxy or a DNS override.";
            }
            return viaH1;
        }
        HttpClient.Result r = new HttpClient.Result();
        long t0 = System.nanoTime();
        boolean dedicated = false;
        java.net.http.HttpClient transport = null;
        try {
            String scheme = svc.secure() ? "https" : "http";
            String authority = svc.defaultPort() ? svc.host() : svc.host() + ":" + svc.port();
            String pq = req.path() + (req.query().isEmpty() ? "" : "?" + req.query());
            if (pq.isEmpty()) pq = "/";
            URI uri = URI.create(scheme + "://" + authority + pq);

            java.net.http.HttpClient.Version ver = opt.mode == HttpMode.HTTP_1
                    ? java.net.http.HttpClient.Version.HTTP_1_1
                    : java.net.http.HttpClient.Version.HTTP_2;

            byte[] body = req.body();
            HttpRequest.Builder b = HttpRequest.newBuilder(uri)
                    .version(ver)
                    .timeout(Duration.ofMillis(Math.max(1000, opt.readTimeoutMs)));
            String method = req.method().isEmpty() ? "GET" : req.method();
            b.method(method, body.length > 0
                    ? HttpRequest.BodyPublishers.ofByteArray(body)
                    : HttpRequest.BodyPublishers.noBody());

            for (String line : req.headerLines()) {
                int c = line.indexOf(':');
                if (c < 0) continue;
                String n = line.substring(0, c).trim();
                String v = line.substring(c + 1).trim();
                String nl = n.toLowerCase(Locale.ROOT);
                // The JDK owns these; passing them risks a conflict or is disallowed.
                if (nl.equals("connection") && !opt.h2StripConnection) {
                    try { b.header(n, v); } catch (Exception ignored) {}
                    continue;
                }
                if (nl.isEmpty() || nl.charAt(0) == ':' || nl.equals("content-length")
                        || nl.equals("transfer-encoding") || nl.equals("connection")
                        || nl.equals("upgrade") || nl.equals("keep-alive") || nl.equals("host")) continue;
                try { b.header(n, v); } catch (Exception ignored) {}
            }

            dedicated = !opt.h2Reuse || NetworkConfig.special(svc.host());
            transport = client(opt, svc.host(), dedicated);
            HttpResponse<java.io.InputStream> resp = transport.send(b.build(), timedHeaders(r, System.nanoTime()));
            // The body is read up to the same limit as over HTTP/1, never all of whatever the server sends.
            HttpClient.CappedBody got = new HttpClient.CappedBody(HttpClient.bodyLimit());
            boolean cut = false;
            // The request timeout above ends once the headers are in, and the body stream has no timeout
            // of its own: a server that stops sending part way would hold this thread for good. Each read
            // is given the read timeout, as a socket read is over HTTP/1, and the stream is closed past it.
            java.util.concurrent.atomic.AtomicBoolean quiet = new java.util.concurrent.atomic.AtomicBoolean();
            try (java.io.InputStream in = resp.body()) {
                byte[] buf = new byte[8192];
                int k;
                while (true) {
                    java.util.concurrent.ScheduledFuture<?> giveUp = opt.readTimeoutMs <= 0 || opt.readTimeoutMs == Integer.MAX_VALUE ? null
                            : READ_TIMER.schedule(() -> {
                                quiet.set(true);
                                try { in.close(); } catch (java.io.IOException ignored) {}
                            }, opt.readTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
                    try { k = in.read(buf); }
                    finally { if (giveUp != null) giveUp.cancel(false); }
                    if (k <= 0) break;
                    got.write(buf, 0, k);
                }
            } catch (HttpClient.CappedBody.Full full) {
                cut = true;
            } catch (java.io.IOException e) {
                if (!quiet.get()) throw e;
            }
            if (quiet.get()) throw new java.net.http.HttpTimeoutException("timeout");

            StringBuilder sb = new StringBuilder();
            String verStr = resp.version() == java.net.http.HttpClient.Version.HTTP_2 ? "HTTP/2" : "HTTP/1.1";
            sb.append(verStr).append(' ').append(resp.statusCode()).append("\r\n");
            int headerCount = 0;
            for (var entry : resp.headers().map().entrySet()) {
                String k = entry.getKey();
                if (k == null || k.isEmpty() || k.charAt(0) == ':') continue;
                for (String v : entry.getValue()) {
                    headerCount++;
                    if (headerCount > ResourceBudgets.MAX_HTTP_HEADER_COUNT) {
                        throw new java.io.IOException("HTTP/2 response header field count exceeds "
                                + ResourceBudgets.MAX_HTTP_HEADER_COUNT);
                    }
                    sb.append(k).append(": ").append(v).append("\r\n");
                    if (sb.length() > ResourceBudgets.MAX_HTTP_HEADER_BYTES) {
                        throw new java.io.IOException("HTTP/2 response header section exceeds "
                                + ResourceBudgets.MAX_HTTP_HEADER_BYTES + " bytes");
                    }
                }
            }
            sb.append("\r\n");
            HttpMessage out = new HttpMessage(Bytes.concat(Bytes.bytes(sb.toString()), got.toByteArray()));
            if (opt.unpackGzip) HttpClient.unpack(out);
            if (cut) {
                r.framingDisposition = ResourceBudgets.FramingDisposition.TRUNCATED_LIMIT;
                r.framingDetail = "The HTTP/2 response body exceeded " + (HttpClient.bodyLimit() >> 20) + " MB and was truncated.";
                r.note = "The response body was larger than " + (HttpClient.bodyLimit() >> 20) + " MB; only the first " + (HttpClient.bodyLimit() >> 20) + " MB were kept.";
            } else {
                int sc = resp.statusCode();
                r.framingDisposition = ("HEAD".equalsIgnoreCase(req.method())
                        || sc == 204 || sc == 304 || (sc >= 100 && sc < 200))
                        ? ResourceBudgets.FramingDisposition.BODILESS
                        : ResourceBudgets.FramingDisposition.COMPLETE;
            }
            r.response = out;
            try { r.remoteIp = NetworkConfig.resolve(svc.host()).getHostAddress(); } catch (Exception ignored) {}
        } catch (Exception e) {
            r.error = e.getMessage() == null ? e.toString() : e.getMessage();
            r.framingDisposition = ResourceBudgets.FramingDisposition.MALFORMED_FRAMING;
        } finally {
            if (dedicated && transport != null) transport.shutdown();
        }
        r.millis = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        return r;
    }
}
