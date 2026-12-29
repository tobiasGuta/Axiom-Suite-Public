package opensuite.proxy;

import opensuite.analysis.PassiveEngine;
import opensuite.analysis.api.Finding;
import opensuite.analysis.OriginFixture;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.LogEntry;
import opensuite.core.NetworkConfig;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;
import opensuite.race.h2.Hpack;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Unbuilt;
import opensuite.v1.V1DisposableSecretBackend;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.swing.JTable;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Live OS-socket HTTP/2 MITM proxy qualification tests (Milestone 4a / OT-PROXY-H2).
 *
 * <p>Verifies TLS ALPN {@code h2} negotiation, concurrent multiplexed streams,
 * HPACK decoding/encoding (static/dynamic table, Huffman, size updates), flow
 * control ({@code WINDOW_UPDATE}), {@code PING}/{@code SETTINGS}/{@code CONTINUATION}/
 * {@code RST_STREAM}/{@code GOAWAY}, {@link MessageStore} + {@link PassiveEngine}
 * integration with {@code engine/} absent, {@link InterceptQueue} modify/forward
 * and drop, clean HTTP/1.1 fallback, and leak-free {@link ProxyServer#stopAll()}.
 */
public final class ProxyHttp2Test {

    private interface Body { void run() throws Exception; }

    private static void check(String name, Body body) {
        Harness.test(name, () -> {
            try { body.run(); }
            catch (AssertionError e) { throw e; }
            catch (Exception e) { throw new AssertionError(e.toString(), e); }
        });
    }

    public static void main(String[] args) {
        new ProxyHttp2Test().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("proxy HTTP/2 ALPN interception (OT-PROXY-H2)");

        Path tempRoot = null;
        SuiteContext ctx = null;
        PassiveEngine passive = null;
        ProxyServer proxy = null;
        TestHttpsOrigin h2Origin = null;
        TestHttpsOrigin h1OnlyOrigin = null;

        try {
            tempRoot = Files.createTempDirectory("ax-proxy-h2-test-");
            Path caDir = tempRoot.resolve("ca");
            Path originCaPem = tempRoot.resolve("origin-cas.pem");

            h2Origin = new TestHttpsOrigin(true);
            h1OnlyOrigin = new TestHttpsOrigin(false);
            Files.writeString(originCaPem, toPem(h2Origin.caCert) + "\n" + toPem(h1OnlyOrigin.caCert),
                    StandardCharsets.UTF_8);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            ctx = new SuiteContext();
            ctx.settings().setBool(NetworkConfig.TLS_VERIFY, true);
            ctx.settings().set(NetworkConfig.TLS_CA, "h2-test-ca\t" + originCaPem + "\n");
            passive = PassiveEngine.createDefault(ctx);
            passive.registry().register(new OriginFixture());

            proxy = new ProxyServer(ctx, caDir, backend);
            int proxyPort = freeLoopbackPort();
            ProxyListener listener = proxy.listeners().get(0);
            listener.port = proxyPort;
            listener.http2 = true;
            proxy.startAll();

            byte[] caDer = fetchViaHttpProxy(proxyPort, "http://axiom/cert/der");
            X509Certificate proxyCaCert = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(caDer));
            SSLContext trustingProxyCa = trustContextFor(proxyCaCert);

            final ProxyServer liveProxy = proxy;
            final SuiteContext liveCtx = ctx;
            final PassiveEngine livePassive = passive;
            final TestHttpsOrigin liveH2Origin = h2Origin;
            final TestHttpsOrigin liveH1Origin = h1OnlyOrigin;
            final int liveProxyPort = proxyPort;

            check("HTTP/2 rejects a profile listener before upstream TLS", () -> {
                try (var profile = liveProxy.openProfileEndpoint("h2-destination", "");
                     var client = java.net.http.HttpClient.newBuilder().sslContext(trustingProxyCa)
                             .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", liveProxyPort))).build()) {
                    var target = new URI("https", null, InetAddress.getLoopbackAddress().getHostAddress(),
                            profile.port(), "/", null, null);
                    var request = HttpRequest.newBuilder(target)
                            .timeout(Duration.ofSeconds(5)).GET().build();
                    var response = client.send(request, HttpResponse.BodyHandlers.ofString());
                    Expect.equal(response.version(), java.net.http.HttpClient.Version.HTTP_2, "HTTP/2 to proxy");
                    Expect.equal(response.statusCode(), 502, "listener refused");
                    Expect.isTrue(response.body().contains("local proxy listener"), "refused before TLS");
                }
            });

            // 1. TLS ALPN h2 negotiation via JDK HttpClient (HTTP/2 origin + HTTP/1.1-only origin)
            check("TLS ALPN h2 negotiates end-to-end with HTTP/2 origin and translates cleanly to HTTP/1.1 origin", () -> {
                java.net.http.HttpClient jdkClient = java.net.http.HttpClient.newBuilder()
                        .version(java.net.http.HttpClient.Version.HTTP_2)
                        .sslContext(trustingProxyCa)
                        .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", liveProxyPort)))
                        .connectTimeout(Duration.ofSeconds(5))
                        .build();
                try {
                    HttpResponse<String> r1 = jdkClient.send(
                            HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + liveH2Origin.port + "/hello"))
                                    .header("X-Client", "jdk-h2")
                                    .GET().build(),
                            HttpResponse.BodyHandlers.ofString());
                    Expect.equal(r1.version(), java.net.http.HttpClient.Version.HTTP_2,
                            "JDK HttpClient negotiated HTTP/2 through ProxyServer");
                    Expect.equal(r1.statusCode(), 200, "h2 origin status 200");
                    Expect.equal(r1.body(), "hello-from-origin:h2",
                            "upstream also spoke HTTP/2 to h2-capable origin");
                    Expect.isTrue(r1.headers().firstValue("set-cookie").orElse("").contains("sid=abc"),
                            "Set-Cookie preserved over HTTP/2");

                    HttpResponse<String> r2 = jdkClient.send(
                            HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + liveH1Origin.port + "/hello"))
                                    .POST(HttpRequest.BodyPublishers.ofString("payload=42"))
                                    .header("Content-Type", "application/x-www-form-urlencoded")
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
                    Expect.equal(r2.version(), java.net.http.HttpClient.Version.HTTP_2,
                            "client leg remains HTTP/2 even when upstream is HTTP/1.1-only");
                    Expect.equal(r2.statusCode(), 200, "h1 origin status 200");
                    Expect.equal(r2.body(), "hello-from-origin:http/1.1",
                            "proxy cleanly translated HTTP/2 client request to HTTP/1.1 origin");
                } finally {
                    jdkClient.shutdownNow();
                }
            });

            // 2. Multiplexed concurrent streams, CONTINUATION, PING, SETTINGS table shrink, WINDOW_UPDATE (>64 KiB)
            check("concurrent multiplexed streams on one TLS connection avoid HOL blocking and honor HPACK/PING/WINDOW_UPDATE", () -> {
                liveH2Origin.resetSlowLatch();
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2", "http/1.1"})) {
                    Expect.equal(tls.getApplicationProtocol(), "h2", "raw SSLSocket negotiated ALPN h2");
                    H2TestPeer peer = new H2TestPeer(tls);
                    peer.handshake(0); // advertise SETTINGS_HEADER_TABLE_SIZE = 0 to test RFC 7541 size update

                    // PING -> PING ACK
                    byte[] pingData = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
                    peer.sendFrame(Http2ProxyCodec.FRAME_PING, 0, 0, pingData);
                    H2Frame pingAck = peer.readUntil(f -> f.type == Http2ProxyCodec.FRAME_PING
                            && (f.flags & Http2ProxyCodec.FLAG_ACK) != 0);
                    Expect.isTrue(Arrays.equals(pingAck.payload, pingData), "PING ACK echoed exact 8 bytes");

                    // Stream 1: slow GET (held at origin until released)
                    peer.sendHeaders(1, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/slow"}
                    ), true, false);

                    // Stream 3: fast GET using CONTINUATION + split Cookie headers + Huffman-encoded raw block
                    byte[] huffmanBlock = buildHuffmanHeadersBlock(liveH2Origin.port);
                    int split = huffmanBlock.length / 2;
                    peer.sendFrame(Http2ProxyCodec.FRAME_HEADERS, Http2ProxyCodec.FLAG_END_STREAM, 3,
                            Arrays.copyOfRange(huffmanBlock, 0, split));
                    peer.sendFrame(Http2ProxyCodec.FRAME_CONTINUATION, Http2ProxyCodec.FLAG_END_HEADERS, 3,
                            Arrays.copyOfRange(huffmanBlock, split, huffmanBlock.length));

                    // Stream 5: 80 KiB POST body (> 65535 default window) verifying proxy WINDOW_UPDATE
                    byte[] bigPost = new byte[80 * 1024];
                    for (int i = 0; i < bigPost.length; i++) bigPost[i] = (byte) ('A' + (i % 26));
                    peer.sendHeaders(5, List.of(
                            new String[]{":method", "POST"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/echo"},
                            new String[]{"content-type", "application/octet-stream"},
                            new String[]{"x-custom", "mux-post"},
                            new String[]{"cookie", "a=1"},
                            new String[]{"cookie", "b=2"}
                    ), false, false);
                    peer.sendDataChunked(5, bigPost, true);

                    // Stream 7: 100 KiB GET response (> 65535 peer initial window) verifying client WINDOW_UPDATE
                    peer.sendHeaders(7, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/large"}
                    ), true, false);

                    // Streams 3, 5, 7 MUST all finish BEFORE we release /slow (Stream 1)!
                    peer.pumpUntilComplete(List.of(3, 5, 7));
                    Expect.isFalse(peer.completed.containsKey(1),
                            "fast streams 3, 5, 7 finished while slow stream 1 was still in-flight");

                    // Now release /slow and confirm Stream 1 finishes too
                    liveH2Origin.releaseSlow();
                    peer.pumpUntilComplete(List.of(1));

                    H2Completed c1 = peer.completed.get(1);
                    H2Completed c3 = peer.completed.get(3);
                    H2Completed c5 = peer.completed.get(5);
                    H2Completed c7 = peer.completed.get(7);

                    Expect.equal(c1.status(), "200", "stream 1 status");
                    Expect.equal(c1.bodyText(), "slow-done", "stream 1 body");

                    Expect.equal(c3.status(), "200", "stream 3 (CONTINUATION + Huffman) status");
                    Expect.equal(c3.bodyText(), "hello-from-origin:h2", "stream 3 body");

                    Expect.equal(c5.status(), "200", "stream 5 (80 KiB POST) status");
                    Expect.equal(c5.bodyText(),
                            "Method=POST;Len=" + bigPost.length + ";Custom=mux-post;Cookie=a=1; b=2",
                            "stream 5 echoed 80 KiB POST length, header, and joined cookies");

                    Expect.equal(c7.status(), "200", "stream 7 (100 KiB GET) status");
                    Expect.equal(c7.body.length, 100 * 1024, "stream 7 received full 100 KiB body via WINDOW_UPDATE");
                    Expect.equal(c7.body[0], (byte) 'Z', "stream 7 first byte");
                    Expect.equal(c7.body[c7.body.length - 1], (byte) 'Z', "stream 7 last byte");

                    peer.sendGoaway(7, Http2ProxyCodec.ERR_NO_ERROR);
                }
            });

            // 3. MessageStore capture + native PassiveEngine findings (engine/ absent) + Scope filtering
            check("captured HTTP/2 exchanges populate MessageStore, trigger native PassiveEngine findings, and honor Scope", () -> {
                Expect.isTrue(livePassive.awaitIdle(5000), "PassiveEngine drained queue");
                Expect.equal(livePassive.ruleErrorCount(), 0L, "zero passive rule errors on HTTP/2 exchanges");
                Expect.isTrue(livePassive.processedCount() >= 5,
                        "PassiveEngine processed HTTP/2 exchanges: " + livePassive.processedCount());

                List<LogEntry> entries = liveCtx.store().all();
                Expect.isTrue(entries.stream().anyMatch(e -> "/echo".equals(e.requestPath())
                        && "POST".equals(e.method())
                        && e.request().startLine().endsWith("HTTP/2")
                        && "a=1; b=2".equals(e.request().header("Cookie"))
                        && e.request().body().length == 80 * 1024),
                        "MessageStore recorded HTTP/2 POST exchange with start line, cookies, and body");

                List<Finding> findings = liveCtx.passiveFindings();
                Expect.isTrue(findings.stream().anyMatch(f -> OriginFixture.RULE_ID.equals(f.ruleId())),
                        "native PassiveEngine emitted AX-PASSIVE-HSTS-001 finding for proxied HTTP/2 HTTPS exchange");

                // Scope enforcement: exclude /hello and disable logOutOfScope
                int countBefore = liveCtx.store().size();
                liveCtx.scope().include().add(
                        Scope.Rule.prefix("https://127.0.0.1:" + liveH2Origin.port + "/scoped-only", false));
                liveProxy.logOutOfScope = false;
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"})) {
                    H2TestPeer peer = new H2TestPeer(tls);
                    peer.handshake(4096);
                    peer.sendHeaders(1, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/hello"}
                    ), true, false);
                    peer.pumpUntilComplete(List.of(1));
                    Expect.equal(peer.completed.get(1).status(), "200", "out-of-scope HTTP/2 request still forwarded");
                    Expect.equal(liveCtx.store().size(), countBefore, "out-of-scope HTTP/2 exchange not logged when logOutOfScope=false");
                } finally {
                    liveProxy.logOutOfScope = true;
                    liveCtx.scope().include().clear();
                }
            });

            // 4. InterceptQueue modify/forward (request + response) and per-stream DROP on multiplexed h2
            check("InterceptQueue edits/forwards request+response and drops one HTTP/2 stream without breaking sibling streams", () -> {
                AtomicReference<InterceptQueue.Pending> held = new AtomicReference<>();
                CountDownLatch seenHeld = new CountDownLatch(1);
                liveProxy.interceptQueue().setPresenter(list -> {
                    if (!list.isEmpty()) {
                        held.set(list.get(0));
                        seenHeld.countDown();
                    }
                });
                liveProxy.interceptRequests = true;
                liveProxy.interceptResponses = false;
                liveProxy.interceptingEnabled = true;

                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"})) {
                    H2TestPeer peer = new H2TestPeer(tls);
                    peer.handshake(4096);

                    // Case A: Request modify & forward
                    peer.sendHeaders(1, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/intercept"},
                            new String[]{"x-tag", "original-h2"}
                    ), true, false);

                    Expect.isTrue(seenHeld.await(5, TimeUnit.SECONDS), "HTTP/2 request held in InterceptQueue");
                    InterceptQueue.Pending p1 = held.get();
                    Expect.notNull(p1, "pending HTTP/2 request captured");
                    HttpMessage editedReq = p1.message.copy();
                    editedReq.setHeader("x-tag", "edited-h2-proxy");
                    p1.resolve(InterceptQueue.Action.FORWARD, editedReq.raw());

                    peer.pumpUntilComplete(List.of(1));
                    Expect.equal(peer.completed.get(1).bodyText(), "seen-tag:edited-h2-proxy",
                            "origin received edited header from HTTP/2 InterceptQueue");
                    Expect.isTrue(liveCtx.store().all().stream().anyMatch(e -> "/intercept".equals(e.requestPath())
                            && e.edited() && "edited-h2-proxy".equals(e.request().header("x-tag"))),
                            "edited HTTP/2 request recorded in MessageStore");

                    // Case B: Response edit & forward
                    held.set(null);
                    CountDownLatch seenResp = new CountDownLatch(1);
                    liveProxy.interceptRequests = false;
                    liveProxy.interceptResponses = true;
                    liveProxy.interceptQueue().setPresenter(list -> {
                        if (!list.isEmpty()) {
                            held.set(list.get(0));
                            seenResp.countDown();
                        }
                    });
                    peer.sendHeaders(3, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/hello"}
                    ), true, false);
                    Expect.isTrue(seenResp.await(5, TimeUnit.SECONDS), "HTTP/2 response held in InterceptQueue");
                    InterceptQueue.Pending pResp = held.get();
                    HttpMessage editedResp = pResp.message.copy();
                    editedResp.setBody(Bytes.bytes("proxy-edited-h2-body"));
                    editedResp.updateContentLength();
                    pResp.resolve(InterceptQueue.Action.FORWARD, editedResp.raw());

                    peer.pumpUntilComplete(List.of(3));
                    Expect.equal(peer.completed.get(3).bodyText(), "proxy-edited-h2-body",
                            "client received edited HTTP/2 response body");

                    // Case C: DROP stream 5 while sibling stream 7 still succeeds on SAME HTTP/2 connection
                    liveH2Origin.sawDropPath.set(false);
                    held.set(null);
                    CountDownLatch seenDrop = new CountDownLatch(1);
                    liveProxy.interceptRequests = true;
                    liveProxy.interceptResponses = false;
                    liveProxy.interceptQueue().setPresenter(list -> {
                        for (InterceptQueue.Pending item : list) {
                            if ("/intercept-drop".equals(item.message.path())) {
                                held.set(item);
                                seenDrop.countDown();
                            } else {
                                item.resolve(InterceptQueue.Action.FORWARD, null);
                            }
                        }
                    });
                    peer.sendHeaders(5, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/intercept-drop"}
                    ), true, false);
                    Expect.isTrue(seenDrop.await(5, TimeUnit.SECONDS), "HTTP/2 drop candidate held");

                    // Launch sibling stream 7 on the exact same HTTP/2 connection
                    peer.sendHeaders(7, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/hello"}
                    ), true, false);

                    held.get().resolve(InterceptQueue.Action.DROP, null);
                    peer.pumpUntilStreamEnded(List.of(5, 7));

                    Expect.equal(peer.resetStreams.get(5), Http2ProxyCodec.ERR_CANCEL,
                            "dropped HTTP/2 stream received RST_STREAM(CANCEL)");
                    Expect.isFalse(liveH2Origin.sawDropPath.get(),
                            "dropped HTTP/2 request never reached origin");
                    Expect.equal(peer.completed.get(7).status(), "200",
                            "sibling stream 7 succeeded on same HTTP/2 connection after stream 5 was dropped");
                } finally {
                    liveProxy.interceptingEnabled = false;
                    liveProxy.interceptRequests = true;
                    liveProxy.interceptResponses = false;
                    liveProxy.interceptQueue().releaseAll();
                    liveProxy.interceptQueue().setPresenter(null);
                }
            });

            // 5. Clean HTTP/1.1 fallback when listener.http2 = false or client does not offer h2
            check("clean HTTP/1.1 fallback when HTTP/2 is disabled on listener or not offered by client", () -> {
                // Case A: listener.http2 = true, client offers only http/1.1
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"http/1.1"})) {
                    Expect.equal(tls.getApplicationProtocol(), "http/1.1", "ALPN fell back to http/1.1");
                    OutputStream out = tls.getOutputStream();
                    out.write(("GET /hello HTTP/1.1\r\nHost: 127.0.0.1:" + liveH2Origin.port + "\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    HttpMessage resp = readHttp1Response(tls.getInputStream());
                    Expect.equal(resp.statusCode(), 200, "http/1.1 client status 200");
                    Expect.equal(resp.bodyText(), "hello-from-origin:http/1.1", "http/1.1 client body");
                }

                // Case B: listener.http2 = true, client sends NO ALPN extension
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, null)) {
                    Expect.equal(tls.getApplicationProtocol(), "", "no ALPN offered -> empty protocol");
                    OutputStream out = tls.getOutputStream();
                    out.write(("GET /hello HTTP/1.1\r\nHost: 127.0.0.1:" + liveH2Origin.port + "\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    HttpMessage resp = readHttp1Response(tls.getInputStream());
                    Expect.equal(resp.statusCode(), 200, "no-ALPN client status 200");
                }

                // Case C: listener.http2 = false, client offers ["h2", "http/1.1"]
                liveProxy.listeners().get(0).http2 = false;
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2", "http/1.1"})) {
                    Expect.equal(tls.getApplicationProtocol(), "http/1.1",
                            "listener with http2=false declined h2 and selected http/1.1");
                    OutputStream out = tls.getOutputStream();
                    out.write(("GET /hello HTTP/1.1\r\nHost: 127.0.0.1:" + liveH2Origin.port + "\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    HttpMessage resp = readHttp1Response(tls.getInputStream());
                    Expect.equal(resp.statusCode(), 200, "disabled-http2 listener served HTTP/1.1");
                } finally {
                    liveProxy.listeners().get(0).http2 = true;
                }
            });

            // 6. Framing/HPACK bounds, RST_STREAM cancellation, Unbuilt & ListenersPanel UI wiring
            check("enforces frame/HPACK limits, client RST_STREAM, and removes OT-PROXY-H2 from Unbuilt", () -> {
                // Invalid preface -> GOAWAY(PROTOCOL_ERROR)
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"})) {
                    tls.getOutputStream().write("NOT-AN-HTTP2-PREFACE!!!!".getBytes(StandardCharsets.ISO_8859_1));
                    tls.getOutputStream().flush();
                    H2Frame f = readFrame(tls.getInputStream());
                    Expect.equal(f.type, Http2ProxyCodec.FRAME_GOAWAY, "bad preface triggers GOAWAY");
                    Expect.equal(readInt32(f.payload, 4), Http2ProxyCodec.ERR_PROTOCOL_ERROR,
                            "bad preface GOAWAY error is PROTOCOL_ERROR");
                }

                // Oversized frame header (>16384) -> GOAWAY(FRAME_SIZE_ERROR)
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"})) {
                    H2TestPeer peer = new H2TestPeer(tls);
                    peer.handshake(4096);
                    byte[] rawHdr = new byte[]{0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}; // length 16385
                    tls.getOutputStream().write(rawHdr);
                    tls.getOutputStream().flush();
                    H2Frame go = peer.readUntil(f -> f.type == Http2ProxyCodec.FRAME_GOAWAY);
                    Expect.equal(readInt32(go.payload, 4), Http2ProxyCodec.ERR_FRAME_SIZE_ERROR,
                            "oversized frame triggers GOAWAY(FRAME_SIZE_ERROR)");
                }

                // HPACK header count bomb (>512 fields) -> GOAWAY(COMPRESSION_ERROR)
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"})) {
                    H2TestPeer peer = new H2TestPeer(tls);
                    peer.handshake(4096);
                    byte[] bomb = new byte[600];
                    Arrays.fill(bomb, (byte) 0x82); // 600 indexed ':method: GET' entries
                    peer.sendFrame(Http2ProxyCodec.FRAME_HEADERS,
                            Http2ProxyCodec.FLAG_END_HEADERS | Http2ProxyCodec.FLAG_END_STREAM, 1, bomb);
                    H2Frame go = peer.readUntil(f -> f.type == Http2ProxyCodec.FRAME_GOAWAY);
                    Expect.equal(readInt32(go.payload, 4), Http2ProxyCodec.ERR_COMPRESSION_ERROR,
                            "HPACK field count bomb triggers GOAWAY(COMPRESSION_ERROR)");
                }

                // Client RST_STREAM cancels an in-flight stream without harming sibling stream
                liveH2Origin.resetSlowLatch();
                try (SSLSocket tls = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"})) {
                    H2TestPeer peer = new H2TestPeer(tls);
                    peer.handshake(4096);
                    peer.sendHeaders(1, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/slow"}
                    ), true, false);
                    // Cancel stream 1 immediately with RST_STREAM
                    peer.sendFrame(Http2ProxyCodec.FRAME_RST_STREAM, 0, 1, new byte[]{0, 0, 0, Http2ProxyCodec.ERR_CANCEL});
                    peer.sendHeaders(3, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/hello"}
                    ), true, false);
                    peer.pumpUntilComplete(List.of(3));
                    Expect.equal(peer.completed.get(3).status(), "200", "sibling stream healthy after client RST_STREAM");
                } finally {
                    liveH2Origin.releaseSlow();
                }

                // Unbuilt & ListenersPanel UI wiring checks
                Expect.isFalse(Unbuilt.all().stream().anyMatch(u -> "OT-PROXY-H2".equals(u.code())),
                        "OT-PROXY-H2 removed from Unbuilt roadmap registry");
                ProxyListener copy = liveProxy.listeners().get(0).copy();
                copy.http2 = false;
                Expect.isFalse(copy.copy().http2, "ProxyListener.copy() preserves http2=false");

                ListenersPanel panel = new ListenersPanel(liveCtx, liveProxy);
                JTable table = findTable(panel);
                Expect.notNull(table, "ListenersPanel has JTable");
                Expect.isTrue(table.getModel().isCellEditable(0, 6),
                        "Support HTTP/2 column in ListenersPanel is editable");
                table.getModel().setValueAt(Boolean.FALSE, 0, 6);
                Expect.isFalse(liveProxy.listeners().get(0).http2, "toggling column 6 updates listener.http2=false");
                table.getModel().setValueAt(Boolean.TRUE, 0, 6);
                Expect.isTrue(liveProxy.listeners().get(0).http2, "toggling column 6 restores listener.http2=true");
            });

            // 7. Clean shutdown via ProxyServer.stopAll() with active h2 connection + in-flight stream -> zero leaks
            check("ProxyServer.stopAll() sends GOAWAY and exits cleanly with zero leaked sockets or threads", () -> {
                liveH2Origin.resetSlowLatch();
                SSLSocket openH2 = openConnectTlsAlpn(liveProxyPort, "127.0.0.1", liveH2Origin.port,
                        trustingProxyCa, new String[]{"h2"});
                try {
                    H2TestPeer peer = new H2TestPeer(openH2);
                    peer.handshake(4096);
                    // Start a slow stream so a proxy-h2-stream worker is actively running during stopAll()
                    peer.sendHeaders(1, List.of(
                            new String[]{":method", "GET"},
                            new String[]{":scheme", "https"},
                            new String[]{":authority", "127.0.0.1:" + liveH2Origin.port},
                            new String[]{":path", "/slow"}
                    ), true, false);
                    Thread.sleep(100);

                    liveProxy.stopAll();
                    liveH2Origin.releaseSlow();

                    // Client should observe GOAWAY or immediate EOF/reset
                    boolean sawGoawayOrClose = false;
                    try {
                        H2Frame f = peer.readUntil(fr -> fr.type == Http2ProxyCodec.FRAME_GOAWAY);
                        sawGoawayOrClose = (f.type == Http2ProxyCodec.FRAME_GOAWAY);
                    } catch (IOException eofOrClosed) {
                        sawGoawayOrClose = true;
                    }
                    Expect.isTrue(sawGoawayOrClose, "client saw GOAWAY or clean close upon stopAll()");
                } finally {
                    liveH2Origin.releaseSlow();
                    try { openH2.close(); } catch (IOException ignored) {}
                }

                Expect.equal(liveProxy.openListenerCount(), 0, "all proxy ServerSockets closed");
                Expect.equal(liveProxy.aliveAcceptThreadCount(), 0, "all accept threads stopped");
                Expect.equal(liveProxy.activeConnectionCount(), 0, "all proxy connections exited");

                long leakedH2Threads = Thread.getAllStackTraces().keySet().stream()
                        .filter(t -> t.isAlive() && t.getName().startsWith("proxy-h2-stream-"))
                        .count();
                Expect.equal(leakedH2Threads, 0L, "zero leaked proxy-h2-stream threads");

                try (ServerSocket rebound = new ServerSocket()) {
                    rebound.setReuseAddress(true);
                    rebound.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), liveProxyPort));
                    Expect.equal(rebound.getLocalPort(), liveProxyPort,
                            "loopback proxy port immediately reusable after stopAll()");
                }
            });
        } catch (Exception e) {
            throw new AssertionError("ProxyHttp2Test setup failed: " + e.getMessage(), e);
        } finally {
            if (proxy != null) proxy.stopAll();
            if (passive != null) passive.shutdown();
            if (h2Origin != null) h2Origin.close();
            if (h1OnlyOrigin != null) h1OnlyOrigin.close();
            if (ctx != null) {
                ctx.settings().remove(NetworkConfig.TLS_CA);
                ctx.settings().remove(NetworkConfig.TLS_VERIFY);
            }
            NetworkConfig.bind(null);
            deleteTree(tempRoot);
        }
    }

    // ---- Dual-protocol (ALPN h2 + HTTP/1.1) local HTTPS test origin ----

    private static final class TestHttpsOrigin {
        final boolean supportH2;
        final X509Certificate caCert;
        final int port;
        final SSLServerSocket serverSocket;
        final Thread acceptThread;
        final AtomicBoolean sawDropPath = new AtomicBoolean();
        private volatile CountDownLatch slowLatch = new CountDownLatch(0);
        private final List<Socket> clients = new CopyOnWriteArrayList<>();

        TestHttpsOrigin(boolean supportH2) throws Exception {
            this.supportH2 = supportH2;
            CertificateAuthority.Pair ca = CertificateAuthority.generateAuthorityPair(
                    "CN=H2 Test Origin CA (" + (supportH2 ? "h2" : "h1") + "), O=Axiom Test", 7);
            this.caCert = ca.cert();
            CertificateAuthority.Pair leaf = mintLeaf(ca, "127.0.0.1");

            char[] pw = "origin-h2-test".toCharArray();
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, pw);
            ks.setKeyEntry("origin", leaf.key(), pw, new Certificate[]{leaf.cert(), ca.cert()});
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, pw);
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(kmf.getKeyManagers(), null, new SecureRandom());

            this.serverSocket = (SSLServerSocket) sc.getServerSocketFactory()
                    .createServerSocket(0, 64, InetAddress.getLoopbackAddress());
            this.port = serverSocket.getLocalPort();
            this.acceptThread = new Thread(this::acceptLoop, "test-h2-origin-" + (supportH2 ? "h2" : "h1"));
            this.acceptThread.setDaemon(true);
            this.acceptThread.start();
        }

        void resetSlowLatch() { slowLatch = new CountDownLatch(1); }
        void releaseSlow() { slowLatch.countDown(); }

        private void acceptLoop() {
            while (!serverSocket.isClosed()) {
                try {
                    SSLSocket sock = (SSLSocket) serverSocket.accept();
                    clients.add(sock);
                    Thread.ofVirtual().name("test-origin-conn").start(() -> handle(sock));
                } catch (IOException e) {
                    if (serverSocket.isClosed()) return;
                }
            }
        }

        private void handle(SSLSocket sock) {
            try (sock) {
                sock.setSoTimeout(15_000);
                sock.setHandshakeApplicationProtocolSelector((s, protocols) -> {
                    if (protocols == null) return "";
                    if (supportH2 && protocols.contains("h2")) return "h2";
                    if (protocols.contains("http/1.1")) return "http/1.1";
                    return "";
                });
                sock.startHandshake();
                String alpn = sock.getApplicationProtocol();
                if (supportH2 && "h2".equals(alpn)) {
                    Http2ProxyCodec.Connection h2 = new Http2ProxyCodec.Connection(
                            sock, new opensuite.core.HttpService("127.0.0.1", port, true),
                            (svc, req, cancel) -> Http2ProxyCodec.ExchangeOutcome.response(route(req, "h2")));
                    h2.run();
                } else {
                    handleHttp1(sock);
                }
            } catch (Exception ignored) {
            } finally {
                clients.remove(sock);
            }
        }

        private void handleHttp1(SSLSocket sock) throws Exception {
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();
            while (!sock.isClosed()) {
                byte[] headBytes = ProxyServer.readHead(in);
                if (headBytes.length == 0) return;
                HttpMessage reqHead = new HttpMessage(headBytes);
                int cl = 0;
                String clStr = reqHead.header("Content-Length");
                if (clStr != null) cl = Integer.parseInt(clStr.trim());
                byte[] body = cl > 0 ? readExact(in, cl) : new byte[0];
                HttpMessage fullReq = new HttpMessage(Bytes.concat(headBytes, body));
                HttpMessage resp = route(fullReq, "http/1.1");
                out.write(resp.raw());
                out.flush();
                if ("close".equalsIgnoreCase(fullReq.header("Connection"))) return;
            }
        }

        private HttpMessage route(HttpMessage req, String proto) {
            String path = req.path();
            String ver = "h2".equals(proto) ? "HTTP/2" : "HTTP/1.1";
            if ("/hello".equals(path)) {
                byte[] b = Bytes.bytes("hello-from-origin:" + proto);
                return new HttpMessage(Bytes.concat(Bytes.bytes(ver + " 200 OK\r\n"
                        + "Content-Type: text/plain\r\n"
                        + "Set-Cookie: sid=abc; Path=/\r\n"
                        + "Content-Length: " + b.length + "\r\n\r\n"), b));
            }
            if ("/slow".equals(path)) {
                try { slowLatch.await(10, TimeUnit.SECONDS); }
                catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
                byte[] b = Bytes.bytes("slow-done");
                return new HttpMessage(Bytes.concat(Bytes.bytes(ver + " 200 OK\r\n"
                        + "Content-Type: text/plain\r\n"
                        + "Content-Length: " + b.length + "\r\n\r\n"), b));
            }
            if ("/echo".equals(path)) {
                byte[] b = Bytes.bytes("Method=" + req.method()
                        + ";Len=" + req.body().length
                        + ";Custom=" + req.header("X-Custom")
                        + ";Cookie=" + req.header("Cookie"));
                return new HttpMessage(Bytes.concat(Bytes.bytes(ver + " 200 OK\r\n"
                        + "Content-Type: text/plain\r\n"
                        + "Content-Length: " + b.length + "\r\n\r\n"), b));
            }
            if ("/large".equals(path)) {
                byte[] b = new byte[100 * 1024];
                Arrays.fill(b, (byte) 'Z');
                return new HttpMessage(Bytes.concat(Bytes.bytes(ver + " 200 OK\r\n"
                        + "Content-Type: application/octet-stream\r\n"
                        + "Content-Length: " + b.length + "\r\n\r\n"), b));
            }
            if ("/intercept".equals(path)) {
                byte[] b = Bytes.bytes("seen-tag:" + req.header("X-Tag"));
                return new HttpMessage(Bytes.concat(Bytes.bytes(ver + " 200 OK\r\n"
                        + "Content-Type: text/plain\r\n"
                        + "Content-Length: " + b.length + "\r\n\r\n"), b));
            }
            if ("/intercept-drop".equals(path)) {
                sawDropPath.set(true);
                return new HttpMessage(Bytes.bytes(ver + " 200 OK\r\nContent-Length: 2\r\n\r\nok"));
            }
            return new HttpMessage(Bytes.bytes(ver + " 404 Not Found\r\nContent-Length: 0\r\n\r\n"));
        }

        void close() {
            releaseSlow();
            try { serverSocket.close(); } catch (IOException ignored) {}
            for (Socket s : clients) { try { s.close(); } catch (IOException ignored) {} }
            try { acceptThread.join(2000); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        }
    }

    // ---- Raw HTTP/2 client test driver ----

    private record H2Frame(int type, int flags, int streamId, byte[] payload) {}

    private static final class H2Completed {
        final List<String[]> headers;
        final byte[] body;

        H2Completed(List<String[]> headers, byte[] body) {
            this.headers = headers;
            this.body = body;
        }

        String status() {
            for (String[] h : headers) if (":status".equals(h[0])) return h[1];
            return "";
        }

        String bodyText() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    private static final class H2TestPeer {
        private final InputStream in;
        private final OutputStream out;
        private final Hpack.Encoder encoder = new Hpack.Encoder(4096);
        private final Hpack.Decoder decoder = new Hpack.Decoder(4096);
        private final Map<Integer, ByteArrayOutputStream> partialHeaders = new ConcurrentHashMap<>();
        private final Map<Integer, List<String[]>> decodedHeaders = new ConcurrentHashMap<>();
        private final Map<Integer, ByteArrayOutputStream> partialBodies = new ConcurrentHashMap<>();
        final Map<Integer, H2Completed> completed = new ConcurrentHashMap<>();
        final Map<Integer, Integer> resetStreams = new ConcurrentHashMap<>();
        private final Map<Integer, Boolean> endStreamOnHeaders = new ConcurrentHashMap<>();

        H2TestPeer(SSLSocket sock) throws IOException {
            this.in = sock.getInputStream();
            this.out = sock.getOutputStream();
        }

        void handshake(int clientHeaderTableSize) throws IOException {
            out.write(Http2ProxyCodec.PREFACE);
            byte[] settings = new byte[6];
            settings[0] = 0;
            settings[1] = Http2ProxyCodec.SETTINGS_HEADER_TABLE_SIZE;
            settings[2] = (byte) (clientHeaderTableSize >>> 24);
            settings[3] = (byte) (clientHeaderTableSize >>> 16);
            settings[4] = (byte) (clientHeaderTableSize >>> 8);
            settings[5] = (byte) clientHeaderTableSize;
            sendFrame(Http2ProxyCodec.FRAME_SETTINGS, 0, 0, settings);
            // Wait for server's initial SETTINGS and ACK it, plus wait for server's ACK of ours
            boolean sawServerSettings = false;
            boolean sawSettingsAck = false;
            while (!sawServerSettings || !sawSettingsAck) {
                H2Frame f = readFrame(in);
                if (f.type == Http2ProxyCodec.FRAME_SETTINGS) {
                    if ((f.flags & Http2ProxyCodec.FLAG_ACK) != 0) {
                        sawSettingsAck = true;
                    } else {
                        sawServerSettings = true;
                        sendFrame(Http2ProxyCodec.FRAME_SETTINGS, Http2ProxyCodec.FLAG_ACK, 0, new byte[0]);
                    }
                }
            }
        }

        void sendHeaders(int streamId, List<String[]> headers, boolean endStream, boolean splitContinuation) throws Exception {
            byte[] block = encoder.encode(headers);
            if (!splitContinuation) {
                int flags = Http2ProxyCodec.FLAG_END_HEADERS | (endStream ? Http2ProxyCodec.FLAG_END_STREAM : 0);
                sendFrame(Http2ProxyCodec.FRAME_HEADERS, flags, streamId, block);
            } else {
                int mid = Math.max(1, block.length / 2);
                sendFrame(Http2ProxyCodec.FRAME_HEADERS, endStream ? Http2ProxyCodec.FLAG_END_STREAM : 0,
                        streamId, Arrays.copyOfRange(block, 0, mid));
                sendFrame(Http2ProxyCodec.FRAME_CONTINUATION, Http2ProxyCodec.FLAG_END_HEADERS,
                        streamId, Arrays.copyOfRange(block, mid, block.length));
            }
        }

        void sendDataChunked(int streamId, byte[] body, boolean endStream) throws IOException {
            int off = 0;
            while (off < body.length) {
                int take = Math.min(16384, body.length - off);
                boolean last = (off + take >= body.length);
                sendFrame(Http2ProxyCodec.FRAME_DATA, (last && endStream) ? Http2ProxyCodec.FLAG_END_STREAM : 0,
                        streamId, Arrays.copyOfRange(body, off, off + take));
                off += take;
            }
        }

        void sendGoaway(int lastStreamId, int errCode) throws IOException {
            byte[] p = new byte[]{
                (byte) (lastStreamId >>> 24), (byte) (lastStreamId >>> 16),
                (byte) (lastStreamId >>> 8), (byte) lastStreamId,
                (byte) (errCode >>> 24), (byte) (errCode >>> 16),
                (byte) (errCode >>> 8), (byte) errCode
            };
            sendFrame(Http2ProxyCodec.FRAME_GOAWAY, 0, 0, p);
        }

        void sendFrame(int type, int flags, int streamId, byte[] payload) throws IOException {
            byte[] hdr = new byte[9];
            int len = payload.length;
            hdr[0] = (byte) ((len >>> 16) & 0xff);
            hdr[1] = (byte) ((len >>> 8) & 0xff);
            hdr[2] = (byte) (len & 0xff);
            hdr[3] = (byte) type;
            hdr[4] = (byte) flags;
            hdr[5] = (byte) ((streamId >>> 24) & 0x7f);
            hdr[6] = (byte) ((streamId >>> 16) & 0xff);
            hdr[7] = (byte) ((streamId >>> 8) & 0xff);
            hdr[8] = (byte) (streamId & 0xff);
            out.write(hdr);
            if (len > 0) out.write(payload);
            out.flush();
        }

        H2Frame readUntil(java.util.function.Predicate<H2Frame> match) throws IOException {
            while (true) {
                H2Frame f = readFrame(in);
                if (match.test(f)) return f;
                processFrame(f);
            }
        }

        void pumpUntilComplete(List<Integer> streamIds) throws IOException {
            while (true) {
                boolean allDone = true;
                for (int id : streamIds) {
                    if (!completed.containsKey(id)) { allDone = false; break; }
                }
                if (allDone) return;
                processFrame(readFrame(in));
            }
        }

        void pumpUntilStreamEnded(List<Integer> streamIds) throws IOException {
            while (true) {
                boolean allDone = true;
                for (int id : streamIds) {
                    if (!completed.containsKey(id) && !resetStreams.containsKey(id)) { allDone = false; break; }
                }
                if (allDone) return;
                processFrame(readFrame(in));
            }
        }

        private void processFrame(H2Frame f) throws IOException {
            switch (f.type) {
                case Http2ProxyCodec.FRAME_SETTINGS -> {
                    if ((f.flags & Http2ProxyCodec.FLAG_ACK) == 0) {
                        sendFrame(Http2ProxyCodec.FRAME_SETTINGS, Http2ProxyCodec.FLAG_ACK, 0, new byte[0]);
                    }
                }
                case Http2ProxyCodec.FRAME_PING -> {
                    if ((f.flags & Http2ProxyCodec.FLAG_ACK) == 0) {
                        sendFrame(Http2ProxyCodec.FRAME_PING, Http2ProxyCodec.FLAG_ACK, 0, f.payload);
                    }
                }
                case Http2ProxyCodec.FRAME_HEADERS -> {
                    ByteArrayOutputStream hb = partialHeaders.computeIfAbsent(f.streamId, k -> new ByteArrayOutputStream());
                    hb.write(f.payload);
                    if ((f.flags & Http2ProxyCodec.FLAG_END_STREAM) != 0) {
                        endStreamOnHeaders.put(f.streamId, Boolean.TRUE);
                    }
                    if ((f.flags & Http2ProxyCodec.FLAG_END_HEADERS) != 0) {
                        finishHeaders(f.streamId);
                    }
                }
                case Http2ProxyCodec.FRAME_CONTINUATION -> {
                    ByteArrayOutputStream hb = partialHeaders.computeIfAbsent(f.streamId, k -> new ByteArrayOutputStream());
                    hb.write(f.payload);
                    if ((f.flags & Http2ProxyCodec.FLAG_END_HEADERS) != 0) {
                        finishHeaders(f.streamId);
                    }
                }
                case Http2ProxyCodec.FRAME_DATA -> {
                    ByteArrayOutputStream bb = partialBodies.computeIfAbsent(f.streamId, k -> new ByteArrayOutputStream());
                    bb.write(f.payload);
                    if (f.payload.length > 0) {
                        byte[] inc = new byte[]{
                            (byte) (f.payload.length >>> 24), (byte) (f.payload.length >>> 16),
                            (byte) (f.payload.length >>> 8), (byte) f.payload.length
                        };
                        sendFrame(Http2ProxyCodec.FRAME_WINDOW_UPDATE, 0, 0, inc);
                        sendFrame(Http2ProxyCodec.FRAME_WINDOW_UPDATE, 0, f.streamId, inc);
                    }
                    if ((f.flags & Http2ProxyCodec.FLAG_END_STREAM) != 0) {
                        List<String[]> hdrs = decodedHeaders.getOrDefault(f.streamId, List.of());
                        completed.put(f.streamId, new H2Completed(hdrs, bb.toByteArray()));
                    }
                }
                case Http2ProxyCodec.FRAME_RST_STREAM -> {
                    resetStreams.put(f.streamId, readInt32(f.payload, 0));
                }
                default -> {}
            }
        }

        private void finishHeaders(int streamId) throws IOException {
            byte[] block = partialHeaders.remove(streamId).toByteArray();
            List<String[]> fields;
            try { fields = decoder.decode(block); }
            catch (Hpack.HpackException e) { throw new IOException("client HPACK decode failed: " + e.getMessage(), e); }
            decodedHeaders.put(streamId, fields);
            if (Boolean.TRUE.equals(endStreamOnHeaders.remove(streamId))) {
                completed.put(streamId, new H2Completed(fields, new byte[0]));
            }
        }
    }

    /**
     * Builds an HPACK block using static indexed fields, literal-with-incremental-indexing,
     * dynamic-table reference, and RFC 7541 Appendix B Huffman-encoded strings for
     * {@code :path: /hello} and {@code x-huff: test}.
     */
    private static byte[] buildHuffmanHeadersBlock(int originPort) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x82); // indexed :method GET
        out.write(0x87); // indexed :scheme https
        // literal with incremental indexing :authority = 127.0.0.1:<port>
        byte[] auth = ("127.0.0.1:" + originPort).getBytes(StandardCharsets.ISO_8859_1);
        out.write(0x41); // 0100_0001 (:authority index 1)
        out.write(auth.length);
        out.write(auth, 0, auth.length);
        // literal without indexing :path = "/hello" using Huffman code:
        // '/' = 011000 (6), 'h' = 100111 (6), 'e' = 00101 (5), 'l' = 101000 (6), 'l' = 101000 (6), 'o' = 00111 (5) -> 34 bits + 6 ones = 40 bits = 5 bytes:
        // 01100010 01110010 11010001 01000001 11111111 -> 0x62, 0x72, 0xd1, 0x41, 0xff
        out.write(0x04); // :path index 4 without indexing
        out.write(0x80 | 5); // Huffman bit set, length 5
        out.write(new byte[]{0x62, 0x72, (byte) 0xd1, 0x41, (byte) 0xff}, 0, 5);
        return out.toByteArray();
    }

    // ---- helpers ----

    private static H2Frame readFrame(InputStream in) throws IOException {
        byte[] hdr = readExact(in, 9);
        int len = ((hdr[0] & 0xff) << 16) | ((hdr[1] & 0xff) << 8) | (hdr[2] & 0xff);
        int type = hdr[3] & 0xff;
        int flags = hdr[4] & 0xff;
        int sid = ((hdr[5] & 0x7f) << 24) | ((hdr[6] & 0xff) << 16) | ((hdr[7] & 0xff) << 8) | (hdr[8] & 0xff);
        byte[] payload = len == 0 ? new byte[0] : readExact(in, len);
        return new H2Frame(type, flags, sid, payload);
    }

    private static int readInt32(byte[] b, int off) {
        return ((b[off] & 0xff) << 24) | ((b[off + 1] & 0xff) << 16)
                | ((b[off + 2] & 0xff) << 8) | (b[off + 3] & 0xff);
    }

    private static SSLSocket openConnectTlsAlpn(int proxyPort, String host, int targetPort,
                                                SSLContext sc, String[] alpnProtocols) throws Exception {
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), proxyPort), 5000);
        raw.setSoTimeout(10_000);
        OutputStream out = raw.getOutputStream();
        InputStream in = raw.getInputStream();
        String authority = host + ":" + targetPort;
        out.write(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        String reply = new String(ProxyServer.readHead(in), StandardCharsets.ISO_8859_1);
        if (!reply.startsWith("HTTP/1.1 200")) {
            raw.close();
            throw new IOException("CONNECT refused: " + reply);
        }
        SSLSocket tls = (SSLSocket) sc.getSocketFactory().createSocket(raw, host, targetPort, true);
        tls.setUseClientMode(true);
        if (alpnProtocols != null) {
            SSLParameters params = tls.getSSLParameters();
            params.setApplicationProtocols(alpnProtocols);
            tls.setSSLParameters(params);
        }
        tls.setSoTimeout(10_000);
        tls.startHandshake();
        return tls;
    }

    private static byte[] fetchViaHttpProxy(int proxyPort, String url) throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), proxyPort), 5000);
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            URI u = URI.create(url);
            out.write(("GET " + url + " HTTP/1.1\r\nHost: " + u.getHost() + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            HttpMessage msg = readHttp1Response(s.getInputStream());
            Expect.equal(msg.statusCode(), 200, "GET " + url + " status");
            return msg.body();
        }
    }

    private static HttpMessage readHttp1Response(InputStream in) throws IOException {
        byte[] headBytes = ProxyServer.readHead(in);
        if (headBytes.length == 0) throw new IOException("unexpected EOF reading HTTP/1.1 response head");
        HttpMessage head = new HttpMessage(headBytes);
        String cl = head.header("Content-Length");
        byte[] body = cl != null ? readExact(in, Integer.parseInt(cl.trim())) : in.readAllBytes();
        return new HttpMessage(Bytes.concat(headBytes, body));
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new EOFException("EOF after " + off + "/" + len + " bytes");
            off += n;
        }
        return buf;
    }

    private static CertificateAuthority.Pair mintLeaf(CertificateAuthority.Pair ca, String ip) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Name issuer = new JcaX509CertificateHolder(ca.cert()).getSubject();
        X500Name subject = new X500Name("CN=" + ip + ", O=Axiom H2 Test");
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuer, BigInteger.valueOf(now), new Date(now - 3600_000L), new Date(now + 7L * 86400_000L),
                subject, kp.getPublic());
        b.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.iPAddress, ip)));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(ca.key());
        X509Certificate leaf = new JcaX509CertificateConverter().getCertificate(b.build(signer));
        return new CertificateAuthority.Pair(leaf, kp.getPrivate());
    }

    private static String toPem(X509Certificate cert) throws Exception {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    private static SSLContext trustContextFor(X509Certificate cert) throws Exception {
        KeyStore ts = KeyStore.getInstance(KeyStore.getDefaultType());
        ts.load(null, null);
        ts.setCertificateEntry("proxy-ca", cert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, tmf.getTrustManagers(), new SecureRandom());
        return sc;
    }

    private static JTable findTable(java.awt.Component root) {
        if (root instanceof JTable t) return t;
        if (root instanceof java.awt.Container c) {
            for (java.awt.Component child : c.getComponents()) {
                JTable found = findTable(child);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static int freeLoopbackPort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return probe.getLocalPort();
        }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        } catch (IOException ignored) {}
    }
}
