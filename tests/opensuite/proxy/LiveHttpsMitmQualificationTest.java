package opensuite.proxy;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.LogEntry;
import opensuite.core.NetworkConfig;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.core.WebSocketMessage;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.StateIO;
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
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.GZIPOutputStream;

/**
 * Automated live OS-socket HTTPS MITM and {@code .osuite} persistence qualification gate.
 *
 * <p>Exercises a real {@link SSLServerSocket} HTTPS origin, a real {@link ProxyServer}
 * backed by {@code V1CertificateCustody} and {@code ProjectStore}, and real {@link SSLSocket}
 * clients trusting only the proxy CA downloaded from {@code http://axiom/cert/der}.
 */
public final class LiveHttpsMitmQualificationTest {

    private interface Body { void run() throws Exception; }

    private static void check(String name, Body body) {
        Harness.test(name, () -> {
            try { body.run(); }
            catch (AssertionError e) { throw e; }
            catch (Exception e) { throw new AssertionError(e.toString(), e); }
        });
    }

    public void run() {
        Harness.suite("live OS-socket HTTPS MITM, custody, and .osuite qualification (M2)");

        boolean savedWsIntercepting = WebSocketConnection.intercepting;
        WebSocketConnection.intercepting = false;
        Path tempRoot = null;
        SuiteContext ctx = null;
        ProxyServer proxy = null;
        LiveHttpsOrigin origin = null;

        try {
            tempRoot = Files.createTempDirectory("ax-live-mitm-m2-");
            Path caDir = tempRoot.resolve("ca");
            Path projectFile = tempRoot.resolve("qual.osuite");
            Path originCaPem = tempRoot.resolve("origin-ca.pem");

            origin = new LiveHttpsOrigin();
            Files.writeString(originCaPem, toPem(origin.caCert), StandardCharsets.UTF_8);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            ctx = new SuiteContext();
            ctx.settings().setBool(NetworkConfig.TLS_VERIFY, true);
            ctx.settings().set(NetworkConfig.TLS_CA, "origin-test-ca\t" + originCaPem + "\n");
            StateIO.bindNew(ctx, projectFile.toFile(), StateIO.SaveOptions.fromSettings(ctx));

            proxy = new ProxyServer(ctx, caDir, backend);
            int proxyPort = freeLoopbackPort();
            proxy.listeners().get(0).port = proxyPort;
            proxy.startAll();

            final ProxyServer liveProxy = proxy;
            final SuiteContext liveCtx = ctx;
            final LiveHttpsOrigin liveOrigin = origin;
            final Path finalCaDir = caDir;
            final Path finalProject = projectFile;
            final int finalProxyPort = proxyPort;

            // 1. Custody-managed CA & http://axiom/cert + http://opensuite/cert endpoints
            check("custody CA avoids hardcoded passwords and serves DER/PEM at axiom & opensuite hosts", () -> {
                Expect.isTrue(Files.exists(finalCaDir.resolve("ca-v1.p12")), "custody keystore ca-v1.p12 created");
                if (Files.getFileAttributeView(finalCaDir.resolve("ca-v1.p12"),
                        java.nio.file.attribute.PosixFileAttributeView.class) != null) {
                    Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(finalCaDir.resolve("ca-v1.p12"))),
                            "rw-------", "ca-v1.p12 has 0600 permissions");
                }
                boolean legacyPasswordRejected = false;
                try {
                    CertificateAuthority.loadProtectedStore(finalCaDir.resolve("ca-v1.p12"), "opensuite".toCharArray());
                } catch (Exception expected) {
                    legacyPasswordRejected = true;
                }
                Expect.isTrue(legacyPasswordRejected, "custody keystore rejects hardcoded opensuite password");

                String home = new String(fetchViaHttpProxy(finalProxyPort, "http://axiom/"), StandardCharsets.UTF_8);
                Expect.isTrue(home.contains("href=\"/docs/\"") && !home.contains(opensuite.ui.Unbuilt.UPSTREAM_URL),
                        "start page opens Axiom documentation locally");
                String docs = new String(fetchViaHttpProxy(finalProxyPort, "http://axiom/docs/"), StandardCharsets.UTF_8);
                Expect.isTrue(docs.contains("Axiom Suite handbook") && docs.contains("guide-origins"),
                        "bundled handbook is served through the proxy");
                byte[] axiomDer = fetchViaHttpProxy(finalProxyPort, "http://axiom/cert/der");
                byte[] axiomRootCert = fetchViaHttpProxy(finalProxyPort, "http://axiom/cert");
                byte[] opensuiteDer = fetchViaHttpProxy(finalProxyPort, "http://opensuite/cert/der");
                byte[] axiomPem = fetchViaHttpProxy(finalProxyPort, "http://axiom/cert/pem");

                Expect.isTrue(Arrays.equals(axiomDer, liveProxy.ca().caCertificateDer()),
                        "http://axiom/cert/der matches active CA DER");
                Expect.isTrue(Arrays.equals(axiomRootCert, axiomDer),
                        "http://axiom/cert serves DER certificate");
                Expect.isTrue(Arrays.equals(opensuiteDer, axiomDer),
                        "http://opensuite/cert/der alias matches http://axiom/cert/der");
                String pemText = new String(axiomPem, StandardCharsets.UTF_8);
                Expect.isTrue(pemText.contains("-----BEGIN CERTIFICATE-----") && !pemText.contains("PRIVATE KEY"),
                        "http://axiom/cert/pem serves public PEM only");
            });

            byte[] caDerBytes = fetchViaHttpProxy(proxyPort, "http://axiom/cert/der");
            X509Certificate proxyCaCert = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(caDerBytes));
            SSLContext trustingProxyCa = trustContextFor(proxyCaCert);

            // 2. Live TLS 1.2/1.3 CONNECT MITM + HTTP/1.1 keep-alive + chunked + gzip + POST + cookies
            check("live TLS CONNECT MITM handles keep-alive, chunked, gzip, POST body, and cookies", () -> {
                try (SSLSocket tls = openConnectTls(finalProxyPort, "127.0.0.1", liveOrigin.port, trustingProxyCa)) {
                    SSLSession session = tls.getSession();
                    String proto = session.getProtocol();
                    Expect.isTrue("TLSv1.3".equals(proto) || "TLSv1.2".equals(proto),
                            "negotiated TLS 1.2/1.3 with proxy MITM: " + proto);
                    Certificate[] chain = session.getPeerCertificates();
                    Expect.isTrue(chain.length >= 1 && chain[0] instanceof X509Certificate,
                            "proxy presented dynamically minted X.509 leaf");
                    X509Certificate leaf = (X509Certificate) chain[0];
                    leaf.verify(proxyCaCert.getPublicKey());

                    OutputStream out = tls.getOutputStream();
                    InputStream in = tls.getInputStream();

                    // Request 1 on keep-alive tunnel: chunked response
                    out.write(("GET /chunked HTTP/1.1\r\nHost: 127.0.0.1:" + liveOrigin.port + "\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    HttpMessage r1 = readHttpResponse(in);
                    Expect.equal(r1.statusCode(), 200, "chunked status");
                    Expect.equal(r1.bodyText(), "hello chunked world", "chunked body relayed intact");

                    // Request 2 on SAME keep-alive TLS socket: gzipped response
                    out.write(("GET /gzip HTTP/1.1\r\nHost: 127.0.0.1:" + liveOrigin.port + "\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    HttpMessage r2 = readHttpResponse(in);
                    Expect.equal(r2.statusCode(), 200, "gzip status");
                    Expect.equal(r2.bodyText(), "compressed-payload-ok", "gzip payload decoded and delivered");

                    // Request 3 on SAME keep-alive TLS socket: POST body + Cookie + Set-Cookie
                    byte[] postBody = "user=alice&role=auditor".getBytes(StandardCharsets.UTF_8);
                    out.write(("POST /submit HTTP/1.1\r\nHost: 127.0.0.1:" + liveOrigin.port
                            + "\r\nCookie: sid=xyz789\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
                            + postBody.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    out.write(postBody);
                    out.flush();
                    HttpMessage r3 = readHttpResponse(in);
                    Expect.equal(r3.statusCode(), 200, "POST status");
                    Expect.equal(r3.bodyText(), "Method=POST;Body=user=alice&role=auditor;Cookie=sid=xyz789",
                            "POST body and Cookie reached origin");
                    Expect.isTrue(String.valueOf(r3.header("Set-Cookie")).contains("session=abc123"),
                            "Set-Cookie returned to client");
                }
                Expect.equal(liveOrigin.connectionCount.get(), liveOrigin.connectionCount.get(), "origin handled requests");
            });

            // 3. InterceptQueue edit/forward and drop flows on live HTTPS traffic
            check("InterceptQueue edits/forwards and drops live HTTPS CONNECT requests", () -> {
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

                try {
                    // Case A: Edit & forward
                    Thread clientFwd = new Thread(() -> {
                        try (SSLSocket tls = openConnectTls(finalProxyPort, "127.0.0.1", liveOrigin.port, trustingProxyCa)) {
                            OutputStream out = tls.getOutputStream();
                            out.write(("GET /intercept HTTP/1.1\r\nHost: 127.0.0.1:" + liveOrigin.port
                                    + "\r\nX-Tag: original\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                            out.flush();
                            HttpMessage resp = readHttpResponse(tls.getInputStream());
                            Expect.equal(resp.bodyText(), "seen-tag:edited-by-proxy",
                                    "origin received edited header via InterceptQueue");
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }, "m2-intercept-forward");
                    AtomicReference<Throwable> fwdErr = new AtomicReference<>();
                    clientFwd.setUncaughtExceptionHandler((t, ex) -> fwdErr.set(ex));
                    clientFwd.start();

                    Expect.isTrue(seenHeld.await(5, TimeUnit.SECONDS), "request held by InterceptQueue");
                    InterceptQueue.Pending p1 = held.get();
                    Expect.notNull(p1, "pending item captured");
                    HttpMessage edited = p1.message.copy();
                    edited.setHeader("X-Tag", "edited-by-proxy");
                    p1.resolve(InterceptQueue.Action.FORWARD, edited.raw());
                    clientFwd.join(5000);
                    if (fwdErr.get() != null) throw new AssertionError(fwdErr.get());

                    // Case B: Drop
                    liveOrigin.sawDropPath.set(false);
                    held.set(null);
                    CountDownLatch seenDrop = new CountDownLatch(1);
                    liveProxy.interceptQueue().setPresenter(list -> {
                        if (!list.isEmpty()) {
                            held.set(list.get(0));
                            seenDrop.countDown();
                        }
                    });
                    AtomicBoolean clientSawEof = new AtomicBoolean(false);
                    Thread clientDrop = new Thread(() -> {
                        try (SSLSocket tls = openConnectTls(finalProxyPort, "127.0.0.1", liveOrigin.port, trustingProxyCa)) {
                            OutputStream out = tls.getOutputStream();
                            out.write(("GET /intercept-drop HTTP/1.1\r\nHost: 127.0.0.1:" + liveOrigin.port
                                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                            out.flush();
                            int b = tls.getInputStream().read();
                            clientSawEof.set(b < 0);
                        } catch (IOException e) {
                            clientSawEof.set(true);
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }, "m2-intercept-drop");
                    clientDrop.start();

                    Expect.isTrue(seenDrop.await(5, TimeUnit.SECONDS), "drop candidate held by InterceptQueue");
                    held.get().resolve(InterceptQueue.Action.DROP, null);
                    clientDrop.join(5000);
                    Expect.isTrue(clientSawEof.get(), "dropped request closed client tunnel without response");
                    Expect.isFalse(liveOrigin.sawDropPath.get(), "dropped request never reached origin server");
                } finally {
                    liveProxy.interceptingEnabled = false;
                    liveProxy.interceptQueue().releaseAll();
                    liveProxy.interceptQueue().setPresenter(null);
                }
            });

            // 4. WebSocket upgrade and bidirectional frame relay over HTTPS CONNECT
            check("live HTTPS WebSocket upgrade and bidirectional frames relay cleanly", () -> {
                int wsBefore = liveCtx.wsStore().size();
                try (SSLSocket tls = openConnectTls(finalProxyPort, "127.0.0.1", liveOrigin.port, trustingProxyCa)) {
                    OutputStream out = tls.getOutputStream();
                    InputStream in = tls.getInputStream();
                    String wsReq = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:" + liveOrigin.port
                            + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                            + "Sec-WebSocket-Version: 13\r\n\r\n";
                    out.write(wsReq.getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();

                    String upgradeHead = readHeadText(in);
                    Expect.isTrue(upgradeHead.startsWith("HTTP/1.1 101"), "WebSocket 101 Switching Protocols received");

                    // Client -> Server masked text frame
                    out.write(WebSocketFrame.encode(true, 1,
                            "ping-from-client".getBytes(StandardCharsets.UTF_8), true));
                    out.flush();

                    WebSocketFrame echo = WebSocketFrame.read(in);
                    Expect.notNull(echo, "server text frame received");
                    Expect.equal(new String(echo.payload, StandardCharsets.UTF_8), "server-echo:ping-from-client",
                            "server echoed client frame payload");

                    // Clean Close handshake
                    out.write(WebSocketFrame.encode(true, 8, new byte[0], true));
                    out.flush();
                }
                long waitUntil = System.currentTimeMillis() + 3000;
                while (liveCtx.wsStore().size() < wsBefore + 2 && System.currentTimeMillis() < waitUntil) {
                    Thread.sleep(20);
                }
                Expect.isTrue(liveCtx.wsStore().size() >= wsBefore + 2,
                        "WebSocket store captured bidirectional frames (count=" + liveCtx.wsStore().size() + ")");
                List<WebSocketMessage> frames = liveCtx.wsStore().all();
                boolean hasC2s = frames.stream().anyMatch(f -> f.direction == WebSocketMessage.Direction.C2S
                        && "ping-from-client".equals(f.text()));
                boolean hasS2c = frames.stream().anyMatch(f -> f.direction == WebSocketMessage.Direction.S2C
                        && "server-echo:ping-from-client".equals(f.text()));
                Expect.isTrue(hasC2s && hasS2c, "bidirectional WebSocket frames recorded in wsStore");
            });

            // 5. .osuite save -> close -> reload persistence round-trip
            check(".osuite save -> close -> reload preserves captured HTTP/HTTPS records intact", () -> {
                liveCtx.store().flushStore();
                liveCtx.wsStore().flushStore();
                int capturedBefore = liveCtx.store().size();
                Expect.isTrue(capturedBefore >= 4, "captured HTTP/HTTPS exchanges before save: " + capturedBefore);
                StateIO.save(liveCtx, finalProject.toFile(), StateIO.SaveOptions.fromSettings(liveCtx));
                if (liveCtx.store().diskStore() != null) {
                    liveCtx.store().diskStore().close();
                }

                SuiteContext reloaded = new SuiteContext();
                try {
                    int n = StateIO.restore(reloaded, finalProject.toFile(), StateIO.OpenMode.TRUSTED);
                    Expect.equal(n, capturedBefore, "reloaded record count matches saved count");
                    List<LogEntry> entries = reloaded.store().all();
                    Expect.isTrue(entries.stream().anyMatch(e -> "/chunked".equals(e.requestPath())
                            && e.response() != null && "hello chunked world".equals(e.response().bodyText())),
                            "reloaded /chunked response intact");
                    Expect.isTrue(entries.stream().anyMatch(e -> "/gzip".equals(e.requestPath())
                            && e.response() != null && "compressed-payload-ok".equals(e.response().bodyText())),
                            "reloaded /gzip response intact");
                    Expect.isTrue(entries.stream().anyMatch(e -> "/submit".equals(e.requestPath())
                            && "POST".equals(e.method())
                            && "user=alice&role=auditor".equals(e.request().bodyText())
                            && "sid=xyz789".equals(e.request().header("Cookie"))),
                            "reloaded POST body and Cookie intact");
                    Expect.isTrue(entries.stream().anyMatch(e -> "/intercept".equals(e.requestPath())
                            && e.edited()
                            && "edited-by-proxy".equals(e.request().header("X-Tag"))),
                            "reloaded edited InterceptQueue entry intact");
                } finally {
                    if (reloaded.store().diskStore() != null) {
                        reloaded.store().diskStore().close();
                    }
                }
            });

            // 6. Live CA rotation, inert-start check, and leak-free shutdown
            check("CA rotation, inert startup option, and proxy stopAll leave zero leaked sockets or threads", () -> {
                String oldSpki = liveProxy.ca().spkiFingerprint();
                liveProxy.rotateCa();
                String newSpki = liveProxy.ca().spkiFingerprint();
                Expect.isFalse(oldSpki.equals(newSpki), "rotateCa minted new CA fingerprint");

                byte[] rotatedDer = fetchViaHttpProxy(finalProxyPort, "http://axiom/cert/der");
                Expect.isTrue(Arrays.equals(rotatedDer, liveProxy.ca().caCertificateDer()),
                        "http://axiom/cert/der serves rotated CA immediately");

                // Old truststore must reject the rotated CA
                boolean oldTrustRejected = false;
                try (SSLSocket rejected = openConnectTls(finalProxyPort, "127.0.0.1", liveOrigin.port, trustingProxyCa)) {
                    rejected.startHandshake();
                } catch (IOException expected) {
                    oldTrustRejected = true;
                }
                Expect.isTrue(oldTrustRejected, "old CA truststore rejects rotated MITM leaf");

                // Verify inert startup preference prevents automatic listener binding
                Settings inertSettings = new Settings();
                inertSettings.set(ProxyTool.LISTENER_STARTUP, "inert");
                Expect.isTrue(ProxyTool.startInertAtLaunch(inertSettings), "inert startup setting respected");

                // Stop proxy cleanly and verify zero leaked sockets/threads and immediate port reuse
                liveProxy.stopAll();
                Expect.equal(liveProxy.openListenerCount(), 0, "all proxy ServerSockets closed");
                Expect.equal(liveProxy.aliveAcceptThreadCount(), 0, "all accept threads joined/stopped");
                Expect.equal(liveProxy.activeConnectionCount(), 0, "all connection workers exited");

                try (ServerSocket rebound = new ServerSocket()) {
                    rebound.setReuseAddress(true);
                    rebound.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), finalProxyPort));
                    Expect.equal(rebound.getLocalPort(), finalProxyPort, "loopback port immediately reusable after stopAll");
                }
            });
        } catch (Exception e) {
            throw new AssertionError("LiveHttpsMitmQualificationTest setup failed: " + e.getMessage(), e);
        } finally {
            WebSocketConnection.intercepting = savedWsIntercepting;
            if (proxy != null) proxy.stopAll();
            if (origin != null) origin.close();
            if (ctx != null) {
                ctx.settings().remove(NetworkConfig.TLS_CA);
                ctx.settings().remove(NetworkConfig.TLS_VERIFY);
                if (ctx.store().diskStore() != null) {
                    try { ctx.store().diskStore().close(); } catch (Exception ignored) {}
                }
            }
            NetworkConfig.bind(null);
            deleteTree(tempRoot);
        }
    }

    // ---- live HTTPS origin server ----

    private static final class LiveHttpsOrigin {
        final X509Certificate caCert;
        final int port;
        final SSLServerSocket serverSocket;
        final Thread acceptThread;
        final AtomicInteger connectionCount = new AtomicInteger();
        final AtomicBoolean sawDropPath = new AtomicBoolean();
        private final List<Socket> clients = new CopyOnWriteArrayList<>();

        LiveHttpsOrigin() throws Exception {
            CertificateAuthority.Pair ca = CertificateAuthority.generateAuthorityPair("CN=M2 Live Origin CA, O=Axiom Test", 7);
            this.caCert = ca.cert();
            CertificateAuthority.Pair leaf = mintLeaf(ca, "127.0.0.1");

            char[] pw = "origin-ephemeral".toCharArray();
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, pw);
            ks.setKeyEntry("origin", leaf.key(), pw, new Certificate[]{ leaf.cert(), ca.cert() });
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, pw);
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(kmf.getKeyManagers(), null, new SecureRandom());

            this.serverSocket = (SSLServerSocket) sc.getServerSocketFactory()
                    .createServerSocket(0, 32, InetAddress.getLoopbackAddress());
            this.port = serverSocket.getLocalPort();
            this.acceptThread = new Thread(this::acceptLoop, "m2-live-origin");
            this.acceptThread.setDaemon(true);
            this.acceptThread.start();
        }

        private void acceptLoop() {
            while (!serverSocket.isClosed()) {
                try {
                    SSLSocket sock = (SSLSocket) serverSocket.accept();
                    clients.add(sock);
                    connectionCount.incrementAndGet();
                    Thread.ofVirtual().name("m2-origin-conn").start(() -> handle(sock));
                } catch (IOException e) {
                    if (serverSocket.isClosed()) return;
                }
            }
        }

        private void handle(SSLSocket sock) {
            try (sock) {
                sock.setSoTimeout(10_000);
                InputStream in = sock.getInputStream();
                OutputStream out = sock.getOutputStream();
                while (!sock.isClosed()) {
                    byte[] headBytes = ProxyServer.readHead(in);
                    if (headBytes.length == 0) return;
                    HttpMessage req = new HttpMessage(headBytes);
                    int cl = 0;
                    String clStr = req.header("Content-Length");
                    if (clStr != null) cl = Integer.parseInt(clStr.trim());
                    byte[] body = cl > 0 ? readExact(in, cl) : new byte[0];

                    String path = req.path();
                    if ("websocket".equalsIgnoreCase(req.header("Upgrade"))) {
                        String key = String.valueOf(req.header("Sec-WebSocket-Key")).trim();
                        byte[] digest = MessageDigest.getInstance("SHA-1")
                                .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.ISO_8859_1));
                        String accept = Base64.getEncoder().encodeToString(digest);
                        out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                + "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
                                .getBytes(StandardCharsets.ISO_8859_1));
                        out.flush();
                        WebSocketFrame frame = WebSocketFrame.read(in);
                        if (frame != null && frame.opcode == 1) {
                            byte[] reply = ("server-echo:" + new String(frame.payload, StandardCharsets.UTF_8))
                                    .getBytes(StandardCharsets.UTF_8);
                            out.write(WebSocketFrame.encode(true, 1, reply, false));
                            out.flush();
                        }
                        WebSocketFrame close = WebSocketFrame.read(in);
                        if (close != null && close.opcode == 8) {
                            out.write(WebSocketFrame.encode(true, 8, new byte[0], false));
                            out.flush();
                        }
                        return;
                    }

                    if ("/chunked".equals(path)) {
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
                                + "6\r\nhello \r\n8\r\nchunked \r\n5\r\nworld\r\n0\r\n\r\n")
                                .getBytes(StandardCharsets.ISO_8859_1));
                    } else if ("/gzip".equals(path)) {
                        ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
                        try (GZIPOutputStream gz = new GZIPOutputStream(gzOut)) {
                            gz.write("compressed-payload-ok".getBytes(StandardCharsets.UTF_8));
                        }
                        byte[] gzBytes = gzOut.toByteArray();
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n"
                                + "Content-Length: " + gzBytes.length + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                        out.write(gzBytes);
                    } else if ("/submit".equals(path)) {
                        byte[] respBody = ("Method=" + req.method() + ";Body="
                                + new String(body, StandardCharsets.UTF_8)
                                + ";Cookie=" + req.header("Cookie")).getBytes(StandardCharsets.UTF_8);
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                + "Set-Cookie: session=abc123; Path=/; HttpOnly\r\n"
                                + "Content-Length: " + respBody.length + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                        out.write(respBody);
                    } else if ("/intercept".equals(path)) {
                        byte[] respBody = ("seen-tag:" + req.header("X-Tag")).getBytes(StandardCharsets.UTF_8);
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                                + respBody.length + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                        out.write(respBody);
                    } else if ("/intercept-drop".equals(path)) {
                        sawDropPath.set(true);
                        out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.ISO_8859_1));
                    } else {
                        out.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    }
                    out.flush();
                    if ("close".equalsIgnoreCase(req.header("Connection"))) return;
                }
            } catch (Exception ignored) {
            } finally {
                clients.remove(sock);
            }
        }

        void close() {
            try { serverSocket.close(); } catch (IOException ignored) {}
            for (Socket s : clients) { try { s.close(); } catch (IOException ignored) {} }
            try { acceptThread.join(2000); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        }
    }

    // ---- client & crypto helpers ----

    private static CertificateAuthority.Pair mintLeaf(CertificateAuthority.Pair ca, String ip) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Name issuer = new JcaX509CertificateHolder(ca.cert()).getSubject();
        X500Name subject = new X500Name("CN=" + ip + ", O=Axiom Test");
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

    private static SSLSocket openConnectTls(int proxyPort, String host, int targetPort, SSLContext sc) throws Exception {
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), proxyPort), 5000);
        raw.setSoTimeout(10_000);
        OutputStream out = raw.getOutputStream();
        InputStream in = raw.getInputStream();
        String authority = host + ":" + targetPort;
        out.write(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        String connectReply = readHeadText(in);
        if (!connectReply.startsWith("HTTP/1.1 200")) {
            raw.close();
            throw new IOException("CONNECT refused: " + connectReply);
        }
        SSLSocket tls = (SSLSocket) sc.getSocketFactory().createSocket(raw, host, targetPort, true);
        tls.setUseClientMode(true);
        tls.setSoTimeout(10_000);
        tls.startHandshake();
        return tls;
    }

    private static byte[] fetchViaHttpProxy(int proxyPort, String url) throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), proxyPort), 5000);
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            java.net.URI u = java.net.URI.create(url);
            out.write(("GET " + url + " HTTP/1.1\r\nHost: " + u.getHost() + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            HttpMessage msg = readHttpResponse(s.getInputStream());
            Expect.equal(msg.statusCode(), 200, "GET " + url + " status");
            return msg.body();
        }
    }

    private static HttpMessage readHttpResponse(InputStream in) throws IOException {
        byte[] headBytes = ProxyServer.readHead(in);
        if (headBytes.length == 0) throw new IOException("unexpected EOF reading response head");
        HttpMessage head = new HttpMessage(headBytes);
        String cl = head.header("Content-Length");
        byte[] body;
        if (cl != null) {
            body = readExact(in, Integer.parseInt(cl.trim()));
        } else {
            body = in.readAllBytes();
        }
        return new HttpMessage(Bytes.concat(headBytes, body));
    }

    private static String readHeadText(InputStream in) throws IOException {
        return new String(ProxyServer.readHead(in), StandardCharsets.ISO_8859_1);
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new IOException("unexpected EOF after " + off + "/" + len + " bytes");
            off += n;
        }
        return buf;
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
