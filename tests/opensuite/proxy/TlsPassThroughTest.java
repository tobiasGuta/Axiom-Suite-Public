package opensuite.proxy;

import opensuite.core.NetworkConfig;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.v1.V1DisposableSecretBackend;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

/**
 * Tests the TLS pass-through list: which destinations an entry covers, and
 * that a covered CONNECT tunnel is relayed byte for byte rather than
 * intercepted.
 */
public final class TlsPassThroughTest {

    public void run() {
        Harness.suite("TLS pass through");

        Harness.test("an entry covers its host on every port, or one port when given", () -> {
            Expect.isTrue(TlsPassThrough.matches("api.example.com", "API.example.com", 443), "host, any case");
            Expect.isTrue(TlsPassThrough.matches("api.example.com", "api.example.com", 8443), "no port covers every port");
            Expect.isTrue(TlsPassThrough.matches("api.example.com:8443", "api.example.com", 8443), "matching port");
            Expect.isFalse(TlsPassThrough.matches("api.example.com:8443", "api.example.com", 443), "other port");
            Expect.isFalse(TlsPassThrough.matches("api.example.com", "xapi.example.com", 443), "no partial match");
            Expect.isFalse(TlsPassThrough.matches("", "api.example.com", 443), "an empty entry covers nothing");
        });

        Harness.test("wildcards cover subdomains, and *. covers the bare domain too", () -> {
            Expect.isTrue(TlsPassThrough.matches("*.example.com", "a.b.example.com", 443), "nested subdomain");
            Expect.isTrue(TlsPassThrough.matches("*.example.com", "example.com", 443), "bare domain");
            Expect.isFalse(TlsPassThrough.matches("*.example.com", "badexample.com", 443), "different domain");
            Expect.isTrue(TlsPassThrough.matches("cdn*.example.*", "cdn42.example.net", 443), "wildcards anywhere");
            Expect.isTrue(TlsPassThrough.matches("*", "anything.test", 1), "a lone star covers everything");
            Expect.isTrue(TlsPassThrough.matches("challenges.example.test:443", "challenges.example.test.", 443), "trailing DNS dot handled");
            Expect.isTrue(TlsPassThrough.matches("[::1]:8443", "::1", 8443), "bracketed IPv6 host:port matched");
        });

        Harness.test("the list is stored in settings, tidied and free of duplicates", () -> {
            // Settings write through to the user's preferences, so the key is
            // cleared before and after rather than left behind by the test.
            Settings s = new Settings();
            s.remove(TlsPassThrough.LIST_KEY);
            try {
            Expect.isTrue(TlsPassThrough.entries(s).isEmpty(), "empty by default");
            Expect.isTrue(TlsPassThrough.add(s, " https://Pinned.example.com:8443/path "), "added");
            Expect.isFalse(TlsPassThrough.add(s, "pinned.example.com:8443"), "duplicate ignored");
            Expect.isFalse(TlsPassThrough.add(s, "   "), "blank ignored");
            Expect.equal(TlsPassThrough.entries(s), List.of("Pinned.example.com:8443"), "URL reduced to host and port");
            Expect.isTrue(TlsPassThrough.matches(TlsPassThrough.entries(s), "pinned.example.com", 8443), "list match");
            Expect.isFalse(TlsPassThrough.matches(TlsPassThrough.entries(s), "other.example.com", 8443), "list miss");
            } finally { s.remove(TlsPassThrough.LIST_KEY); }
        });

        Harness.test("a passed-through tunnel is relayed untouched and kept out of the history", () -> {
            try { relay(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("adding host:443 live closes active MITM tunnels and passes new TLS through untouched", () -> {
            try { liveTlsPassThrough(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });
    }

    private static void liveTlsPassThrough() throws Exception {
        Path tmp = Files.createTempDirectory("opensuite-pt-live");
        Path proxyCaDir = tmp.resolve("proxy-ca");
        Path originCaDir = tmp.resolve("origin-ca");
        V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
        CertificateAuthority originCa = new CertificateAuthority(originCaDir, backend);
        SSLContext originSslCtx = originCa.contextFor("127.0.0.1");
        Path originCaPem = tmp.resolve("origin-ca.pem");
        Files.writeString(originCaPem, originCa.caCertificatePem(), StandardCharsets.UTF_8);

        SSLContext trustAll = SSLContext.getInstance("TLS");
        trustAll.init(null, new TrustManager[]{new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, new SecureRandom());

        try (SSLServerSocket origin = (SSLServerSocket) originSslCtx.getServerSocketFactory()
                .createServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))) {
            Thread originLoop = new Thread(() -> {
                while (!origin.isClosed()) {
                    try (SSLSocket s = (SSLSocket) origin.accept()) {
                        s.setSoTimeout(5000);
                        BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.ISO_8859_1));
                        OutputStream out = s.getOutputStream();
                        byte[] body = "origin-ok".getBytes(StandardCharsets.UTF_8);
                        String resp = "HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n";
                        while (true) {
                            String first = r.readLine();
                            if (first == null) break;
                            String line;
                            while ((line = r.readLine()) != null && !line.isEmpty()) {}
                            out.write(resp.getBytes(StandardCharsets.ISO_8859_1));
                            out.write(body);
                            out.flush();
                        }
                    } catch (Exception ignored) {}
                }
            }, "pt-live-origin");
            originLoop.setDaemon(true);
            originLoop.start();

            int originPort = origin.getLocalPort();
            byte[] directOriginCertDer;
            try (SSLSocket direct = (SSLSocket) trustAll.getSocketFactory().createSocket("127.0.0.1", originPort)) {
                direct.setSoTimeout(5000);
                direct.startHandshake();
                directOriginCertDer = direct.getSession().getPeerCertificates()[0].getEncoded();
            }

            int proxyPort;
            try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                proxyPort = probe.getLocalPort();
            }
            SuiteContext ctx = new SuiteContext();
            ctx.settings().remove(TlsPassThrough.LIST_KEY);
            ctx.settings().setBool(NetworkConfig.TLS_VERIFY, true);
            ctx.settings().set(NetworkConfig.TLS_CA, "pt-origin-ca\t" + originCaPem + "\n");
            ProxyServer server = new ProxyServer(ctx, proxyCaDir, backend);
            ProxyListener l = server.listeners().get(0);
            l.port = proxyPort;
            l.http2 = false;
            server.startAll();

            String target = "127.0.0.1:" + originPort;
            try {
                // 1. Before pass-through: proxy MITMs connection and presents its own CA leaf.
                try (Socket raw = new Socket(InetAddress.getLoopbackAddress(), proxyPort)) {
                    raw.setSoTimeout(5000);
                    OutputStream rout = raw.getOutputStream();
                    InputStream rin = raw.getInputStream();
                    rout.write(("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    rout.flush();
                    Expect.isTrue(readUntilBlankLine(rin).startsWith("HTTP/1.1 200"), "MITM tunnel established");
                    try (SSLSocket mitmTls = (SSLSocket) trustAll.getSocketFactory().createSocket(raw, "127.0.0.1", originPort, true)) {
                        mitmTls.setSoTimeout(5000);
                        mitmTls.startHandshake();
                        byte[] mitmCertDer = mitmTls.getSession().getPeerCertificates()[0].getEncoded();
                        Expect.isFalse(Arrays.equals(mitmCertDer, directOriginCertDer),
                                "before pass-through, proxy presents MITM certificate");
                        // Hold a keep-alive MITM tunnel open, then add pass-through live.
                        mitmTls.getOutputStream().write(("GET /before HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                                .getBytes(StandardCharsets.ISO_8859_1));
                        mitmTls.getOutputStream().flush();
                        String respHead = readUntilBlankLine(mitmTls.getInputStream());
                        Expect.isTrue(respHead.startsWith("HTTP/1.1 200"), "MITM request succeeded");
                        mitmTls.getInputStream().readNBytes("origin-ok".length());
                        Expect.equal(ctx.store().size(), 1, "MITM exchange recorded in history");

                        // 2. Add target to TLS pass-through while proxy & MITM socket are live.
                        Expect.isTrue(TlsPassThrough.add(ctx.settings(), target), "live rule added");
                        boolean closedPromptly = false;
                        try {
                            closedPromptly = mitmTls.getInputStream().read() == -1;
                        } catch (java.io.IOException closedByReset) {
                            closedPromptly = true;
                        }
                        Expect.isTrue(closedPromptly, "open MITM tunnel closed promptly on pass-through update");
                    }
                }

                // 3. New CONNECT after live pass-through rule relays raw origin cert with zero history entry.
                try (Socket raw = new Socket(InetAddress.getLoopbackAddress(), proxyPort)) {
                    raw.setSoTimeout(5000);
                    OutputStream rout = raw.getOutputStream();
                    InputStream rin = raw.getInputStream();
                    rout.write(("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                            .getBytes(StandardCharsets.ISO_8859_1));
                    rout.flush();
                    Expect.isTrue(readUntilBlankLine(rin).startsWith("HTTP/1.1 200"), "pass-through tunnel established");
                    try (SSLSocket ptTls = (SSLSocket) trustAll.getSocketFactory().createSocket(raw, "127.0.0.1", originPort, true)) {
                        ptTls.setSoTimeout(5000);
                        ptTls.startHandshake();
                        byte[] ptCertDer = ptTls.getSession().getPeerCertificates()[0].getEncoded();
                        Expect.isTrue(Arrays.equals(ptCertDer, directOriginCertDer),
                                "pass-through tunnel delivers exact origin server certificate without MITM swap");
                        ptTls.getOutputStream().write(("GET /after HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n\r\n")
                                .getBytes(StandardCharsets.ISO_8859_1));
                        ptTls.getOutputStream().flush();
                        String respHead = readUntilBlankLine(ptTls.getInputStream());
                        Expect.isTrue(respHead.startsWith("HTTP/1.1 200"), "pass-through HTTPS exchange succeeded");
                        Expect.equal(new String(ptTls.getInputStream().readNBytes("origin-ok".length()), StandardCharsets.UTF_8),
                                "origin-ok", "pass-through body relayed intact");
                    }
                }
                Expect.equal(ctx.store().size(), 1, "pass-through tunnel added zero new history entries");
            } finally {
                server.stopAll();
                ctx.settings().remove(TlsPassThrough.LIST_KEY);
                ctx.settings().remove(NetworkConfig.TLS_VERIFY);
                ctx.settings().remove(NetworkConfig.TLS_CA);
                deleteTree(tmp);
            }
        }
    }

    private static void deleteTree(Path root) {
        if (root == null) return;
        try (var walk = Files.walk(root)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }

    private static void relay() throws Exception {
        Path caDir = Files.createTempDirectory("opensuite-pt-ca");
        // Removed when the test run ends: the folder last, after the file it will hold.
        caDir.toFile().deleteOnExit();
        caDir.resolve("ca.p12").toFile().deleteOnExit();
        // Stands in for a TLS server: it echoes whatever bytes arrive, so the
        // client only gets its own bytes back if nothing terminated the tunnel.
        try (ServerSocket echo = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            Thread t = new Thread(() -> {
                try (Socket c = echo.accept()) {
                    InputStream in = c.getInputStream();
                    OutputStream out = c.getOutputStream();
                    byte[] buf = new byte[1024];
                    int n;
                    while ((n = in.read(buf)) >= 0) { out.write(buf, 0, n); out.flush(); }
                } catch (Exception ignored) {}
            });
            t.setDaemon(true);
            t.start();

            int port;
            try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                port = probe.getLocalPort();
            }
            SuiteContext ctx = new SuiteContext();
            TlsPassThrough.add(ctx.settings(), "127.0.0.1:" + echo.getLocalPort());
            ProxyServer server = new ProxyServer(ctx, caDir);
            ProxyListener l = server.listeners().get(0);
            l.port = port;
            server.startAll();
            try (Socket c = new Socket(InetAddress.getLoopbackAddress(), port)) {
                c.setSoTimeout(5000);
                OutputStream out = c.getOutputStream();
                InputStream in = c.getInputStream();
                String target = "127.0.0.1:" + echo.getLocalPort();
                out.write(("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                        .getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                String reply = readUntilBlankLine(in);
                Expect.isTrue(reply.startsWith("HTTP/1.1 200"), "tunnel established");
                // Not a TLS ClientHello: an intercepting proxy would fail the
                // handshake here; a relay returns it unchanged.
                byte[] sent = "\u0001\u0002not-tls\r\n\r\nraw bytes".getBytes(StandardCharsets.ISO_8859_1);
                out.write(sent);
                out.flush();
                byte[] got = in.readNBytes(sent.length);
                Expect.equal(new String(got, StandardCharsets.ISO_8859_1),
                        new String(sent, StandardCharsets.ISO_8859_1), "bytes relayed both ways unchanged");
            } finally {
                server.stopAll();
                ctx.settings().remove(TlsPassThrough.LIST_KEY);
            }
            Expect.equal(ctx.store().size(), 0, "nothing recorded in the history");
        }
    }

    private static String readUntilBlankLine(InputStream in) throws Exception {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            sb.append((char) c);
            if (sb.length() >= 4 && sb.substring(sb.length() - 4).equals("\r\n\r\n")) break;
        }
        return sb.toString();
    }
}
